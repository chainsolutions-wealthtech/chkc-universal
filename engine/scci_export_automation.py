"""Offline, explicitly authorized local validation of a conversation export.
No native capture, network, scheduler, production write or new authority.
"""
from dataclasses import dataclass
from pathlib import Path
import argparse, json, hashlib, re, math
from datetime import datetime,timezone
from scci import Event, Journal, Integrity, Denied, sha
from scci_capture import Occurrence, Capture, byte_digest
from scci_capture_store import LocalValidationTransport

MAX_BYTES=64*1024*1024

def _unique(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise Integrity('duplicate JSON key')
        d[k]=v
    return d

def _bad_constant(value):raise Integrity('nonfinite JSON value')

def parse_with_spans(raw):
    """Record exact character intervals of message objects; UTF-8 bytes recovered by slicing."""
    if len(raw)>MAX_BYTES:raise Denied('source exceeds validation size limit')
    try:s=raw.decode('utf-8')
    except UnicodeError as e:raise Integrity('invalid UTF-8') from e
    dec=json.JSONDecoder(object_pairs_hook=_unique,parse_constant=_bad_constant)
    spans={}; ws=re.compile(r'\s*',re.ASCII)
    def skip(i):return ws.match(s,i).end()
    def walk(i,path,depth):
        if depth>100:raise Integrity('JSON nesting limit')
        i=skip(i);begin=i
        if i>=len(s):raise Integrity('truncated JSON')
        if s[i]=='{':
            result={};i=skip(i+1)
            if i<len(s) and s[i]=='}':i+=1
            else:
                while True:
                    k,i=dec.raw_decode(s,i)
                    if not isinstance(k,str) or k in result:raise Integrity('invalid/duplicate key')
                    i=skip(i)
                    if s[i:i+1]!=':':raise Integrity('missing colon')
                    v,i=walk(i+1,path+(k,),depth+1);result[k]=v;i=skip(i)
                    if s[i:i+1]=='}':i+=1;break
                    if s[i:i+1]!=',':raise Integrity('invalid object')
                    i=skip(i+1)
        elif s[i]=='[':
            result=[];i=skip(i+1)
            if s[i:i+1]==']':i+=1
            else:
                while True:
                    v,i=walk(i,path+(len(result),),depth+1);result.append(v);i=skip(i)
                    if s[i:i+1]==']':i+=1;break
                    if s[i:i+1]!=',':raise Integrity('invalid array')
                    i=skip(i+1)
        else:result,i=dec.raw_decode(s,i)
        if len(path)==4 and path[1]=='mapping' and path[3]=='message':spans[path]=(begin,i)
        return result,i
    try:obj,end=walk(0,(),0)
    except (ValueError,RecursionError,IndexError) as e:raise Integrity('invalid export JSON') from e
    if skip(end)!=len(s) or not isinstance(obj,list):raise Integrity('expected complete conversations array')
    return obj,spans,s

@dataclass(frozen=True)
class ExportItem:
    occurrence: Occurrence
    node_id: str
    locator: str
    content: dict


def export_items(raw,scope,conversation_ids):
    if not isinstance(scope,str) or not scope.strip() or not conversation_ids:raise Denied('explicit source scope and conversation allowlist required')
    obj,spans,text=parse_with_spans(raw);wanted=set(conversation_ids);seen=set();items=[]
    for ci,c in enumerate(obj):
        if not isinstance(c,dict):raise Integrity('conversation object required')
        cid=c.get('conversation_id',c.get('id'))
        if not isinstance(cid,str) or not cid:raise Integrity('conversation identity absent')
        if c.get('id') and c.get('conversation_id') and c['id']!=c['conversation_id']:raise Integrity('conflicting conversation identifiers')
        if cid not in wanted:continue
        if cid in seen:raise Integrity('duplicate conversation')
        seen.add(cid);m=c.get('mapping')
        if not isinstance(m,dict) or not m:raise Integrity('mapping missing')
        # Iterative graph validation: large linear histories must not hit recursion limits.
        from collections import deque
        children_by_parent={n:[] for n in m}; roots=[]
        for n,node in m.items():
            if not isinstance(node,dict) or node.get('id',n)!=n:raise Integrity('node identity mismatch')
            parent=node.get('parent')
            if parent is None:roots.append(n)
            elif not isinstance(parent,str) or parent not in m:raise Integrity('unknown parent')
            else:children_by_parent[parent].append(n)
        q=deque(roots);order=[]
        while q:
            n=q.popleft();order.append(n);q.extend(children_by_parent[n])
        if len(order)!=len(m):raise Integrity('cycle in conversation graph')
        mids=set()
        for n in order:
            node=m[n];children=node.get('children',[])
            if not isinstance(children,list) or any(not isinstance(ch,str) or ch not in m or m[ch].get('parent')!=n for ch in children) or len(set(children))!=len(children):raise Integrity('invalid children relation')
            actual=set(children_by_parent[n])
            if 'children' in node and set(children)!=actual:raise Integrity('incomplete children relation')
            msg=node.get('message')
            if msg is None:continue
            if not isinstance(msg,dict):raise Integrity('invalid message')
            mid=msg.get('id');author=msg.get('author');role=author.get('role') if isinstance(author,dict) else None
            if not isinstance(mid,str) or not mid or mid in mids:raise Integrity('missing/duplicate message identity')
            mids.add(mid)
            if not isinstance(role,str) or not role:raise Integrity('missing author role')
            start,end=spans[(ci,'mapping',n,'message')];original=text[start:end].encode('utf-8')
            occurred=None;t=msg.get('create_time')
            if type(t) in (int,float) and math.isfinite(t):
                try:occurred=datetime.fromtimestamp(t,timezone.utc).isoformat()
                except (OverflowError,ValueError,OSError):pass
            o=Occurrence('authorized-export:'+scope,cid,mid,byte_digest(original),role if role in ('user','assistant','system','tool') else 'other',original,False,node.get('parent'),occurred)
            items.append(ExportItem(o,n,f'/{ci}/mapping/'+n.replace('~','~0').replace('/','~1')+'/message',msg))
    if seen!=wanted:raise Integrity('selected conversation not found')
    return items

class HeadingRouter:
    """Conservative deterministic routing; unknown or mixed topics remain GAP.
    Not a semantic model. Never asserts semantic certification.
    """
    def __init__(self,nodes):
        self.nodes=frozenset(nodes)
        if not self.nodes or any(not re.fullmatch(r'\d+(?:\.\d+)*',n) for n in self.nodes):raise Integrity('invalid allowed nodes')
        self.policy='heading-router-v1:'+sha(sorted(self.nodes))
    def __call__(self,item):
        o=item.occurrence;content=item.content.get('content',{});parts=content.get('parts',[]) if isinstance(content,dict) else []
        refs=set()
        if isinstance(parts,list):
            for p in parts:
                if isinstance(p,str):refs.update(re.findall(r'^\s*#{1,6}\s+(\d+(?:\.\d+)*)(?=\s|[—–:.)]|$)',p,re.M))
        known=refs&self.nodes
        # All parts must be textual and at least one explicit, unambiguous heading.
        ok=len(refs)==len(known)==1 and bool(parts) and all(isinstance(p,str) for p in parts)
        node=next(iter(known)) if ok else sorted(self.nodes)[0]
        return [{'id':'whole-message-routing','kind':'MSG','node':node,'start':0,'end':len(o.original),'status':'CLASSIFIED' if ok else 'GAP','text':'Explicit heading routing only; no semantic certification' if ok else 'Unresolved or mixed route; node is provisional review bucket'}]

class RevisionCapture(Capture):
    """Separate revision streams link the immutable raw event by ID AND digest.
    No cross-mission causal parent is fabricated; legacy events remain readable.
    """
    def classify_revision(self,o,units,policy):
        if not isinstance(policy,str) or not policy.strip():raise Integrity('classification policy required')
        raw=self._raw(o);payload=self._checked_units(o,units)
        payload.update(raw_event_id=raw.event_id,raw_event_digest=raw.digest,policy=policy)
        mission=o.key+'-CLASSIFICATION-'+sha(payload)
        guard=self._guard(o,'KNOWLEDGE_REVISION');guard(self.journal.transport.read())
        e=Event.build(mission,'KNOWLEDGE_REVISION','classifier',o.source,o.version,payload,occurred_at_utc=o.occurred_at_utc)
        self.journal.append_once(e,before_write=guard)
        if payload['coverage']=='PARTIAL_EXPLICIT_GAPS':return 'GAP',e.event_id
        snapshot=self.journal.transport.read();events=snapshot.events();stored=events[e.event_id]
        if events.get(raw.event_id)!=raw or stored.payload!=payload:raise Integrity('raw/revision link not verified')
        guard=self._guard(o,'CAPTURE_REVISION_VERIFY');guard(snapshot)
        v=Event.build(mission,'CAPTURE_REVISION_VERIFY','collector',o.source,o.version,{'raw_event_id':raw.event_id,'raw_event_digest':raw.digest,'knowledge_digest':stored.digest,'global_history_complete':False},parents=(stored.event_id,),occurred_at_utc=o.occurred_at_utc)
        self.journal.append_once(v,before_write=guard)
        return 'MAPPED',e.event_id


def run_export(raw,scope,ids,nodes,transport,*,authorized=False,classifier=None):
    if authorized is not True:raise Denied('explicit local export permission required')
    if type(transport) is not LocalValidationTransport:raise Denied('validation transport required')
    items=export_items(raw,scope,ids);router=classifier or HeadingRouter(nodes)
    if not isinstance(getattr(router,'policy',None),str):raise Integrity('classifier policy missing')
    # Full export is retained locally, including unselected conversations. Explicit CLI consent required.
    digest=transport.retain_source(raw);journal=Journal(transport)
    sources={x.occurrence.key:x.occurrence for x in items}
    c=RevisionCapture(journal,lambda o,*_:sources.get(o.key)==o,lambda o:sources.get(o.key)==o,lambda *_:True,nodes,local_validation=True)
    for item in items:c.capture_raw(item.occurrence)
    results=[{'message':item.occurrence.message,'conversation':item.occurrence.conversation,'node':item.node_id,'locator':item.locator,'raw_event_id':item.occurrence.key+'-RAW_CAPTURE','raw_sha256':byte_digest(item.occurrence.original)} for item in items]
    # Persist the source-to-occurrence locator manifest BEFORE classification.
    # It survives even a classifier crash, and is immutable for a given selection.
    manifest=json.dumps({'source_sha256':digest,'scope':scope,'selected_conversations':sorted(set(ids)),'items':results},ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
    mo=Occurrence('authorized-export:'+scope,'export-snapshot',digest,byte_digest(manifest),'other',manifest)
    sources[mo.key]=mo;c.capture_raw(mo)
    for item,r in zip(items,results):
        o=item.occurrence
        c._raw(o)
        try:status,ref=c.classify_revision(o,router(item),router.policy)
        except (Integrity,Denied):status,ref='CLASSIFICATION_BLOCKED',None
        r.update(classification=status,revision_ref=ref)
    # Count from verified local raw receipts, never from uncommitted intentions.
    persisted=sum(c._raw(x.occurrence) is not None for x in items)
    return {'source_sha256':digest,'source_bytes':len(raw),'selected_messages':len(items),'raw_persisted':persisted,'mapped':sum(r['classification']=='MAPPED' for r in results),'gaps':sum(r['classification']!='MAPPED' for r in results),'source_manifest_event':mo.key+'-RAW_CAPTURE','results':results,'native_history_complete':False,'mode':'LOCAL_VALIDATION_ONLY'}



def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('export',type=Path);p.add_argument('--scope',required=True);p.add_argument('--conversation',action='append',required=True);p.add_argument('--nodes',type=Path,required=True,help='JSON array of existing chapter numbers');p.add_argument('--private-dir',type=Path,required=True);p.add_argument('--authorize-local-copy-of-entire-export',action='store_true');a=p.parse_args()
    if not a.authorize_local_copy_of_entire_export:p.error('explicit authorization required; entire export copied to private local validation directory')
    if a.export.stat().st_size>MAX_BYTES:p.error('export too large for validation adapter')
    nodes=json.loads(a.nodes.read_text()); transport=LocalValidationTransport(a.private_dir); router=HeadingRouter(nodes)
    result=run_export(a.export.read_bytes(),a.scope,a.conversation,nodes,transport,authorized=True,classifier=router)
    from scci_capture_views import persist_views
    result['projections']=persist_views(transport,result['source_manifest_event'],router.policy)
    # Do not log message text, identifiers or locators by default.
    print(json.dumps({k:v for k,v in result.items() if k not in ('results','source_manifest_event')},ensure_ascii=False))

if __name__=='__main__':main()
