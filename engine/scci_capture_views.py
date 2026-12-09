"""Read-only verified views over SCCI local validation events; no new authority."""
import base64, json, hashlib
from scci import Integrity, Denied
from scci_capture_store import LocalValidationTransport
from scci_export_automation import export_items


def _original(event):
    p=event.payload
    try:raw=base64.b64decode(p['original'],validate=True)
    except (ValueError,KeyError,TypeError) as e:raise Integrity('invalid original') from e
    if hashlib.sha256(raw).hexdigest()!=p.get('sha256') or len(raw)!=p.get('bytes'):raise Integrity('raw integrity failure')
    return raw


def views(transport,manifest_id,policy):
    """Return source-bounded archive + hierarchy + journal; no arbitrary latest choice."""
    if type(transport) is not LocalValidationTransport:raise Denied('local validation only')
    if not isinstance(policy,str) or not policy.strip():raise Integrity('explicit policy required')
    snapshot=transport.read();events=snapshot.events();manifest=events.get(manifest_id)
    if not manifest or manifest.stage!='RAW_CAPTURE' or manifest.payload.get('conversation')!='export-snapshot':raise Integrity('source manifest unavailable')
    m=json.loads(_original(manifest));digest=m['source_sha256'];p=transport.directory/('source-'+digest+'.json')
    if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest) or p.is_symlink() or not p.is_file():raise Integrity('source missing or unsafe')
    raw=transport.read_blob('source-',digest,'.json')
    if hashlib.sha256(raw).hexdigest()!=digest:raise Integrity('source file hash mismatch')
    items=export_items(raw,m['scope'],m['selected_conversations']);expected=[{'message':i.occurrence.message,'conversation':i.occurrence.conversation,'node':i.node_id,'locator':i.locator,'raw_event_id':i.occurrence.key+'-RAW_CAPTURE','raw_sha256':i.occurrence.version} for i in items]
    if expected!=m['items']:raise Integrity('source locator manifest mismatch')
    revisions_by_raw={}
    for event in events.values():
        if event.stage=='KNOWLEDGE_REVISION' and event.payload.get('policy')==policy:
            revisions_by_raw.setdefault(event.payload.get('raw_event_id'),[]).append(event)
    hierarchy={};gaps=[];journal=[]
    for item,row in zip(items,expected):
        raw_event=events.get(row['raw_event_id'])
        if not raw_event or raw_event.payload!=item.occurrence.raw() or _original(raw_event)!=item.occurrence.original:raise Integrity('raw occurrence mismatch')
        revisions=revisions_by_raw.get(raw_event.event_id,[]);valid=[];partial=[]
        for k in revisions:
            kp=k.payload
            if kp.get('raw_event_digest')!=raw_event.digest or kp.get('raw_sha256')!=row['raw_sha256']:raise Integrity('revision/raw linkage mismatch')
            v=events.get(k.mission_key+'-CAPTURE_REVISION_VERIFY')
            if kp.get('coverage')=='PARTIAL_EXPLICIT_GAPS':
                if v:raise Integrity('partial revision has full receipt')
                partial.append(k.event_id);continue
            if kp.get('coverage')!='ALL_BYTES_MAPPED':raise Integrity('unknown revision status')
            if not v:partial.append(k.event_id);continue
            if v.payload!={'raw_event_id':raw_event.event_id,'raw_event_digest':raw_event.digest,'knowledge_digest':k.digest,'global_history_complete':False}:raise Integrity('invalid revision receipt')
            valid.append(k)
        status='UNCLASSIFIED';refs=[e.event_id for e in revisions]
        if len(valid)==1:
            status='MAPPED';k=valid[0]
            for u in k.payload['units']:
                hierarchy.setdefault(u['node'],[]).append({'source':row['raw_event_id'],'revision':k.event_id,'unit':u})
        elif len(valid)>1:status='CONFLICT_MULTIPLE_COMPLETE_REVISIONS'
        elif partial:status='GAP_OR_PENDING'
        if status!='MAPPED':gaps.append({'source':row['raw_event_id'],'status':status,'revisions':refs})
        journal.append(dict(row,status=status,revisions=refs))
    return {'source_sha256':digest,'manifest':manifest_id,'policy':policy,'raw_count':len(items),'hierarchy':hierarchy,'unresolved':gaps,'journal':journal,'native_history_complete':False,'semantic_certification':False,'projection_only':True}


def render_markdown(view):
    """Navigable derived index, not a verbatim transcript or semantic reconstruction."""
    lines=['# Livre vivant — vue de validation','',f"Source SHA-256 : `{view['source_sha256']}`",'',f"Occurrences originales vérifiées : {view['raw_count']}",'','Vue dérivée, couverture native et certification sémantique non établies.','']
    for node in sorted(view['hierarchy'],key=lambda x:tuple(int(y) for y in x.split('.'))):
        lines.extend([f'## {node}',''])
        for row in view['hierarchy'][node]:
            u=row['unit'];lines.extend([f"- `{u['kind']}` — source `{row['source']}` ; révision `{row['revision']}` ; octets {u['start']}–{u['end']} (fin exclue)",f"  - {json.dumps(u['text'],ensure_ascii=False)}"])
        lines.append('')
    lines+=['## Non classés, conflits et reprises','']
    for gap in view['unresolved']:lines.append(f"- `{gap['status']}` — `{gap['source']}`")
    return '\n'.join(lines)+'\n'


def persist_views(transport,manifest_id,policy):
    v=views(transport,manifest_id,policy)
    j=json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
    m=render_markdown(v).encode('utf-8')
    return {'json_sha256':transport.retain_projection(j,'json'),'markdown_sha256':transport.retain_projection(m,'md'),'source_sha256':v['source_sha256'],'unresolved':len(v['unresolved'])}
