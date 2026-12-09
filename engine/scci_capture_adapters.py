"""Additive SCCI validation adapters. No native ChatGPT access, live writes or scheduler.
A supplied archive is a source, never evidence of complete account history.
"""
import argparse, base64, io, json, re, unicodedata, zipfile
from pathlib import PurePosixPath, Path
from scci import Journal, Integrity, Denied, sha
from scci_capture import Occurrence, Capture, KINDS, byte_digest
from scci_capture_store import LocalValidationTransport
from scci_export_automation import export_items, run_export, MAX_BYTES
from scci_capture_views import persist_views

MAX_ARCHIVE=128*1024*1024
MAX_MEMBER=64*1024*1024
MAX_ENTRIES=10000

def tokens(s):
    s=''.join(c for c in unicodedata.normalize('NFKD',s.casefold()) if not unicodedata.combining(c))
    return set(re.findall(r'[a-z0-9]{3,}',s))-{'les','des','une','pour','dans','sur','par','avec','est','que','qui','aux','ces','son','ses','plus','the','and','for','from','this'}

class EvidenceRouter:
    """Strict adapter for externally supplied semantic routes, or conservative local lexical routing.
    Exact source excerpts only; does not validate truth or imply native coverage.
    A provider is trusted to receive authorized data; network use is not implemented here.
    """
    def __init__(self,taxonomy,provider=None,provider_id='local-lexical-v1'):
        if not isinstance(taxonomy,dict) or not taxonomy or any(not isinstance(n,str) or not re.fullmatch(r'\d+(?:\.\d+)*',n) or not isinstance(t,str) or not t.strip() for n,t in taxonomy.items()):raise Integrity('invalid taxonomy')
        if not isinstance(provider_id,str) or not provider_id.strip():raise Integrity('provider identifier required')
        if provider is not None and provider_id=='local-lexical-v1':raise Integrity('external provider needs distinct identity')
        self.taxonomy=dict(taxonomy);self.provider=provider;self.policy='evidence-router-v1:'+sha([taxonomy,provider_id]);self.fallback=sorted(taxonomy,key=lambda n:tuple(map(int,n.split('.'))))[0]
    def _local(self,s):
        explicit=set(re.findall(r'^\s*#{1,6}\s+(\d+(?:\.\d+)*)(?=\s|[—–:.)]|$)',s,re.M))
        if explicit:
            if len(explicit)==1 and next(iter(explicit)) in self.taxonomy:return next(iter(explicit)),'MSG'
            return None
        w=tokens(s);scores=sorted(((len(w&tokens(t)),n) for n,t in self.taxonomy.items()),reverse=True)
        if scores[0][0]<2 or (len(scores)>1 and scores[0][0]==scores[1][0]):return None
        return scores[0][1],'MSG'
    def __call__(self,item):
        content=item.content.get('content',{});parts=content.get('parts',[]) if isinstance(content,dict) else []
        if not isinstance(parts,list):parts=[]
        units=[];o=item.occurrence
        def unit(i,node,kind,status,excerpt):
            # Original byte range denotes the JSON message envelope; part index and exact quote
            # identify the text evidence. It is not a character-to-serialized-byte mapping.
            return {'id':'part-'+str(i),'kind':kind,'node':node,'start':0,'end':len(o.original),'status':status,'text':json.dumps({'part_index':i,'exact_excerpt':excerpt,'evidence_scope':'EXACT_DECODED_PART','semantic_certification':False},ensure_ascii=False,sort_keys=True)}
        for i,p in enumerate(parts):
            if not isinstance(p,str) or not p.strip():units.append(unit(i,self.fallback,'MSG','GAP',None));continue
            if self.provider is None:route=self._local(p)
            else:
                result=self.provider(p,dict(self.taxonomy))
                if result is None:route=None
                elif not isinstance(result,dict) or set(result)!={'node','kind','quote'} or result['quote']!=p or result['node'] not in self.taxonomy or result['kind'] not in KINDS:raise Integrity('ungrounded or invalid semantic response')
                else:route=(result['node'],result['kind'])
            units.append(unit(i,route[0] if route else self.fallback,route[1] if route else 'MSG','CLASSIFIED' if route else 'GAP',p))
        return units or [unit(-1,self.fallback,'MSG','GAP',None)]


def read_zip(raw):
    if len(raw)>MAX_ARCHIVE:raise Denied('archive exceeds validation limit')
    try:z=zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as e:raise Integrity('invalid archive') from e
    try:
        infos=z.infolist();names=set();total=0
        if len(infos)>MAX_ENTRIES:raise Denied('too many archive members')
        for i in infos:
            name=i.filename;p=PurePosixPath(name)
            if not name or p.is_absolute() or '..' in p.parts or '\\' in name or ':' in name or name in names or (i.external_attr>>16)&0o170000==0o120000:raise Integrity('unsafe or duplicate archive path')
            names.add(name);total+=i.file_size
            if i.flag_bits&1 or i.file_size>MAX_MEMBER or total>MAX_ARCHIVE:raise Denied('encrypted or oversized archive member')
        return z
    except BaseException:z.close();raise


def asset_refs(message):
    """Only explicit references in the supplied export, never remote downloads."""
    refs=set()
    def walk(v):
        if isinstance(v,dict):
            for k,x in v.items():
                if k in ('asset_pointer','file_id','attachment_id') and isinstance(x,str) and x:refs.add(x)
                elif isinstance(x,(dict,list)):walk(x)
        elif isinstance(v,list):
            for x in v:walk(x)
    walk(message.get('content',{}));walk(message.get('metadata',{}));return sorted(refs)


def run_archive(raw,scope,ids,taxonomy,transport,*,authorized=False,bindings=None,router=None,member='conversations.json'):
    if authorized is not True or type(transport) is not LocalValidationTransport:raise Denied('explicit private local archive consent required')
    bindings={} if bindings is None else bindings
    if not isinstance(bindings,dict) or any(not isinstance(k,str) or not isinstance(v,str) for k,v in bindings.items()):raise Integrity('invalid explicit asset binding')
    with read_zip(raw) as z:
        names=set(z.namelist())
        if member not in names or z.getinfo(member).is_dir():raise Integrity('explicit conversation member absent')
        export=z.read(member);items=export_items(export,scope,ids)
        refs={r for item in items for r in asset_refs(item.content)}
        if set(bindings)-refs:raise Integrity('binding is not in selected conversations')
        if any(v not in names or z.getinfo(v).is_dir() or v==member for v in bindings.values()):raise Integrity('bound asset member absent or invalid')
        # Read and CRC-check explicitly bound payloads before writing any effects.
        blobs={r:z.read(p) for r,p in bindings.items()}
        archive_hash=transport._retain_blob(raw,'archive-','.zip')
        router=router or EvidenceRouter(taxonomy)
        result=run_export(export,scope,ids,list(taxonomy),transport,authorized=True,classifier=router)
        assets=[];occurrences={};links=[]
        for item in items:
            o=item.occurrence
            for ref in asset_refs(item.content):
                row={'raw_event':o.key+'-RAW_CAPTURE','reference':ref,'status':'UNAVAILABLE_IN_AUTHORIZED_ARCHIVE'}
                if ref in blobs:
                    data=blobs[ref];a=Occurrence('authorized-archive:'+scope,o.conversation,sha([o.message,ref]),byte_digest(data),'other',data)
                    occurrences[a.key]=a;links.append((a,row));row.update(status='BOUND_SOURCE_BYTES',member=bindings[ref],sha256=byte_digest(data),bytes=len(data),asset_event=a.key+'-RAW_CAPTURE')
                assets.append(row)
        c=Capture(Journal(transport),lambda o,*_:occurrences.get(o.key)==o,lambda o:occurrences.get(o.key)==o,lambda *_:True,list(taxonomy),local_validation=True)
        for a,row in links:c.capture_raw(a);c._raw(a)
        manifest={'archive_sha256':archive_hash,'export_sha256':result['source_sha256'],'source_manifest_event':result['source_manifest_event'],'scope':scope,'selected_conversations':sorted(set(ids)),'member':member,'assets':assets,'native_attachment_completeness':False,'binding_authority':'OPERATOR_DECLARED_NOT_NATIVE_VERIFIED'}
        manifest_bytes=json.dumps(manifest,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
        mo=Occurrence('authorized-archive:'+scope,'archive-asset-manifest',archive_hash,byte_digest(manifest_bytes),'other',manifest_bytes);occurrences[mo.key]=mo;c.capture_raw(mo);c._raw(mo)
        verify_archive(transport,mo.key+'-RAW_CAPTURE')
        result.update(archive_sha256=archive_hash,asset_manifest_event=mo.key+'-RAW_CAPTURE',assets_bound=sum(a['status']=='BOUND_SOURCE_BYTES' for a in assets),assets_missing=sum(a['status']!='BOUND_SOURCE_BYTES' for a in assets),projections=persist_views(transport,result['source_manifest_event'],router.policy))
        return result


def verify_archive(transport,manifest_id):
    """Re-read exact archive, source and all bound asset occurrences. No native claims."""
    if type(transport) is not LocalValidationTransport:raise Denied('local validation only')
    events=transport.read().events();e=events.get(manifest_id)
    if not e or e.stage!='RAW_CAPTURE' or e.payload.get('conversation')!='archive-asset-manifest':raise Integrity('asset manifest absent')
    try:
        raw_manifest=base64.b64decode(e.payload['original'],validate=True)
        if byte_digest(raw_manifest)!=e.payload['sha256'] or len(raw_manifest)!=e.payload['bytes']:raise Integrity('manifest mismatch')
        m=json.loads(raw_manifest);h=m['archive_sha256']
        if not re.fullmatch(r'[0-9a-f]{64}',h) or e.payload['message']!=h:raise Integrity('archive identity mismatch')
        p=transport.directory/('archive-'+h+'.zip')
        if p.is_symlink() or not p.is_file():raise Integrity('archive missing or unsafe')
        raw=transport.read_blob('archive-',h,'.zip')
        if byte_digest(raw)!=h:raise Integrity('archive tampered')
        with read_zip(raw) as z:
            export=z.read(m['member'])
            if byte_digest(export)!=m['export_sha256']:raise Integrity('export source mismatch')
            items=export_items(export,m['scope'],m['selected_conversations'])
            expected=[(i.occurrence.key+'-RAW_CAPTURE',ref) for i in items for ref in asset_refs(i.content)]
            if expected!=[(row['raw_event'],row['reference']) for row in m['assets']]:raise Integrity('asset inventory mismatch')
            for row in m['assets']:
                origin=events.get(row['raw_event'])
                if not origin or origin.stage!='RAW_CAPTURE':raise Integrity('original message absent')
                if row['status']=='UNAVAILABLE_IN_AUTHORIZED_ARCHIVE':continue
                if row['status']!='BOUND_SOURCE_BYTES':raise Integrity('unknown asset status')
                data=z.read(row['member']);asset=events.get(row['asset_event'])
                if not asset or asset.stage!='RAW_CAPTURE':raise Integrity('asset event absent')
                expected_asset=Occurrence('authorized-archive:'+m['scope'],origin.payload['conversation'],sha([origin.payload['message'],row['reference']]),byte_digest(data),'other',data)
                if asset.event_id!=expected_asset.key+'-RAW_CAPTURE' or asset.payload!=expected_asset.raw() or row['sha256']!=byte_digest(data) or row['bytes']!=len(data):raise Integrity('asset byte or provenance mismatch')
        return {'archive_sha256':h,'assets_verified':sum(r['status']=='BOUND_SOURCE_BYTES' for r in m['assets']),'assets_missing':sum(r['status']!='BOUND_SOURCE_BYTES' for r in m['assets']),'native_attachment_completeness':False}
    except (ValueError,TypeError,KeyError,OSError,zipfile.BadZipFile) as ex:raise Integrity('invalid archive proof') from ex

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--scope',required=True);p.add_argument('--conversation',action='append',required=True);p.add_argument('--taxonomy',required=True,type=Path);p.add_argument('--bindings',type=Path);p.add_argument('--private-dir',required=True,type=Path);p.add_argument('--authorize-local-copy-of-entire-archive',action='store_true');a=p.parse_args()
    if not a.authorize_local_copy_of_entire_archive:p.error('explicit permission required to retain the full archive')
    if a.archive.stat().st_size>MAX_ARCHIVE:p.error('archive exceeds validation size')
    result=run_archive(a.archive.read_bytes(),a.scope,a.conversation,json.loads(a.taxonomy.read_text()),LocalValidationTransport(a.private_dir),authorized=True,bindings=json.loads(a.bindings.read_text()) if a.bindings else None)
    print(json.dumps({k:v for k,v in result.items() if k not in ('results','source_manifest_event','asset_manifest_event')},ensure_ascii=False))
if __name__=='__main__':main()
