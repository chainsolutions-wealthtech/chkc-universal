"""Read-only integration adapter for the existing ISA/SCCI kit.
No native chat access, production writes, new registers or scheduler.
"""
from __future__ import annotations
import base64, hashlib, json, re
from scci import AUTHORITY, QA_AUTHORITY, Snapshot, Integrity, Denied, sha, canonical
from isa_contract import verify_manifest, differential, REGISTERS
from scci_capture_views import views
from scci_capture_adapters import verify_archive

MODULE = 'ISA-L01-SCCI-CENTRAL-MODULE-001'
PROJECT = 'g-p-00000000000000000000000000000002'
QA_PROJECT = 'QA-ISA-B'
QA_ROOT = 'PUBLIC-FIXTURE-QA-ROOT'
V2_SIZE = 409
START = '1 — Compréhension du problème'
END = 'CONTRIB-007 — JOURNAL DE CONTRIBUTIONS'
LINE = re.compile(r'^([1-9]\d*(?:\.[1-9]\d*)*) — (\S.*)$')
REGISTRY_ROUTES = {
    'PROJET':'PROJECT_IDENTITY', 'CONVERSATIONS':'CARTOGRAPHY',
    'LIENS_INDIVIDUELS':'CARTOGRAPHY', 'RELATIONS':'ARCHITECTURE',
    'EVENEMENTS_ET_RECEPTIONS':'JOURNAL','CONTROLES':'CONTEXT','UNITES':'CONVERSATION_DOSSIER',
    'SOURCES':'ORIGINALS','DOCUMENTS':'ARCHIVES','LOTS':'CONTEXT',
    'CHECKPOINTS':'CONTEXT','COUVERTURE':'CONTEXT','PASSATIONS':'JOURNAL',
    'CONFIGURATION':'PROJECT_IDENTITY','ECARTS':'CONTEXT'
}

def load_taxonomy(paragraphs):
    """Use the already persisted index; no renumbering or title inference."""
    if paragraphs.count(START)!=1: raise Integrity('ambiguous index start')
    start=paragraphs.index(START)
    ends=[i for i,p in enumerate(paragraphs) if i>start and p.startswith(END)]
    if len(ends)!=1:raise Integrity('ambiguous index end')
    tax={}
    for p in paragraphs[start:ends[0]]:
        m=LINE.fullmatch(p)
        if not m or m[1] in tax:raise Integrity('invalid or duplicate index entry')
        n,t=m.groups()
        if '.' in n and n.rsplit('.',1)[0] not in tax:raise Integrity('missing or out-of-order parent')
        tax[n]=t
    if len(tax)!=V2_SIZE or sum('.' not in n for n in tax)!=6 or sum(n.count('.')==1 for n in tax)!=26 or max(n.count('.') for n in tax)!=4:raise Integrity('V2 shape mismatch')
    return tax

def load_manifest(text):
    marker='"kit_id": "ISA-KIT-LOOP01"'
    if text.count(marker)!=1:raise Integrity('ambiguous kit manifest')
    start=text.rfind('{',0,text.index(marker))
    if start<0:raise Integrity('manifest missing')
    manifest,_=json.JSONDecoder().raw_decode(text[start:]);verify_manifest(manifest)
    if manifest.get('release_state')!='DRAFT' or manifest.get('production_install_allowed') is not False:raise Denied('manifest drift: new review required')
    prefix='Paramètres de l’édition documentaire, distincts du JSON de distribution générale : '
    entries=[p[len(prefix):] for p in text.splitlines() if p.startswith(prefix)]
    if len(entries)!=1:raise Integrity('edition missing or ambiguous')
    edition=json.loads(entries[0])
    if edition.get('edition_id')!='ISA-L01-DOCS-ONLY-RELEASE-033' or edition.get('edition_state')!='PUBLIEE_INTERNE' or edition.get('scope')!='DOCS_ONLY' or edition.get('sheets_mode')!='READ_ONLY' or any(edition.get(k) is not False for k in ('sheets_projection_write_allowed','new_admissions_allowed','schedule_activation_allowed','production_install_allowed')):raise Denied('edition drift: new review required')
    return manifest,edition

def verify_qa_receipt(snapshot, mission, taxonomy):
    """Independently reparse prior synthetic connected receipt, never reemit it."""
    events=snapshot.events()
    r,k,v=[events.get(mission+'-'+s) for s in ('RAW_CAPTURE','KNOWLEDGE_CAPTURE','CAPTURE_VERIFY')]
    if not all((r,k,v)) or any(e.payload.get('fiction') is not True or e.source_ref!='QA-ISA-B-FICTION-ONLY' for e in (r,k,v)):raise Denied('not the authorized synthetic chain')
    try: b=base64.b64decode(r.payload['original'],validate=True)
    except (ValueError,TypeError,KeyError) as e:raise Integrity('invalid raw') from e
    h=hashlib.sha256(b).hexdigest()
    if len(b)!=r.payload['bytes'] or h!=r.payload['sha256'] or k.payload['raw_sha256']!=h or v.payload['raw_sha256']!=h or v.payload['knowledge_digest']!=k.digest:raise Integrity('QA chain payload mismatch')
    units=k.payload['units']
    if not isinstance(units,list) or not units:raise Integrity('no units')
    for u in units:
        if u['node'] not in taxonomy or not 0<=u['start']<u['end']<=len(b) or u['text'].encode()!=b[u['start']:u['end']]:raise Integrity('QA evidence mismatch')
    if r.payload.get('native_identity_verified') is not False or v.payload.get('global_history_complete') is not False:raise Integrity('synthetic scope changed')
    return {'event_ids':[e.event_id for e in (r,k,v)],'sha256':h,'bytes':len(b),'revision':snapshot.revision,'native_history_complete':False,'replay':'REUSE_NO_WRITE'}

def integration_plan(*, manifest, edition, taxonomy, policy, bindings=(), verified_conversations=(), source_ref, source_revision, view=None, asset_receipt=None):
    """Reference-only projection routing, not rows in the canonical registries.
    Caller must provide verified bindings; no content or excerpts in returned plan.
    No mutations even if admission is later opened: new reviewed adapter required.
    """
    verify_manifest(manifest)
    if manifest.get('release_state')!='DRAFT' or manifest.get('production_install_allowed') is not False or edition.get('edition_id')!='ISA-L01-DOCS-ONLY-RELEASE-033' or edition.get('scope')!='DOCS_ONLY' or any(edition.get(k) is not False for k in ('new_admissions_allowed','schedule_activation_allowed','production_install_allowed','sheets_projection_write_allowed')) or edition.get('sheets_mode')!='READ_ONLY':raise Denied('gate drift')
    if policy.production or policy.admission or policy.schedule or policy.sheets_write:raise Denied('this candidate cannot activate gates')
    if not source_ref or not source_revision:raise Integrity('source locator and revision required')
    if len(taxonomy)!=409 or any(not LINE.fullmatch(n+' — '+t) or ('.' in n and n.rsplit('.',1)[0] not in taxonomy) for n,t in taxonomy.items()):raise Integrity('V2 invalid')
    if policy.project_id!=QA_PROJECT and (bindings or verified_conversations or policy.identity_verified):raise Denied('only documented synthetic QA binding is validated in this candidate')
    if policy.project_id==QA_PROJECT and policy.root_id!=QA_ROOT:raise Denied('wrong synthetic root')
    d=differential(policy,bindings,verified_conversations)
    rolemap={r['role']:r for r in d['roles'] if r['conversation_key'] is None}
    result={'module':MODULE,'target_chatgpt_project_reference':PROJECT,'binding_scope':policy.project_id,'manifest_revision':policy.manifest_revision,'source_ref':source_ref,'source_revision':source_revision,'taxonomy_digest':sha(list(taxonomy.items())),'taxonomy_entries':len(taxonomy),'roles':d['roles'],'status':d['status'],'registries':[{'register':r,'route':REGISTRY_ROUTES[r],'support_id':rolemap.get(REGISTRY_ROUTES[r],{}).get('object_id') if rolemap.get(REGISTRY_ROUTES[r],{}).get('state')=='REUSE_VERIFIED' else None,'sheets':'READ_ONLY','effect':'NONE'} for r in REGISTERS], 'views':None,'native_history_complete':False,'semantic_certification':False,'executed':False,'production':False,'schedule':False}
    if view is not None:
        if view.get('native_history_complete') is not False or view.get('semantic_certification') is not False or view.get('projection_only') is not True:raise Integrity('scope mismatch')
        j=view['journal']; raw=[x['raw_event_id'] for x in j]
        if len(raw)!=len(set(raw)) or len(raw)!=view['raw_count']:raise Integrity('occurrence count mismatch')
        mapped=set();unit_refs=[]
        for n,rows in view['hierarchy'].items():
            if n not in taxonomy:raise Integrity('unknown taxonomy node')
            for row in rows:
                if row['source'] not in raw or row['unit']['node']!=n:raise Integrity('unbound unit')
                mapped.add(row['source']);unit_refs.append({'node':n,'source':row['source'],'revision':row['revision'],'unit_id':row['unit']['id']})
        gaps={x['source'] for x in view['unresolved']}
        if mapped&gaps or mapped|gaps!=set(raw) or any((x['status']=='MAPPED')!=(x['raw_event_id'] in mapped) for x in j):raise Integrity('coverage mismatch')
        result['views']={'source_sha256':view['source_sha256'],'source_manifest':view['manifest'],'policy':view['policy'],'originals':len(raw),'mapped':len(mapped),'gaps':len(gaps),'unit_refs':unit_refs,'unresolved_refs':sorted(gaps),'raw_refs':raw,'asset_receipt':asset_receipt}
    return result

def project_verified_archive(transport, manifest_id, policy_id, asset_manifest_id, **kwargs):
    receipt=verify_archive(transport,asset_manifest_id)
    asset=transport.read().events()[asset_manifest_id]
    m=json.loads(base64.b64decode(asset.payload['original'],validate=True))
    if m['source_manifest_event']!=manifest_id:raise Integrity('asset/source manifest mismatch')
    return integration_plan(view=views(transport,manifest_id,policy_id),asset_receipt=receipt,**kwargs)
