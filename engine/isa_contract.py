"""Read-only ISA LOOP 01 integration planner. No copying, permissions or activation.
Uses the existing 13 roles and 15 projections; evidence is supplied by verified adapters.
This planner is a candidate extension of the same SCCI kernel, not an authority.
"""
from dataclasses import dataclass
from scci import Integrity, Denied
ROLES = ('PROJECT_IDENTITY','JOURNAL','CARTOGRAPHY','ARCHIVES','CONVERSATION_DOSSIERS','ORIGINALS','DELIVERABLES','EVIDENCE','VERSIONS','CONTEXT','CONTINUITY_REGISTERS','ARCHITECTURE','CONVERSATION_DOSSIER')
ALIASES={'DOCUMENT_INDEX':'PROJECT_IDENTITY','KNOWLEDGE_MODEL':'ARCHITECTURE'}
REGISTERS=('PROJET','RELATIONS','EVENEMENTS_ET_RECEPTIONS','CHECKPOINTS','SOURCES','DOCUMENTS','CONFIGURATION','CONTROLES','LOTS','ECARTS','CONVERSATIONS','LIENS_INDIVIDUELS','UNITES','COUVERTURE','PASSATIONS')
ARCHIVE_CHILDREN={'CONVERSATION_DOSSIERS','ORIGINALS','DELIVERABLES','EVIDENCE','VERSIONS'}
TYPE={r:('folder' if r=='ARCHIVES' or r in ARCHIVE_CHILDREN else 'copy_sheet' if r=='CONTINUITY_REGISTERS' else 'copy_doc_per_conversation' if r=='CONVERSATION_DOSSIER' else 'copy_doc') for r in ROLES}
@dataclass(frozen=True)
class Binding:
    role:str
    object_id:str
    project_id:str
    parent_id:str
    kind:str
    source_ref:str
    verified:bool=False
    conversation_key:str|None=None
@dataclass(frozen=True)
class Policy:
    manifest_revision:str
    project_id:str
    root_id:str
    authorized:bool=False
    identity_verified:bool=False
    account_verified:bool=False
    complete_inventory:bool=False
    admission:bool=False
    production:bool=False
    schedule:bool=False
    sheets_write:bool=False

def verify_manifest(manifest):
    if manifest.get('kit_id')!='ISA-KIT-LOOP01': raise Integrity('wrong kit')
    components=manifest.get('components',[])
    if len(components)!=13 or {c.get('role') for c in components}!=set(ROLES): raise Integrity('role drift')
    aliases={a:c['role'] for c in components for a in c.get('alias_roles',[])}
    if aliases!=ALIASES: raise Integrity('alias drift')
    for c in components:
        r=c['role'];parent='ARCHIVES' if r in ARCHIVE_CHILDREN else 'CONVERSATION_DOSSIERS' if r=='CONVERSATION_DOSSIER' else 'PROJECT_ROOT'
        if c.get('type')!=TYPE[r] or c.get('parent')!=parent: raise Integrity('type or parent drift')
        if r=='CONVERSATION_DOSSIER':
            if c.get('required_when')!='identity_or_provisional_key_verified':raise Integrity('conditional role drift')
        elif c.get('required') is not True:raise Integrity('required role drift')
    tabs=manifest.get('registry_tabs',[])
    if len(tabs)!=len(set(tabs)) or set(tabs)!=set(REGISTERS)|{'LIRE_D_ABORD'}:raise Integrity('registry drift')
    return True

def differential(policy,bindings,verified_conversations=()):
    if not policy.manifest_revision or not policy.project_id or not policy.root_id:raise Integrity('identity/manifest required')
    if not(policy.authorized and policy.identity_verified and policy.account_verified):return {'status':'BLOCKED_AUTH_OR_ID','roles':[],'executed':False}
    conv=set(verified_conversations);by={};objects={};sources={}
    for b in bindings:
        role=ALIASES.get(b.role,b.role)
        if role not in ROLES or not b.source_ref or not b.object_id:raise Integrity('invalid binding')
        if b.project_id!=policy.project_id:raise Integrity('cross-project binding')
        if role=='CONVERSATION_DOSSIER' and b.conversation_key not in conv:raise Integrity('unverified conversation binding')
        if role!='CONVERSATION_DOSSIER' and b.conversation_key is not None:raise Integrity('static role has conversation key')
        key=(role,b.conversation_key)
        if key in by and by[key]!=b:
            # Canonical/alias may describe exactly the same object and evidence.
            q=by[key]
            if (q.object_id,q.parent_id,q.kind,q.verified)!=(b.object_id,b.parent_id,b.kind,b.verified):raise Integrity('conflicting role binding')
        if b.object_id in objects and objects[b.object_id]!=key:raise Integrity('object bound to distinct roles')
        by[key]=b;objects[b.object_id]=key;sources.setdefault(key,set()).add(b.source_ref)
    roles=[];states={};expected=[(r,None) for r in ROLES[:-1]]+[(ROLES[-1],c) for c in sorted(conv)]
    for r,c in expected:
        b=by.get((r,c));parent=policy.root_id
        dependency='ARCHIVES' if r in ARCHIVE_CHILDREN else 'CONVERSATION_DOSSIERS' if r=='CONVERSATION_DOSSIER' else None
        if dependency:
            par=by.get((dependency,None));parent=par.object_id if par and states.get((dependency,None))=='REUSE_VERIFIED' else None
        if not b: state='NOT_FOUND_IN_COMPLETE_INVENTORY' if policy.complete_inventory else 'BINDING_NOT_ESTABLISHED'
        elif not b.verified:state='REFERENCE_ONLY'
        elif b.kind!=TYPE[r] or parent is None or b.parent_id!=parent:state='CONFLICT_OR_PARENT_UNVERIFIED'
        else:state='REUSE_VERIFIED'
        states[(r,c)]=state
        roles.append({'role':r,'conversation_key':c,'state':state,'object_id':b.object_id if b else None,'dependency':dependency,'source_refs':sorted(sources.get((r,c),set()))})
    return {'status':'PLAN_ONLY' if policy.admission and policy.production else 'BLOCKED_ADMISSION_PREPARE_ONLY','roles':roles,'sheets':'READ_ONLY' if not policy.sheets_write else 'SEPARATE_WRITE_GATE_REQUIRED','schedule':'CLOSED' if not policy.schedule else 'SEPARATE_ACTIVATION_GATE_REQUIRED','executed':False}
