"""CHKC local entry point: composition of the existing SCCI engine, no network.
A declared target is a routing hint, not proof of native identity or authorization.
The entire supplied export is retained in owner-only validation storage; optional AES-GCM profile.
"""
from dataclasses import dataclass
from pathlib import Path
import argparse, json, os, re, stat
from scci import Denied, Integrity, sha
from scci_capture_store import LocalValidationTransport
from scci_capture_adapters import EvidenceRouter, run_archive, verify_archive, MAX_ARCHIVE
from scci_export_automation import run_export, MAX_BYTES
from scci_capture_views import views, persist_views

@dataclass(frozen=True)
class Target:
    project: str | None
    account: str
    repository: str | None = None
    conversation: str | None = None
    git_repository: str | None = None

    def validated(self):
        def valid(s):
            return isinstance(s,str) and bool(s.strip()) and s == s.strip() and len(s)<=512 and not any(ord(c)<32 for c in s) and s.upper() not in {'UNKNOWN','UNRESOLVED','NON_ETABLI','NONE','NULL'}
        if not valid(self.account) or (self.project is not None and not valid(self.project)):
            raise Integrity('explicit account and valid declared project required')
        repo=self.repository
        if repo is not None:
            if not isinstance(repo,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}',repo) or repo.split('/')[1] in ('.','..'):
                raise Integrity('repository must be owner/name')
            repo=repo.lower()
        for v in (self.conversation,self.git_repository):
            if v is not None and not valid(v):raise Integrity('invalid declared conversation or Git identity')
        if self.project is None and repo is None and self.conversation is None and self.git_repository is None:raise Integrity('declared project, conversation or repository required')
        d={'project':self.project,'account':self.account,'repository':repo}
        if self.conversation is not None:d['conversation']=self.conversation
        if self.git_repository is not None:d['git_repository']=self.git_repository
        return d

def validate_taxonomy(taxonomy):
    if not isinstance(taxonomy,dict) or not taxonomy:raise Integrity('existing taxonomy required')
    for key,title in taxonomy.items():
        if not isinstance(key,str) or not re.fullmatch(r'[1-9]\d*(?:\.[1-9]\d*)*',key) or not isinstance(title,str) or not title.strip():raise Integrity('invalid taxonomy node')
        if '.' in key and key.rsplit('.',1)[0] not in taxonomy:raise Integrity('missing taxonomy parent')
    return dict(sorted(taxonomy.items(),key=lambda kv:tuple(map(int,kv[0].split('.')))))

def _private_root(root):
    p=Path(root).expanduser().absolute()
    if p.resolve()!=p or not p.is_dir() or p.stat().st_uid!=os.getuid() or stat.S_IMODE(p.stat().st_mode)&0o077:raise Denied('existing owner-only directory required; no symlink')
    return p

def run(*,raw,source_format,target,ids,taxonomy,private_root,authorized=False,bindings=None,member='conversations.json',configuration=None,catalogue=None,storage_key=None):
    if authorized is not True:raise Denied('explicit consent to local retention of entire supplied export required')
    if not isinstance(target,Target):raise Integrity('declared target required')
    declared=target.validated();tax=validate_taxonomy(taxonomy)
    if (configuration is None)!=(catalogue is None):raise Integrity('configuration and observed catalogue must be supplied together')
    capability_plan=None
    if configuration is not None:
        from chkc_configuration import plan_for_target
        capability_plan=plan_for_target(declared,configuration,catalogue)
    if not isinstance(ids,(list,tuple)) or not ids or any(not isinstance(i,str) or not i.strip() for i in ids) or len(set(ids))!=len(ids):raise Integrity('explicit unique selection required')
    if source_format not in ('json','zip') or not isinstance(raw,bytes):raise Integrity('JSON or ZIP bytes required')
    if len(raw)>(MAX_BYTES if source_format=='json' else MAX_ARCHIVE):raise Denied('source too large for validation adapter')
    if source_format=='json' and bindings:raise Integrity('asset bindings require ZIP input')
    root=_private_root(private_root);scope_key=sha(['chkc-local-v1',declared]);store=LocalValidationTransport(root/scope_key,storage_key=storage_key)
    router=EvidenceRouter(tax)
    if source_format=='zip':
        result=run_archive(raw,scope_key,list(ids),tax,store,authorized=True,bindings=bindings,router=router,member=member)
        verify_archive(store,result['asset_manifest_event'])
    else:
        result=run_export(raw,scope_key,list(ids),list(tax),store,authorized=True,classifier=router)
    projection=persist_views(store,result['source_manifest_event'],router.policy)
    v=views(store,result['source_manifest_event'],router.policy)
    mapped=sum(x['status']=='MAPPED' for x in v['journal']);gaps=len(v['unresolved'])
    if mapped+gaps!=v['raw_count'] or v['raw_count']!=result['raw_persisted']:raise Integrity('coverage mismatch')
    # Reference-only receipt; the private store contains the actual projections and original bytes.
    receipt={'capability':'CHKC_UNIVERSAL','mode':'LOCAL_VALIDATION_ONLY','target':declared,'target_verified':False,'local_scope_key':scope_key,'source_format':source_format,'source_sha256':result['source_sha256'],'archive_sha256':result.get('archive_sha256'),'taxonomy_sha256':sha(list(tax.items())),'classification_policy':router.policy,'source_manifest_event':result['source_manifest_event'],'asset_manifest_event':result.get('asset_manifest_event'),'coverage':{'originals':v['raw_count'],'mapped':mapped,'gaps':gaps,'assets_bound':result.get('assets_bound'),'assets_missing':result.get('assets_missing')},'projections':projection,'native_history_complete':False,'semantic_certification':False,'remote_effects':False,'production':False,'checkpoint':{'status':'SOURCE_BOUNDED_VERIFIED','journal_revision':store.read().revision,'next_action':'REVIEW_GAPS_AND_RESOLVE_AUTHORIZED_TARGET'}}
    if store.encrypted:receipt['storage_profile']='AES256_GCM_VALIDATION'
    if capability_plan is not None:receipt['capability_plan']=capability_plan
    return receipt

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=Path);p.add_argument('--format',choices=('json','zip'),required=True);p.add_argument('--project');p.add_argument('--repository');p.add_argument('--target-conversation');p.add_argument('--git-repository');p.add_argument('--account',required=True);p.add_argument('--conversation',action='append',required=True);p.add_argument('--taxonomy',type=Path,required=True);p.add_argument('--private-root',type=Path,required=True);p.add_argument('--bindings',type=Path);p.add_argument('--member',default='conversations.json');p.add_argument('--capabilities-config',type=Path);p.add_argument('--observed-catalogue',type=Path);p.add_argument('--storage-key-file',type=Path);p.add_argument('--authorize-local-copy-of-entire-export',action='store_true');a=p.parse_args()
    if not a.authorize_local_copy_of_entire_export:p.error('explicit local retention consent required')
    if a.source.stat().st_size>(MAX_BYTES if a.format=='json' else MAX_ARCHIVE):p.error('source too large for validation adapter')
    from scci_export_automation import _unique, _bad_constant
    def read_json(path):return json.loads(path.read_text(encoding='utf-8'),object_pairs_hook=_unique,parse_constant=_bad_constant)
    cfg=caps=None
    if bool(a.capabilities_config)!=bool(a.observed_catalogue):p.error('both configuration and catalogue required')
    if a.capabilities_config:
        from chkc_configuration import parse_configuration
        cfg,caps=parse_configuration(read_json(a.capabilities_config),read_json(a.observed_catalogue))
    storage_key=None
    if a.storage_key_file:
        fd=os.open(a.storage_key_file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:p.error('unsafe key file')
            storage_key=f.read(33)
        if len(storage_key)!=32:p.error('expected 32 raw key bytes')
    r=run(raw=a.source.read_bytes(),source_format=a.format,target=Target(a.project,a.account,a.repository,a.target_conversation,a.git_repository),ids=a.conversation,taxonomy=read_json(a.taxonomy),private_root=a.private_root,authorized=True,bindings=read_json(a.bindings) if a.bindings else None,member=a.member,configuration=cfg,catalogue=caps,storage_key=storage_key)
    print(json.dumps(r,ensure_ascii=False,indent=2,sort_keys=True))

if __name__=='__main__':main()
