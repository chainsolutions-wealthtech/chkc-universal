"""Reproducible, read-only fixture integration from exported authorities.
Input authority files must be supplied by an authorized reader, never embedded in code.
"""
import argparse, json, tempfile, hashlib
from pathlib import Path
from scci_isa_integration import *
from isa_contract import Policy, Binding
from scci_capture_adapters import run_archive, EvidenceRouter
from scci_capture_store import LocalValidationTransport
from test_scci_capture_adapters import archive
from test_scci_export_automation import fixture

def run(central, manifest_file, qa, metadata_file):
    p=json.loads(metadata_file.read_text())
    t=load_taxonomy(central.read_text().splitlines()); m,e=load_manifest(manifest_file.read_text())
    q=verify_qa_receipt(Snapshot(p['qa_revision'],tuple(qa.read_text().splitlines())),p['qa_mission'],t)
    bindings=[Binding(b['role'],b['object_id'],QA_PROJECT,b['parent_id'],b['kind'],b['source_ref'],b['verified']) for b in p['bindings']]
    policy=Policy(p['manifest_revision'],QA_PROJECT,QA_ROOT,True,True,True)
    with tempfile.TemporaryDirectory() as d:
        f=fixture();f[0]['mapping']['a']['message']['content']['parts']=['FICTION : Conservation permanente',{'asset_pointer':'qa-asset'}]
        f[0]['mapping']['b']['message']['content']['parts']=['FICTION : Classification des informations']
        router=EvidenceRouter(t, lambda text,tax: {'node':'6.4.5','kind':'MSG','quote':text} if text=='FICTION : Conservation permanente' else {'node':'2.4','kind':'MSG','quote':text} if text=='FICTION : Classification des informations' else None,'synthetic-fixture-012')
        a=archive(f,[('files/a.bin',b'\x00\xff\x01')]);transport=LocalValidationTransport(d)
        args=dict(manifest=m,edition=e,taxonomy=t,policy=policy,bindings=bindings,source_ref=AUTHORITY,source_revision=p['central_revision'])
        r=run_archive(a,'qa-fiction-012',['fixture-conversation'],t,transport,authorized=True,bindings={'qa-asset':'files/a.bin'},router=router)
        before=transport.read();plan=project_verified_archive(transport,r['source_manifest_event'],router.policy,r['asset_manifest_event'],**args)
        transport=LocalValidationTransport(d);rr=run_archive(a,'qa-fiction-012',['fixture-conversation'],t,transport,authorized=True,bindings={'qa-asset':'files/a.bin'},router=router)
        assert transport.read()==before and rr==r
        assert plan==project_verified_archive(transport,r['source_manifest_event'],router.policy,r['asset_manifest_event'],**args)
        assert 'FICTION : Conservation permanente' not in json.dumps(plan,ensure_ascii=False)
    target=integration_plan(manifest=m,edition=e,taxonomy=t,policy=Policy(p['manifest_revision'],PROJECT,'UNRESOLVED'),source_ref=AUTHORITY,source_revision=p['central_revision'])
    return {'status':'READ_ONLY_VALIDATION','source_files':{k:hashlib.sha256(v.read_bytes()).hexdigest() for k,v in [('central_export',central),('manifest_export',manifest_file),('qa_export',qa)]},'target_reference':{'id':PROJECT,'native_membership_verified':False,'root_binding_verified':False,'plan_status':target['status']},'manifest_components':len(m['components']),'registry_tabs':len(m['registry_tabs']),'qa_previous_receipt':q,'qa_plan':plan,'replay_no_effect':True,'native_source':False,'production':False,'scope':'QA SYNTHETIC AND READ-ONLY DOCUMENTARY REFERENCES'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('central','manifest','qa','metadata'):p.add_argument('--'+k,type=Path,required=True)
    args=p.parse_args();print(json.dumps(run(args.central,args.manifest,args.qa,args.metadata),ensure_ascii=False,indent=2,sort_keys=True))
