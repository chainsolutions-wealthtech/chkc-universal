import json, tempfile, unittest, copy
from scci import Integrity,Denied,Snapshot,sha
from isa_contract import Policy,Binding,ROLES,TYPE,ALIASES,REGISTERS,ARCHIVE_CHILDREN
from scci_isa_integration import *
from scci_capture_adapters import run_archive, EvidenceRouter
from scci_capture_store import LocalValidationTransport
from test_scci_capture_adapters import archive
from test_scci_export_automation import fixture

def taxonomy():
    out={}
    for i in range(1,7):
        out[str(i)]='Compréhension du problème' if i==1 else f'Fixture {i}'
        for j in range(1,6 if i<=2 else 5):out[f'{i}.{j}']=f'Rubrique {i}.{j}'
    # 6 roots, 26 main nodes. Parent order, five levels.
    out['1.1.1']='Tier 3';out['1.1.1.1']='Tier 4';out['1.1.1.1.1']='Tier 5'
    for i in range(1,375):out[f'1.2.{i}']=f'Fixture leaf {i}'
    assert len(out)==409
    return out

def manifest():
    return {'kit_id':'ISA-KIT-LOOP01','release_state':'DRAFT','production_install_allowed':False,'components':[dict(role=r,type=TYPE[r],parent='ARCHIVES' if r in ARCHIVE_CHILDREN else 'CONVERSATION_DOSSIERS' if r=='CONVERSATION_DOSSIER' else 'PROJECT_ROOT',alias_roles=[a for a,x in ALIASES.items() if x==r],**({'required_when':'identity_or_provisional_key_verified'} if r=='CONVERSATION_DOSSIER' else {'required':True})) for r in ROLES],'registry_tabs':['LIRE_D_ABORD',*REGISTERS]}

def edition():return dict(edition_id='ISA-L01-DOCS-ONLY-RELEASE-033',edition_state='PUBLIEE_INTERNE',scope='DOCS_ONLY',sheets_mode='READ_ONLY',sheets_projection_write_allowed=False,new_admissions_allowed=False,schedule_activation_allowed=False,production_install_allowed=False)

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tax=taxonomy();self.m=manifest();self.e=edition();self.policy=Policy('test-revision',QA_PROJECT,QA_ROOT,True,True,True)
        self.kw=dict(manifest=self.m,edition=self.e,taxonomy=self.tax,policy=self.policy,source_ref='fixture',source_revision='fixture-revision')
    def plan(self,**kw):return integration_plan(**(self.kw|kw))
    def lines(self):return [f'{n} — {t}' for n,t in self.tax.items()]+[END]
    def test_exact_taxonomy(self):self.assertEqual(load_taxonomy(self.lines()),self.tax)
    def test_duplicate_taxonomy(self):self.assertRaises(Integrity,load_taxonomy,[*self.lines()[:-1],self.lines()[1],END])
    def test_orphan(self):
        lines=self.lines();lines[1]='9.1 — Orphan';self.assertRaises(Integrity,load_taxonomy,lines)
    def test_truncation(self):self.assertRaises(Integrity,load_taxonomy,self.lines()[:-2]+[END])
    def test_edition_gate(self):self.e['schedule_activation_allowed']=True;self.assertRaises(Denied,self.plan)
    def test_production_gate(self):self.assertRaises(Denied,self.plan,policy=Policy('r',QA_PROJECT,QA_ROOT,production=True))
    def test_target_identity_unverified(self):
        p=self.plan(policy=Policy('r',PROJECT,'UNRESOLVED'));self.assertEqual(p['status'],'BLOCKED_AUTH_OR_ID');self.assertFalse(p['executed'])
    def test_no_project_binding_from_title(self):self.assertRaises(Denied,self.plan,policy=Policy('r',PROJECT,'fake',True,True,True))
    def test_no_wrong_qa_root(self):self.assertRaises(Denied,self.plan,policy=Policy('r',QA_PROJECT,'wrong'))
    def test_all_registry_routes(self):
        p=self.plan();self.assertEqual({r['register'] for r in p['registries']},set(REGISTERS));self.assertTrue(all(r['effect']=='NONE' and r['sheets']=='READ_ONLY' for r in p['registries']))
    def test_verified_journal_binding(self):
        b=Binding('JOURNAL','test-doc',QA_PROJECT,QA_ROOT,'copy_doc','test',True);p=self.plan(bindings=[b]);self.assertEqual(next(r for r in p['registries'] if r['register']=='EVENEMENTS_ET_RECEP TIONS'.replace(' ',''))['support_id'],'test-doc')
    def test_no_unverified_support(self):
        b=Binding('JOURNAL','test-doc',QA_PROJECT,QA_ROOT,'copy_doc','test',False);p=self.plan(bindings=[b]);self.assertIsNone(next(r for r in p['registries'] if r['register']=='EVENEMENTS_ET_RECEP TIONS'.replace(' ',''))['support_id'])
    def test_view_and_no_raw(self):
        with tempfile.TemporaryDirectory() as d:
            t=LocalValidationTransport(d);f=fixture();f[0]['mapping']['a']['message']['content']['parts']=['DO NOT COPY THIS PRIVATE ORIGINAL']
            router=EvidenceRouter(self.tax,lambda p,t:{'node':'1.1','kind':'MSG','quote':p},'synthetic-fixture')
            r=run_archive(archive(f),'fiction',['fixture-conversation'],self.tax,t,authorized=True,router=router)
            before=t.read();p=project_verified_archive(t,r['source_manifest_event'],router.policy,r['asset_manifest_event'],**self.kw)
            self.assertEqual(p['views']['originals'],3);self.assertEqual(p['views']['mapped'],3);self.assertNotIn('DO NOT COPY',json.dumps(p));self.assertEqual(before,t.read());self.assertEqual(p,project_verified_archive(t,r['source_manifest_event'],router.policy,r['asset_manifest_event'],**self.kw))
    def test_view_fabricated_full_history_rejected(self):self.assertRaises(Integrity,self.plan,view={'native_history_complete':True})
    def test_manifest_structure_drift(self):self.m['components'].pop();self.assertRaises(Integrity,self.plan)
    def test_parent_binding_cross_project(self):self.assertRaises(Integrity,self.plan,bindings=[Binding('JOURNAL','wrong','other',QA_ROOT,'copy_doc','test',True)])

if __name__=='__main__':unittest.main()
