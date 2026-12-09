import json, tempfile, unittest
from pathlib import Path
from test_scci_export_automation import fixture, encode
from test_scci_capture_adapters import archive
from scci import Denied, Integrity
from chkc_run import run, Target, validate_taxonomy

TAX={'2':'Knowledge','2.4':'Classification des informations','6':'Continuité','6.4':'Conservation','6.4.5':'Conservation permanente'}
class ChkcRunTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.raw=encode(fixture());self.target=Target('fixture-project','fixture-account','org/repo');self.ids=['fixture-conversation']
 def tearDown(self):self.tmp.cleanup()
 def go(self,**kw):return run(**(dict(raw=self.raw,source_format='json',target=self.target,ids=self.ids,taxonomy=TAX,private_root=self.root,authorized=True)|kw))
 def test_no_consent_no_files(self):
  with self.assertRaises(Denied):self.go(authorized=False)
  self.assertEqual(list(self.root.iterdir()),[])
 def test_target_required(self):
  with self.assertRaises(Integrity):self.go(target=Target(None,'fixture-account',None))
 def test_repository_only(self):
  r=self.go(target=Target(None,"fixture-account","Org/Repo"));self.assertIsNone(r["target"]["project"]);self.assertEqual(r["target"]["repository"],"org/repo");self.assertFalse(r["target_verified"])
 def test_repository_case_replay(self):
  self.assertEqual(self.go(),self.go(target=Target("fixture-project","fixture-account","Org/Repo")))
 def test_invalid_repo(self):
  with self.assertRaises(Integrity):self.go(target=Target('p','a','../../evil'))
 def test_missing_parent(self):
  with self.assertRaises(Integrity):validate_taxonomy({'2.4':'Orphan'})
 def test_json_replay(self):
  first=self.go();second=self.go();self.assertEqual(first,second);self.assertEqual(first['coverage']['originals'],3);self.assertEqual(first['coverage']['mapped'],2);self.assertEqual(first['coverage']['gaps'],1);self.assertFalse(first['native_history_complete']);self.assertFalse(first['remote_effects']);self.assertFalse(first['target_verified'])
 def test_project_isolation(self):
  a=self.go();b=self.go(target=Target('another','fixture-account','org/repo'));self.assertNotEqual(a['local_scope_key'],b['local_scope_key']);self.assertEqual(len(list(self.root.iterdir())),2)
 def test_repository_isolation(self):
  a=self.go();b=self.go(target=Target('fixture-project','fixture-account','org/other'));self.assertNotEqual(a['local_scope_key'],b['local_scope_key'])
 def test_zip_bound_asset(self):
  f=fixture();f[0]['mapping']['a']['message']['content']['parts'].append({'asset_pointer':'qa-asset'});r=self.go(raw=archive(f,[('files/a.bin',b'\x00\xff')]),source_format='zip',bindings={'qa-asset':'files/a.bin'});self.assertEqual(r['coverage']['assets_bound'],1);self.assertEqual(r['coverage']['assets_missing'],0)
 def test_json_refuses_asset_bindings(self):
  with self.assertRaises(Integrity):self.go(bindings={'a':'b'})
 def test_no_content_in_receipt(self):
  r=self.go();self.assertNotIn('Demande sans titre',json.dumps(r,ensure_ascii=False));self.assertNotIn('Été',json.dumps(r,ensure_ascii=False))
 def test_invalid_format(self):
  with self.assertRaises(Integrity):self.go(source_format='pdf')
 def test_unselected_source_missing(self):
  with self.assertRaises(Integrity):self.go(ids=['absent'])
 def test_unsafe_root(self):
  public=self.root/'public';public.mkdir(mode=0o755)
  with self.assertRaises(Denied):self.go(private_root=public)
 def test_symlink_root(self):
  alias=self.root/'alias';alias.symlink_to(self.root,target_is_directory=True)
  with self.assertRaises(Denied):self.go(private_root=alias)
 def test_no_binding_from_unknown(self):
  with self.assertRaises(Integrity):self.go(target=Target('UNRESOLVED','account',None))
if __name__=='__main__':unittest.main()
