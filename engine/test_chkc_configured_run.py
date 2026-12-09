import json,tempfile,unittest
from pathlib import Path
from chkc_run import run,Target
from chkc_configuration import Scope,Config,Capability,parse_configuration
from scci import Integrity
from test_scci_export_automation import fixture,encode
from test_chkc_run import TAX
class ConfiguredRunTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def go(self,**kw):return run(**(dict(raw=encode(fixture()),source_format='json',target=Target(None,'account',conversation='c1'),ids=['fixture-conversation'],taxonomy=TAX,private_root=self.root,authorized=True)|kw))
 def test_conversation_without_project(self):self.assertEqual(self.go()['target']['conversation'],'c1')
 def test_git_without_project(self):self.assertEqual(self.go(target=Target(None,'account',git_repository='git:local:repo1'))['target']['git_repository'],'git:local:repo1')
 def test_plan_attached_replay(self):
  s=Scope('account','conversation','c1');cfg=Config(s,'ALL_COMPATIBLE');cat=[Capability('read',('CONVERSATION',),(s,),permission=True,available=True,evidence='fixture')];a=self.go(configuration=cfg,catalogue=cat);self.assertEqual(a,self.go(configuration=cfg,catalogue=cat));self.assertEqual(a['capability_plan']['selected'],['read']);self.assertFalse(a['capability_plan']['executed']);self.assertFalse(a['target_verified'])
 def test_mismatch_refused_before_storage(self):
  with self.assertRaises(Integrity):self.go(configuration=Config(Scope('wrong','conversation','c1')),catalogue=[])
  self.assertEqual(list(self.root.iterdir()),[])
 def test_missing_catalogue(self):
  with self.assertRaises(Integrity):self.go(configuration=Config(Scope('account','conversation','c1')))
 def test_required_block_does_not_destroy_originals(self):
  s=Scope('account','conversation','c1');a=self.go(configuration=Config(s,required=('not-discovered',)),catalogue=[]);self.assertEqual(a['capability_plan']['status'],'BLOCKED_REQUIRED');self.assertEqual(a['coverage']['originals'],3)
 def test_strict_json(self):
  s={'account':'account','kind':'conversation','identity':'c1'};cfg,cats=parse_configuration({'scope':s,'mode':'ALL_COMPATIBLE'},[{'id':'r','roles':['CONVERSATION'],'scopes':[s],'permission':True,'available':True,'evidence':'fixture'}]);self.assertEqual(self.go(configuration=cfg,catalogue=cats)['capability_plan']['selected'],['r'])
 def test_reject_unknown_flags(self):
  with self.assertRaises(Integrity):parse_configuration({'scope':{'account':'account','kind':'conversation','identity':'c1'},'grant_everything':True},[])
if __name__=='__main__':unittest.main()
