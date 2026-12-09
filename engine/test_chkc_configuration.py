import unittest
from chkc_run import Target
from chkc_configuration import Capability, Scope, Config, plan, stable_scope
from scci import Integrity

S=Scope('account','conversation','c1')
P=Scope('account','project','p1')
G=Scope('account','github','org/repo')
L=Scope('account','git','git:local:repo1')
def cap(name, *, scopes=(S,), needs=(), effect='READ', permission=True, available=True, evidence='observed:test', roles=('CONVERSATION','PROJECT','GITHUB','GIT')):
 return Capability(name, roles, scopes, needs, effect, permission, available, evidence)
class ConfigurationTests(unittest.TestCase):
 def test_standalone_conversation(self):self.assertEqual(Target(None,'a',conversation='c1').validated()['conversation'],'c1')
 def test_generic_git(self):self.assertEqual(Target(None,'a',git_repository='git:local:repo1').validated()['git_repository'],'git:local:repo1')
 def test_legacy_scope_unchanged(self):self.assertEqual(Target('p','a','Org/Repo').validated(),{'project':'p','account':'a','repository':'org/repo'})
 def test_all_compatible(self):
  x=plan(Config(S,'ALL_COMPATIBLE'),[cap('read'),cap('other',scopes=(P,)),cap('unavailable',available=False),cap('write',effect='WRITE')]);self.assertEqual(x['selected'],['read']);self.assertEqual(x['excluded']['other'],'SCOPE_MISMATCH');self.assertEqual(x['excluded']['write'],'EFFECT_NOT_ALLOWED')
 def test_explicit_write_requires_permission_and_verified_scope(self):
  x=plan(Config(S,'CUSTOM',('w',),allowed_effects=('READ','WRITE'),scope_verified=True),[cap('w',effect='WRITE',permission=False)]);self.assertEqual(x['excluded']['w'],'PERMISSION_NOT_VERIFIED');self.assertEqual(x['status'],'BLOCKED_REQUIRED')
 def test_no_scope_no_write(self):self.assertEqual(plan(Config(S,'CUSTOM',('w',),allowed_effects=('READ','WRITE')),[cap('w',effect='WRITE')])['excluded']['w'],'SCOPE_NOT_VERIFIED')
 def test_no_evidence(self):self.assertEqual(plan(Config(S),[cap('a',evidence='')])['excluded']['a'],'UNOBSERVED')
 def test_dependencies_in_order(self):self.assertEqual(plan(Config(S,'CUSTOM',('b',)),[cap('b',needs=('a',)),cap('a')])['selected'],['a','b'])
 def test_missing_dependency(self):self.assertEqual(plan(Config(S,'CUSTOM',('b',)),[cap('b',needs=('a',))])['status'],'BLOCKED_REQUIRED')
 def test_excluded_dependency(self):self.assertEqual(plan(Config(S,'CUSTOM',('b',),exclude=('a',)),[cap('b',needs=('a',)),cap('a')])['excluded']['b'],'DEPENDENCY_BLOCKED')
 def test_cycle(self):self.assertEqual(plan(Config(S,'CUSTOM',('a',)),[cap('a',needs=('b',)),cap('b',needs=('a',))])['status'],'BLOCKED_REQUIRED')
 def test_duplicate_catalogue(self):
  with self.assertRaises(Integrity):plan(Config(S),[cap('a'),cap('a')])
 def test_unknown_selection(self):self.assertEqual(plan(Config(S,'CUSTOM',('absent',)),[])['excluded']['absent'],'NOT_DISCOVERED')
 def test_all_not_all_permissions(self):self.assertFalse(plan(Config(S,'ALL_COMPATIBLE'),[cap('a')])['executed'])
 def test_cross_account(self):self.assertEqual(plan(Config(S),[cap('a',scopes=(Scope('other','conversation','c1'),))])['excluded']['a'],'SCOPE_MISMATCH')
 def test_github_and_git_distinct(self):self.assertNotEqual(stable_scope(G),stable_scope(L))
 def test_conversation_and_project_distinct(self):self.assertNotEqual(stable_scope(S),stable_scope(P))
 def test_github_normalized(self):self.assertEqual(stable_scope(G),stable_scope(Scope('account','github','Org/Repo')))
 def test_deny_unsupported_effects(self):
  with self.assertRaises(Integrity):plan(Config(S,allowed_effects=('ADMIN',)),[])
 def test_required_even_auto(self):self.assertEqual(plan(Config(S,required=('absent',)),[])['status'],'BLOCKED_REQUIRED')
 def test_none(self):self.assertEqual(plan(Config(S,'NONE'),[cap('a')])['selected'],[])
 def test_read_only_profile(self):self.assertEqual(plan(Config(S,'CUSTOM',('w',),allowed_effects=('READ','WRITE'),scope_verified=True,read_only=True),[cap('w',effect='WRITE')])['excluded']['w'],'READ_ONLY')
 def test_pure_receipt(self):
  x=plan(Config(S),[cap('a')]);self.assertFalse(x['executed']);self.assertFalse(x['remote_effects']);self.assertFalse(x['certified'])
 def test_capability_kind(self):self.assertEqual(plan(Config(S),[cap('a',roles=('GIT',))])['excluded']['a'],'KIND_MISMATCH')
 def test_auto_requires_relevance(self):self.assertEqual(plan(Config(S,'AUTO'),[cap('a'),cap('b')])['selected'],[])
 def test_auto_selected_by_relevance(self):self.assertEqual(plan(Config(S,'AUTO',relevant=('b',)),[cap('a'),cap('b')])['selected'],['b'])
 def test_unknown_scope_kind(self):
  with self.assertRaises(Integrity):stable_scope(Scope('a','global','x'))
 def test_conflicting_configuration(self):
  with self.assertRaises(Integrity):plan(Config(S,'CUSTOM',('a',),exclude=('a',)),[cap('a')])
if __name__=='__main__':unittest.main()
