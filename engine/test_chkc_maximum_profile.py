import unittest
from chkc_configuration import Capability, Scope, Config, plan, parse_configuration

S=Scope('fixture-account','CONVERSATION','fixture-thread')
OTHER=Scope('other-account','CONVERSATION','fixture-thread')
def cap(name, *, scope=S, effect='READ', permission=True, available=True, evidence='fixture-observation', needs=()):
    return Capability(name,('CONVERSATION',),(scope,),needs,effect,permission,available,evidence)

class MaximumProfileTests(unittest.TestCase):
    def test_default_selects_all_compatible(self):
        p=plan(Config(S),[cap('native:a'),cap('native:b')]);self.assertEqual(p['mode'],'ALL_COMPATIBLE');self.assertEqual(p['selected'],['native:a','native:b'])
    def test_future_capability_without_schema_change(self):
        p=plan(Config(S),[cap('provider:new-capability')]);self.assertEqual(p['selected'],['provider:new-capability'])
    def test_default_never_enlarges_effects(self):
        p=plan(Config(S),[cap('r'),cap('w',effect='WRITE'),cap('x',effect='EXECUTE'),cap('s',effect='SCHEDULE')]);self.assertEqual(p['selected'],['r']);self.assertTrue(all(p['excluded'][k]=='EFFECT_NOT_ALLOWED' for k in ('w','x','s')))
    def test_denials_not_overridden(self):
        p=plan(Config(S),[cap('other',scope=OTHER),cap('denied',permission=False),cap('unavailable',available=False),cap('unobserved',evidence='')]);self.assertEqual(p['selected'],[]);self.assertEqual(p['excluded'],{'denied':'PERMISSION_NOT_VERIFIED','other':'SCOPE_MISMATCH','unavailable':'UNAVAILABLE','unobserved':'UNOBSERVED'})
    def test_explicit_modes_override_default(self):
        cats=[cap('a'),cap('b')];self.assertEqual(plan(Config(S,'AUTO',relevant=('b',)),cats)['selected'],['b']);self.assertEqual(plan(Config(S,'NONE'),cats)['selected'],[]);self.assertEqual(plan(Config(S,'CUSTOM',include=('a',)),cats)['selected'],['a'])
    def test_exclusion_and_dependency(self):
        p=plan(Config(S,exclude=('a',)),[cap('a'),cap('b',needs=('a',)),cap('c')]);self.assertEqual(p['selected'],['c']);self.assertEqual(p['excluded']['b'],'DEPENDENCY_BLOCKED')
    def test_transport_parser_defaults(self):
        cfg,caps=parse_configuration({'scope':{'account':S.account,'kind':S.kind,'identity':S.identity}},[]);self.assertEqual(cfg.mode,'ALL_COMPATIBLE');self.assertEqual(cfg.allowed_effects,('READ',));self.assertFalse(cfg.scope_verified);self.assertFalse(plan(cfg,caps)['executed'])

if __name__=='__main__':unittest.main()
