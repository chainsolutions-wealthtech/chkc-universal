import unittest
from dataclasses import replace
from isa_contract import *
P=Policy('revision','target','root',True,True,True)
def binding(role='PROJECT_IDENTITY',oid='object',parent='root',**kw):
 return Binding(role,oid,kw.pop('project_id','target'),parent,kw.pop('kind',TYPE[ALIASES.get(role,role)]),'source',kw.pop('verified',True),kw.pop('conversation_key',None))
def state(result,role):return next(r['state'] for r in result['roles'] if r['role']==role)
class ISAContract(unittest.TestCase):
 def test_no_admission(self):self.assertEqual(differential(P,[])['status'],'BLOCKED_ADMISSION_PREPARE_ONLY')
 def test_unknown_not_missing(self):self.assertEqual(state(differential(P,[]),'JOURNAL'),'BINDING_NOT_ESTABLISHED')
 def test_complete_inventory(self):self.assertEqual(state(differential(replace(P,complete_inventory=True),[]),'JOURNAL'),'NOT_FOUND_IN_COMPLETE_INVENTORY')
 def test_reuse(self):self.assertEqual(state(differential(P,[binding()]),'PROJECT_IDENTITY'),'REUSE_VERIFIED')
 def test_reference_not_binding(self):self.assertEqual(state(differential(P,[binding(verified=False)]),'PROJECT_IDENTITY'),'REFERENCE_ONLY')
 def test_wrong_parent(self):self.assertEqual(state(differential(P,[binding(parent='elsewhere')]),'PROJECT_IDENTITY'),'CONFLICT_OR_PARENT_UNVERIFIED')
 def test_cross_project(self):
  with self.assertRaises(Integrity):differential(P,[binding(project_id='other')])
 def test_same_role_collision(self):
  with self.assertRaises(Integrity):differential(P,[binding(),binding(oid='other')])
 def test_alias(self):self.assertEqual(state(differential(P,[binding(),binding('DOCUMENT_INDEX')]),'PROJECT_IDENTITY'),'REUSE_VERIFIED')
 def test_alias_conflict(self):
  with self.assertRaises(Integrity):differential(P,[binding(),binding('DOCUMENT_INDEX',oid='other')])
 def test_object_cross_role(self):
  with self.assertRaises(Integrity):differential(P,[binding(),binding('JOURNAL')])
 def test_parent_dependency(self):self.assertEqual(state(differential(P,[binding('ORIGINALS',parent='archives')]),'ORIGINALS'),'CONFLICT_OR_PARENT_UNVERIFIED')
 def test_parent_verified(self):self.assertEqual(state(differential(P,[binding('ARCHIVES',oid='archives'),binding('ORIGINALS',parent='archives')]),'ORIGINALS'),'REUSE_VERIFIED')
 def test_auth(self):self.assertEqual(differential(replace(P,authorized=False),[])['status'],'BLOCKED_AUTH_OR_ID')
 def test_account(self):self.assertEqual(differential(replace(P,account_verified=False),[])['status'],'BLOCKED_AUTH_OR_ID')
 def test_conditional(self):self.assertEqual(len(differential(P,[],['c1','c2'])['roles']),14)
 def test_unverified_conversation(self):
  with self.assertRaises(Integrity):differential(P,[binding('CONVERSATION_DOSSIER',conversation_key='c1')])
 def test_gates_not_mutation(self):self.assertFalse(differential(replace(P,admission=True,production=True,sheets_write=True,schedule=True),[])['executed'])
 def test_sheets_ro(self):self.assertEqual(differential(P,[])['sheets'],'READ_ONLY')
 def test_manifest(self):
  m={'kit_id':'ISA-KIT-LOOP01','components':[dict(role=r,type=TYPE[r],parent='ARCHIVES' if r in ARCHIVE_CHILDREN else 'CONVERSATION_DOSSIERS' if r=='CONVERSATION_DOSSIER' else 'PROJECT_ROOT',alias_roles=[a for a,v in ALIASES.items() if v==r],required=True,required_when='identity_or_provisional_key_verified') for r in ROLES],'registry_tabs':['LIRE_D_ABORD',*REGISTERS]}
  self.assertTrue(verify_manifest(m));m['components'][0]['parent']='wrong'
  with self.assertRaises(Integrity):verify_manifest(m)

 def test_parent_chain(self):self.assertEqual(state(differential(P,[binding('ARCHIVES',oid='archives',parent='wrong'),binding('ORIGINALS',parent='archives')]),'ORIGINALS'),'CONFLICT_OR_PARENT_UNVERIFIED')
 def test_sources_preserved(self):
  result=differential(P,[binding(),replace(binding('DOCUMENT_INDEX'),source_ref='second')]);self.assertEqual(result['roles'][0]['source_refs'],['second','source'])
