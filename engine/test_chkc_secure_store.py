import json, os, shutil, sqlite3, tempfile, unittest
from contextlib import closing
from pathlib import Path
from test_chkc_run import TAX
from test_scci_export_automation import fixture, encode
from test_scci_capture_adapters import archive
from scci import Denied, Integrity, Conflict
from chkc_run import run, Target
from scci_capture_store import LocalValidationTransport
from scci_capture_views import views
from scci_capture_adapters import verify_archive

class SecureStoreTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.key=os.urandom(32)
  self.raw=encode(fixture());self.target=Target('fixture-project','fixture-account','org/repo')
 def tearDown(self):self.tmp.cleanup()
 def go(self,**kw):return run(**(dict(raw=self.raw,source_format='json',target=self.target,ids=['fixture-conversation'],taxonomy=TAX,private_root=self.root,authorized=True,storage_key=self.key)|kw))
 def store(self,r):return LocalValidationTransport(self.root/r['local_scope_key'],storage_key=self.key)
 def test_ciphertext_and_exact_source(self):
  r=self.go();t=self.store(r);self.assertEqual(r['storage_profile'],'AES256_GCM_VALIDATION');self.assertEqual(t.read_blob('source-',r['source_sha256'],'.json'),self.raw)
  for p in t.directory.iterdir():
   if p.is_file():self.assertNotIn(b'Demande sans titre',p.read_bytes());self.assertNotIn(self.key,p.read_bytes())
  with closing(sqlite3.connect(t.db)) as c, c:self.assertTrue(all(isinstance(row[0],bytes) and row[0].startswith(b'CHKC1') for row in c.execute('SELECT line FROM journal')))
 def test_replay(self):self.assertEqual(self.go(),self.go())
 def test_wrong_key(self):
  r=self.go();self.assertRaises(Integrity,lambda:LocalValidationTransport(self.root/r['local_scope_key'],storage_key=os.urandom(32)))
 def test_missing_key(self):
  r=self.go();self.assertRaises(Denied,lambda:LocalValidationTransport(self.root/r['local_scope_key']))
 def test_bad_key(self):self.assertRaises(Denied,lambda:self.go(storage_key=b'x'))
 def test_legacy_rejected_no_overwrite(self):
  r=self.go(storage_key=None);p=self.root/r['local_scope_key'];original=(p/('source-'+r['source_sha256']+'.json')).read_bytes()
  self.assertRaises(Denied,self.go);self.assertEqual((p/('source-'+r['source_sha256']+'.json')).read_bytes(),original)
 def test_blob_tamper(self):
  r=self.go();t=self.store(r);p=t.directory/('source-'+r['source_sha256']+'.json');b=p.read_bytes();p.write_bytes(b[:-1]+bytes([b[-1]^1]));self.assertRaises(Integrity,lambda:views(t,r['source_manifest_event'],r['classification_policy']))
 def test_journal_tamper(self):
  r=self.go();t=self.store(r)
  with closing(sqlite3.connect(t.db)) as c, c:
   b=c.execute('SELECT line FROM journal WHERE seq=1').fetchone()[0];c.execute('UPDATE journal SET line=? WHERE seq=1',(b[:-1]+bytes([b[-1]^1]),))
  self.assertRaises(Integrity,t.read)
 def test_cross_scope_copy(self):
  r=self.go();p=self.root/r['local_scope_key'];dest=self.root/'different';shutil.copytree(p,dest)
  self.assertRaises(Integrity,lambda:LocalValidationTransport(dest,storage_key=self.key))
 def test_quiescent_restore(self):
  r=self.go();t=self.store(r);other=self.root/'restore';other.mkdir(mode=0o700);shutil.copytree(t.directory,other/t.directory.name);q=LocalValidationTransport(other/t.directory.name,storage_key=self.key)
  self.assertEqual(t.read(),q.read());self.assertEqual(self.go(private_root=other),r)
 def test_zip_and_binary(self):
  f=fixture();f[0]['mapping']['a']['message']['content']['parts'].append({'asset_pointer':'qa-asset'});raw=archive(f,[('files/a.bin',b'\x00\xff')]);r=self.go(raw=raw,source_format='zip',bindings={'qa-asset':'files/a.bin'});t=self.store(r);self.assertEqual(t.read_blob('archive-',r['archive_sha256'],'.zip'),raw);verify_archive(t,r['asset_manifest_event']);self.assertEqual(r['coverage']['assets_bound'],1)
 def test_blob_symlink(self):
  r=self.go();t=self.store(r);p=t.directory/('source-'+r['source_sha256']+'.json');other=t.directory/'other';p.rename(other);p.symlink_to(other);self.assertRaises(Integrity,lambda:t.read_blob('source-',r['source_sha256'],'.json'))
 def test_stale_revision(self):
  r=self.go();t=self.store(r);line=t.read().paragraphs[0];self.assertRaises(Conflict,lambda:t.append('0',line))
if __name__=='__main__':unittest.main()
