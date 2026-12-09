import io, json, tempfile, unittest, zipfile, base64
from pathlib import Path
from scci import Integrity,Denied
from scci_capture_store import LocalValidationTransport
from scci_export_automation import export_items
from scci_capture_adapters import EvidenceRouter,run_archive,read_zip,verify_archive
from test_scci_export_automation import fixture,encode

def archive(f,extra=(),name='conversations.json'):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w') as z:
        z.writestr(name,encode(f))
        for n,d in extra:z.writestr(n,d)
    return b.getvalue()

class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.p=Path(self.tmp.name);self.t=LocalValidationTransport(self.p);self.tax={'2.4':'Classification des informations','6.4.5':'Conservation permanente'};self.f=fixture();self.ids=['fixture-conversation'];self.scope='fixture-011'
        self.f[0]['mapping']['a']['message']['content']['parts']=['Conservation permanente des réponses',{'asset_pointer':'fixture-asset'}]
    def tearDown(self):self.tmp.cleanup()
    def run_it(self,bindings=None,raw=None,router=None):return run_archive(raw or archive(self.f,[('files/a.bin',b'\x00\xff\x01')]),self.scope,self.ids,self.tax,self.t,authorized=True,bindings=bindings,router=router)
    def test_attachment_exact_and_replay(self):
        b={'fixture-asset':'files/a.bin'};r=self.run_it(b);self.assertEqual((r['assets_bound'],r['assets_missing']),(1,0));events=self.t.read().events();m=json.loads(base64.b64decode(events[r['asset_manifest_event']].payload['original']));e=events[m['assets'][0]['asset_event']];self.assertEqual(base64.b64decode(e.payload['original']),b'\x00\xff\x01');before=self.t.read();self.t=LocalValidationTransport(self.p);self.assertEqual(r,self.run_it(b));self.assertEqual(before,self.t.read())
    def test_missing_asset_explicit(self):self.assertEqual(self.run_it()['assets_missing'],1)
    def test_undeclared_asset_rejected(self):self.assertRaises(Integrity,lambda:self.run_it({'unrelated':'files/a.bin'}));self.assertEqual(self.t.read().revision,'0')
    def test_missing_member_rejected(self):self.assertRaises(Integrity,lambda:self.run_it({'fixture-asset':'missing'}));self.assertEqual(self.t.read().revision,'0')
    def test_unsafe_path_rejected(self):self.assertRaises(Integrity,lambda:self.run_it(raw=archive(self.f,[('../escape',b'x')])));self.assertEqual(self.t.read().revision,'0')
    def test_explicit_permission(self):self.assertRaises(Denied,lambda:run_archive(archive(self.f),self.scope,self.ids,self.tax,self.t))
    def test_whole_archive_preserved(self):
        raw=archive(self.f,[('files/a.bin',b'abc')]);r=self.run_it(raw=raw);self.assertEqual((self.p/('archive-'+r['archive_sha256']+'.zip')).read_bytes(),raw)
    def test_evidence_grounded(self):
        i=export_items(encode(self.f),self.scope,self.ids)[1];u=EvidenceRouter(self.tax)(i);self.assertEqual((u[0]['node'],u[0]['status'],u[1]['status']),('6.4.5','CLASSIFIED','GAP'));self.assertEqual(json.loads(u[0]['text'])['exact_excerpt'],i.content['content']['parts'][0])
    def test_provider_valid(self):
        i=export_items(encode(self.f),self.scope,self.ids)[1];r=EvidenceRouter(self.tax,lambda p,t:{'node':'2.4','kind':'REQ','quote':p},'fixture-model-v1');self.assertEqual(r(i)[0]['kind'],'REQ')
    def test_provider_hallucination_rejected(self):
        i=export_items(encode(self.f),self.scope,self.ids)[1];r=EvidenceRouter(self.tax,lambda p,t:{'node':'2.4','kind':'REQ','quote':'invented'},'fixture-model-v1');self.assertRaises(Integrity,lambda:r(i))
    def test_provider_unknown_node(self):
        i=export_items(encode(self.f),self.scope,self.ids)[1];r=EvidenceRouter(self.tax,lambda p,t:{'node':'99','kind':'REQ','quote':p},'fixture-model-v1');self.assertRaises(Integrity,lambda:r(i))
    def test_provider_identity_required(self):self.assertRaises(Integrity,lambda:EvidenceRouter(self.tax,lambda *a:None))
    def test_provider_failure_raw_survives(self):
        def fail(*a):raise RuntimeError('fixture failure')
        r=EvidenceRouter(self.tax,fail,'fixture-failure');self.assertRaises(RuntimeError,lambda:self.run_it(router=r));self.assertTrue(list(self.p.glob('archive-*.zip')));self.assertEqual(sum(e.stage=='RAW_CAPTURE' for e in self.t.read().events().values()),4)
    def test_ambiguous_classification_abstains(self):
        i=export_items(encode(self.f),self.scope,self.ids)[1];r=EvidenceRouter({'2.4':'Conservation permanente','6.4.5':'Conservation permanente'});self.assertEqual(r(i)[0]['status'],'GAP')
    def test_invalid_archive(self):self.assertRaises(Integrity,lambda:read_zip(b'not a zip'))
    def test_duplicate_path(self):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('ignore');raw=archive(self.f,[('a',b'1'),('a',b'2')]);self.assertRaises(Integrity,lambda:read_zip(raw))

    def test_verify_archive_after_restart(self):
        r=self.run_it({'fixture-asset':'files/a.bin'});self.t=LocalValidationTransport(self.p);self.assertEqual(verify_archive(self.t,r['asset_manifest_event'])['assets_verified'],1)
    def test_verify_archive_tamper(self):
        r=self.run_it({'fixture-asset':'files/a.bin'});(self.p/('archive-'+r['archive_sha256']+'.zip')).write_bytes(b'tampered');self.assertRaises(Integrity,lambda:verify_archive(self.t,r['asset_manifest_event']))
