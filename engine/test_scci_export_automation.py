import json, tempfile, unittest, os, hashlib, base64
from pathlib import Path
from scci import Journal, Integrity, Denied, Conflict, Event, discover_missions
from scci_capture import Occurrence, Capture
from scci_capture_store import LocalValidationTransport
from scci_export_automation import export_items, run_export, HeadingRouter, RevisionCapture, parse_with_spans


def fixture():
    def msg(i,role,text):return {'id':i,'author':{'role':role},'create_time':1700000000,'content':{'parts':[text]},'metadata':{'opaque':{'a':1}}}
    return [{'id':'fixture-conversation','mapping':{
        'root':{'id':'root','parent':None,'children':['user'],'message':None},
        'user':{'id':'user','parent':'root','children':['a','b'],'message':msg('u','user','Demande sans titre')},
        'a':{'id':'a','parent':'user','children':[],'message':msg('a1','assistant','# 6.4.5 — Été 🧪\r\ntexte')},
        'b':{'id':'b','parent':'user','children':[],'message':msg('b1','assistant','# 2.4 — Autre branche')}
    },'current_node':'a'}]

def encode(x):return json.dumps(x,ensure_ascii=False,indent=2).encode()
class AutoTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.p=Path(self.tmp.name);self.t=LocalValidationTransport(self.p);self.raw=encode(fixture());self.nodes=['2.4','6.4.5'];self.ids=['fixture-conversation']
    def tearDown(self):self.tmp.cleanup()
    def run_it(self,**kwargs):return run_export(self.raw,'fixture-account',self.ids,self.nodes,self.t,authorized=True,**kwargs)
    def events(self):return self.t.read().events()
    def test_exact_bytes_and_branches(self):
        items=export_items(self.raw,'fixture-account',self.ids);self.assertEqual([i.occurrence.message for i in items],['u','a1','b1']);self.assertIn('Été 🧪'.encode(),items[1].occurrence.original);self.assertIn(items[1].occurrence.original,self.raw);self.assertFalse(items[1].occurrence.native_identity_verified)
        result=self.run_it();self.assertEqual((result['raw_persisted'],result['mapped'],result['gaps']),(3,2,1));self.assertFalse(result['native_history_complete']);self.assertEqual((self.p/('source-'+result['source_sha256']+'.json')).read_bytes(),self.raw)
        for i in items:self.assertEqual(base64.b64decode(self.events()[i.occurrence.key+'-RAW_CAPTURE'].payload['original']),i.occurrence.original)
    def test_repeat_and_restart(self):
        self.run_it();before=self.t.read();self.t=LocalValidationTransport(self.p);self.run_it();self.assertEqual(before,self.t.read())
    def test_original_source_immutable(self):
        r=self.run_it();f=self.p/('source-'+r['source_sha256']+'.json');f.write_bytes(b'changed');with_error=lambda:self.run_it();self.assertRaises(Integrity,with_error)
    def test_revision_no_raw_duplicate(self):
        self.run_it();before=self.events();
        class R(HeadingRouter):
            def __init__(self,n):super().__init__(n);self.policy='fixture-policy-v2'
            def __call__(self,i):
                u=super().__call__(i);u[0]['status']='CLASSIFIED';u[0]['text']='fixture second classification';return u
        r=self.run_it(classifier=R(self.nodes));self.assertEqual(r['mapped'],3);after=self.events();self.assertTrue(all(after[k]==v for k,v in before.items()));self.assertEqual(sum(e.stage=='RAW_CAPTURE' for e in after.values()),4);self.assertEqual(sum(e.stage=='KNOWLEDGE_REVISION' for e in after.values()),6)
        b=self.t.read();self.run_it(classifier=R(self.nodes));self.assertEqual(b,self.t.read())
    def test_multiple_gaps_retained(self):
        self.run_it();
        class R(HeadingRouter):
            def __init__(self,n):super().__init__(n);self.policy='gap-v2'
            def __call__(self,i):u=super().__call__(i);u[0]['status']='GAP';u[0]['text']='new unresolved fixture';return u
        self.run_it(classifier=R(self.nodes));self.assertEqual(sum(e.stage=='KNOWLEDGE_REVISION' and e.payload['coverage']=='PARTIAL_EXPLICIT_GAPS' for e in self.events().values()),4)
    def test_raw_before_classifier_crash(self):
        class R:
            policy='crash-fixture'
            def __call__(self,i):raise RuntimeError('interrupted')
        self.assertRaises(RuntimeError,lambda:self.run_it(classifier=R()));self.assertEqual(sum(e.stage=='RAW_CAPTURE' for e in self.events().values()),4);self.t=LocalValidationTransport(self.p);self.assertEqual(self.run_it()['mapped'],2)
    def test_invalid_export_no_effect(self):
        self.raw=b'[{"id":"a","id":"b"}]';self.assertRaises(Integrity,self.run_it);self.assertEqual(self.t.read().revision,'0');self.assertEqual(list(self.p.glob('source-*')),[])
    def test_bad_parent(self):
        f=fixture();f[0]['mapping']['a']['parent']='absent';self.raw=encode(f);self.assertRaises(Integrity,self.run_it)
    def test_cycle(self):
        f=fixture();f[0]['mapping']['root']['parent']='a';self.raw=encode(f);self.assertRaises(Integrity,self.run_it)
    def test_bad_children(self):
        f=fixture();f[0]['mapping']['user']['children']=['a'];self.raw=encode(f);self.assertRaises(Integrity,self.run_it)
    def test_scope_and_missing_id(self):self.ids=['not-in-export'];self.assertRaises(Integrity,self.run_it)
    def test_explicit_authorization(self):self.assertRaises(Denied,lambda:run_export(self.raw,'fixture',self.ids,self.nodes,self.t))
    def test_allowlist_preserves_other_sources_only(self):
        f=fixture();other=fixture()[0];other['id']='other';f.append(other);self.raw=encode(f);r=self.run_it();self.assertEqual(r['raw_persisted'],3);self.assertNotIn('other',{x['conversation'] for x in r['results']});self.assertEqual((self.p/('source-'+r['source_sha256']+'.json')).read_bytes(),self.raw)
    def test_version_changed_content(self):
        self.run_it();f=fixture();f[0]['mapping']['a']['message']['content']['parts'][0]+='\nedit';self.raw=encode(f);self.run_it();events=self.events();self.assertEqual(sum(e.stage=='RAW_CAPTURE' and e.payload.get('message')=='a1' for e in events.values()),2)
    def test_nontext_and_unknown_heading_gaps(self):
        f=fixture();f[0]['mapping']['a']['message']['content']['parts'].append({'asset_pointer':'fixture'});f[0]['mapping']['b']['message']['content']['parts']=['# 99 — unknown'];self.raw=encode(f);self.assertEqual(self.run_it()['gaps'],3)
    def test_classification_mixed(self):
        f=fixture();f[0]['mapping']['a']['message']['content']['parts']=['# 6.4.5\n# 2.4'];self.raw=encode(f);self.assertEqual(self.run_it()['gaps'],2)
    def test_duplicate_message_id(self):
        f=fixture();f[0]['mapping']['a']['message']['id']='b1';self.raw=encode(f);self.assertRaises(Integrity,self.run_it)
    def test_no_dispatch(self):self.run_it();self.assertEqual(discover_missions(self.t.read()),[])
    def test_cas_conflict(self):
        before=self.t.read();self.run_it();e=next(iter(self.events().values()));self.assertRaises(Conflict,lambda:self.t.append(before.revision,e.line()))
    def test_local_store_not_implicitly_admitted(self):self.assertRaises(Denied,lambda:Capture(Journal(self.t),lambda *a:True,lambda *a:True,lambda *a:True,self.nodes))
    def test_unsafe_dir(self):
        p=self.p/'public';p.mkdir(mode=0o755);self.assertRaises(Denied,lambda:LocalValidationTransport(p))
    def test_trailing_data(self):self.raw+=b' null';self.assertRaises(Integrity,self.run_it)
    def test_exact_locator(self):
        r=self.run_it();event=self.events()[r['source_manifest_event']];manifest=json.loads(base64.b64decode(event.payload['original']));self.assertEqual(manifest['source_sha256'],hashlib.sha256(self.raw).hexdigest());self.assertEqual(manifest['items'][1]['locator'],'/0/mapping/a/message')
    def test_large_linear_graph(self):
        f=fixture();m={};n=1200
        for i in range(n):m[str(i)]={'id':str(i),'parent':str(i-1) if i else None,'children':[str(i+1)] if i<n-1 else [],'message':None if i==0 else {'id':str(i),'author':{'role':'user'},'content':{'parts':['x']}}}
        f[0]['mapping']=m;self.assertEqual(len(export_items(encode(f),'fixture',self.ids)),n-1)
    def test_source_file_reformatted_is_new_byte_version(self):
        self.run_it();self.raw=json.dumps(fixture(),ensure_ascii=False,separators=(',',':')).encode();self.run_it();self.assertEqual(sum(e.stage=='RAW_CAPTURE' and e.payload.get('message')=='a1' for e in self.events().values()),2)
    def test_views_projection_and_gap(self):
        from scci_capture_views import views,render_markdown
        r=self.run_it();before=self.t.read();v=views(self.t,r['source_manifest_event'],HeadingRouter(self.nodes).policy);self.assertEqual(v['raw_count'],3);self.assertEqual(set(v['hierarchy']),set(self.nodes));self.assertEqual(len(v['unresolved']),1);self.assertIn('## 6.4.5',render_markdown(v));self.assertEqual(before,self.t.read())
    def test_views_unrecognized_policy(self):
        from scci_capture_views import views
        r=self.run_it();v=views(self.t,r['source_manifest_event'],'absent');self.assertEqual(len(v['unresolved']),3);self.assertFalse(v['hierarchy'])
    def test_views_source_tamper(self):
        from scci_capture_views import views
        r=self.run_it();(self.p/('source-'+r['source_sha256']+'.json')).write_bytes(b'changed');self.assertRaises(Integrity,lambda:views(self.t,r['source_manifest_event'],HeadingRouter(self.nodes).policy))
    def test_views_conflict_not_silent(self):
        from scci_capture_views import views
        r=self.run_it()
        class R(HeadingRouter):
            def __call__(self,i):u=super().__call__(i);u[0]['text']='different revision for same policy';return u
        self.run_it(classifier=R(self.nodes));v=views(self.t,r['source_manifest_event'],HeadingRouter(self.nodes).policy);self.assertEqual(sum(x['status']=='CONFLICT_MULTIPLE_COMPLETE_REVISIONS' for x in v['unresolved']),2);self.assertFalse(v['hierarchy'])
    def test_persist_views_idempotent(self):
        from scci_capture_views import persist_views
        r=self.run_it();before=self.t.read();p=persist_views(self.t,r['source_manifest_event'],HeadingRouter(self.nodes).policy);self.assertEqual(p,persist_views(self.t,r['source_manifest_event'],HeadingRouter(self.nodes).policy));self.assertEqual(before,self.t.read());self.assertEqual(len(list(self.p.glob('projection-*'))),2)
        for k,ext in [('json_sha256','json'),('markdown_sha256','md')]:self.assertEqual(hashlib.sha256((self.p/('projection-'+p[k]+'.'+ext)).read_bytes()).hexdigest(),p[k])
    def test_cli_one_command_restart(self):
        import subprocess,sys
        source=self.p/'input.json';source.write_bytes(self.raw);nodes=self.p/'nodes.json';nodes.write_text(json.dumps(self.nodes));store=self.p/'private'
        cmd=[sys.executable,'scci_export_automation.py',str(source),'--scope','fixture','--conversation',self.ids[0],'--nodes',str(nodes),'--private-dir',str(store),'--authorize-local-copy-of-entire-export']
        r1=json.loads(subprocess.check_output(cmd));journal=LocalValidationTransport(store).read();r2=json.loads(subprocess.check_output(cmd));self.assertEqual(r1,r2);self.assertEqual(journal,LocalValidationTransport(store).read());self.assertEqual(r1['raw_persisted'],3);self.assertEqual(r1['projections']['unresolved'],1)
