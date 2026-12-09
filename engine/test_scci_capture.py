import unittest
from dataclasses import replace
from scci import Journal, MemoryTransport, Denied, Integrity, Ambiguous, STAGES, discover_missions
from scci_capture import Occurrence, Capture

class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.t=MemoryTransport(['existing authority']); self.j=Journal(self.t)
        self.c=Capture(self.j,lambda *a:True,lambda *a:True,lambda *a:True,['6.4.5','2.4'])
        self.o=Occurrence('fixture','local-conv','msg-1','v1','assistant','Été\r\nRéponse 🧪'.encode())
    def units(self,o=None):
        o=o or self.o;return [{'id':'unit-1','kind':'MSG','node':'6.4.5','start':0,'end':len(o.original),'status':'CLASSIFIED','text':'fixture derivative'}]
    def run_capture(self,o=None):
        o=o or self.o;self.c.capture_raw(o);self.c.classify(o,self.units(o));self.c.verify(o)
    def test_roundtrip(self):
        self.run_capture();self.assertEqual(self.c.pending([self.o]),1); self.assertEqual(self.t.paragraphs[0],'existing authority')
    def test_replay(self):
        self.run_capture();self.run_capture();self.assertEqual(self.t.writes,3)
    def test_conflict_retry(self):
        self.t.fault='conflict';self.run_capture();self.assertEqual(self.t.writes,3)
    def test_ambiguous_retry(self):
        self.t.fault='ambiguous';self.run_capture();self.assertEqual(self.t.writes,3)
    def test_content_collision(self):
        self.c.capture_raw(self.o)
        with self.assertRaises(Integrity):self.c.capture_raw(replace(self.o,original=b'changed'))
    def test_distinct_same_text(self):
        self.run_capture();self.run_capture(replace(self.o,message='msg-2'));self.assertEqual(self.t.writes,6)
    def test_revision(self):
        self.run_capture();self.run_capture(replace(self.o,version='v2',original=b'changed'));self.assertEqual(self.t.writes,6)
    def test_interruption(self):
        self.c.capture_raw(self.o);self.assertEqual(self.c.pending([self.o]),0);self.run_capture();self.assertEqual(self.t.writes,3)
    def test_no_raw(self):
        with self.assertRaises(Integrity):self.c.classify(self.o,self.units())
    def test_no_knowledge(self):
        self.c.capture_raw(self.o)
        with self.assertRaises(Integrity):self.c.verify(self.o)
    def test_missing_bytes(self):
        self.c.capture_raw(self.o);u=self.units();u[0]['start']=1
        with self.assertRaises(Integrity):self.c.classify(self.o,u)
    def test_explicit_gap(self):
        self.c.capture_raw(self.o);u=self.units();u[0]['status']='GAP';self.c.classify(self.o,u)
        with self.assertRaises(Integrity):self.c.verify(self.o)
    def test_invalid_node(self):
        self.c.capture_raw(self.o);u=self.units();u[0]['node']='99'
        with self.assertRaises(Integrity):self.c.classify(self.o,u)
    def test_denied_source(self):
        self.c.verify_source=lambda *a:False
        with self.assertRaises(Denied):self.c.capture_raw(self.o)
        self.assertEqual(self.t.writes,0)
    def test_revoked(self):
        self.c.capture_raw(self.o);self.c.authorize=lambda *a:False
        with self.assertRaises(Denied):self.c.classify(self.o,self.units())
        self.assertEqual(self.c.pending([self.o]),0)
    def test_uncertain_bounded(self):
        self.t.fault='permanent_conflict'
        with self.assertRaises(Ambiguous):self.c.capture_raw(self.o)
        self.assertEqual(self.c.pending([self.o]),0)
    def test_contiguous(self):
        other=replace(self.o,message='msg-2');self.run_capture(other);self.assertEqual(self.c.pending([self.o,other]),0)
    def test_no_dispatch_mission(self):
        self.run_capture();self.assertEqual(discover_missions(self.t.read()),[]);self.assertNotIn('RAW_CAPTURE',STAGES)
    def test_live_denied(self):
        class Other(MemoryTransport):pass
        with self.assertRaises(Denied):Capture(Journal(Other()),lambda *a:True,lambda *a:True,lambda *a:True,['6.4.5'])

    def test_gap_then_complete(self):
        self.c.capture_raw(self.o);u=self.units();u[0]['status']='GAP';self.c.classify(self.o,u)
        self.run_capture();self.assertEqual(self.t.writes,4);self.assertEqual(self.c.pending([self.o]),1)
    def test_empty_message(self):
        o=replace(self.o,original=b'');self.c.process(o,lambda _:[]);self.assertEqual(self.c.pending([o]),1)
    def test_process_one_invocation(self):
        self.c.process(self.o,self.units);self.c.process(self.o,self.units);self.assertEqual(self.t.writes,3)
    def test_arbitrary_bytes(self):
        o=replace(self.o,original=bytes(range(256)));self.c.process(o,self.units);self.assertEqual(self.c.pending([o]),1)
