import io
import json
import unittest
from datetime import datetime, timezone
from email.message import Message
from urllib.error import HTTPError
from unittest.mock import patch

from scci import (Ambiguous, Denied, Event, GoogleDocsTransport, Integrity, Journal,
                  QA_AUTHORITY, QuotaDeferred, VerificationPending, _DocsQuotaGate, _retry_after)
from test_scci import event

def qa_event():
    orig = event()
    return Event.build(orig.mission_key, orig.stage, orig.actor, 'QA-ISA-B-QUOTA-TEST', orig.source_revision,
                       dict(orig.payload, fiction=True), parents=orig.parents,
                       observed_at_utc='2026-12-04T07:00:00.123Z')

class FakeDocs:
    def __init__(self, scenarios=()):
        self.now=0
        self.paras=['historic']
        self.scenarios=list(scenarios)
        self.calls=[]
        self.saves=0
    def sleep(self, seconds):
        self.now += seconds
    def send(self, req, timeout):
        write = req.data is not None
        self.calls.append((req.get_method(),self.now))
        scenario=self.scenarios.pop(0) if self.scenarios else None
        quota=None
        if isinstance(scenario,tuple):
            status,quota=scenario
            if status != 'after':
                self.error(status,quota)
        if write:
            doc=json.loads(req.data)
            assert doc['writeControl']['requiredRevisionId']==str(self.saves)
            self.paras.append(doc['requests'][0]['insertText']['text'].strip())
            self.saves+=1
        if isinstance(scenario,tuple):
            self.error(429,quota)
        return io.BytesIO(json.dumps({'revisionId':str(self.saves),'tabs':[{'tabProperties':{'tabId':'t.0'},
            'documentTab':{'body':{'content':[{'paragraph':{'elements':[{'textRun':{'content':p+'\n'}}]}} for p in self.paras]}}}]}).encode())
    def error(self, code, quota):
        headers=Message()
        if quota is not None:
            headers['Retry-After']=quota
        raise HTTPError('https://docs.googleapis.com',code,'test',headers,None)

class TestQuota(unittest.TestCase):
    def setup_fake(self, outcomes, fake=None):
        f=fake or FakeDocs(outcomes)
        t=GoogleDocsTransport('fake-test-token',QA_AUTHORITY,write_enabled=True,qa_write_authorized=True)
        t._quota=_DocsQuotaGate(clock=lambda:f.now,sleep=f.sleep)
        pa=patch('scci.urllib.request.urlopen',side_effect=f.send)
        pb=patch('scci.random.random',return_value=.25)
        self.addCleanup(pa.stop);self.addCleanup(pb.stop);pa.start();pb.start()
        return f,t
    def test_read_429_after_successful_save(self):
        f,t=self.setup_fake([None,None,(429,'2'),None]); e=qa_event();j=Journal(t)
        self.assertEqual(j.append_once(e)['status'],'PERSISTED_VERIFIED')
        self.assertEqual([x[0] for x in f.calls],['GET','POST','GET','GET'])
        self.assertGreaterEqual(f.calls[-1][1]-f.calls[-2][1],2)
        self.assertEqual((f.saves,f.paras), (1,['historic',e.line()]))
    def test_lost_write_reply_is_reconciled_without_second_post(self):
        f,t=self.setup_fake([None,('after','2'),None]);e=qa_event()
        self.assertEqual(Journal(t).append_once(e)['status'],'ALREADY_PERSISTED')
        self.assertEqual([x[0] for x in f.calls],['GET','POST','GET'])
        self.assertEqual(f.saves,1)
    def test_write_refused_can_retry_only_after_read(self):
        f,t=self.setup_fake([None,(429,None),None,None,None])
        self.assertEqual(Journal(t).append_once(qa_event())['status'],'PERSISTED_VERIFIED')
        self.assertEqual([x[0] for x in f.calls],['GET','POST','GET','POST','GET'])
        self.assertEqual(f.saves,1)
    def test_acknowledged_long_cooldown_resumes_by_read_only(self):
        f,t=self.setup_fake([None,None,(429,'120')]); e=qa_event();j=Journal(t)
        with self.assertRaises(VerificationPending) as got: j.append_once(e)
        self.assertEqual(got.exception.event_id,e.event_id);self.assertEqual(f.saves,1)
        self.assertGreaterEqual(got.exception.min_delay,119)
        f.now += 120
        self.assertEqual(j.verify_once(e)['status'],'PERSISTED_VERIFIED')
        self.assertEqual(j.append_once(e)['status'],'ALREADY_PERSISTED')
        self.assertEqual(f.saves,1)
    def test_resume_cannot_create_missing_acknowledged_event(self):
        f,t=self.setup_fake([])
        with self.assertRaises(Integrity): Journal(t).verify_once(qa_event())
        self.assertEqual(f.calls, [('GET',0)])
    def test_limited_read_attempts(self):
        f,t=self.setup_fake([(429,None)]*7)
        with self.assertRaises(QuotaDeferred):t.read()
        self.assertEqual(len(f.calls),6)
        self.assertEqual([at for _,at in f.calls],[0,1.25,3.5,7.75,16,32.25])
    def test_preflight_quota_does_not_authorize_any_write(self):
        f,t=self.setup_fake([(429,'120')])
        with self.assertRaises(QuotaDeferred) as caught: Journal(t).append_once(qa_event())
        self.assertNotIsInstance(caught.exception,VerificationPending)
        self.assertEqual(f.calls,[('GET',0)])
    def test_permission_denied_not_retried(self):
        f,t=self.setup_fake([(403,None)])
        with self.assertRaises(Denied):t.read()
        self.assertEqual(len(f.calls),1)
    def test_gate_tracks_read_and_write_budgets_and_shared_cooldown(self):
        f=FakeDocs();g=_DocsQuotaGate(lambda:f.now,f.sleep)
        g.acquire(False,64);g.acquire(False,64);self.assertEqual(f.now,.25)
        g.acquire(True,64);g.acquire(True,64);self.assertEqual(f.now,1.5)
        g.defer(8);g.acquire(False,64);self.assertEqual(f.now,9.5)
    def test_retry_after_seconds_date_and_invalid(self):
        now=datetime(2026,12,7,22,0,tzinfo=timezone.utc)
        self.assertEqual(_retry_after('Mon, 07 Dec 2026 22:00:05 GMT',now),5)
        self.assertEqual(_retry_after('12',now),12)
        self.assertEqual(_retry_after('bad',now),0)

if __name__ == '__main__':
    unittest.main()
