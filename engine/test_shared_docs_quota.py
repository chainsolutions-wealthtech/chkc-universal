import os, tempfile, time, unittest
from multiprocessing import get_context
from scci import Denied, GoogleDocsTransport, QuotaDeferred
from scci_capture_store import LocalValidationTransport, SharedDocsQuota

def try_worker(path, out, defer=False):
    gate=SharedDocsQuota(LocalValidationTransport(path))
    if defer: gate.defer(120)
    try:
        with gate.permit(False, time.monotonic()+1): status='ADMITTED'
    except QuotaDeferred: status='PAUSED'
    out.put((os.getpid(),status))

class SharedQueueTests(unittest.TestCase):
    def test_deferral_survives_first_executor_exit(self):
        with tempfile.TemporaryDirectory() as path:
            c=get_context('spawn')
            out=c.Queue()
            p=c.Process(target=try_worker,args=(path,out,True));p.start();p.join(5)
            self.assertEqual(p.exitcode,0)
            q=c.Process(target=try_worker,args=(path,out));q.start();q.join(5)
            self.assertEqual(q.exitcode,0)
            a,b=(out.get(timeout=2) for _ in range(2))
            self.assertNotEqual(a[0],b[0]);self.assertEqual((a[1],b[1]),('PAUSED','PAUSED'))
    def test_inflight_holds_common_lock(self):
        with tempfile.TemporaryDirectory() as path:
            gate=SharedDocsQuota(LocalValidationTransport(path))
            c=get_context('spawn');out=c.Queue()
            with gate.permit(False,time.monotonic()+2):
                p=c.Process(target=try_worker,args=(path,out));p.start();p.join(5)
                self.assertEqual(p.exitcode,0)
            self.assertEqual(out.get(timeout=2)[1],'PAUSED')
    def test_guard_does_not_expand_authority(self):
        with tempfile.TemporaryDirectory() as path:
            gate=SharedDocsQuota(LocalValidationTransport(path))
            with self.assertRaises(Denied):
                GoogleDocsTransport('not-a-token',quota_gate=gate)
    def test_oldest_ticket_first_and_expired_cleanup(self):
        with tempfile.TemporaryDirectory() as path:
            store=LocalValidationTransport(path)
            gate=SharedDocsQuota(store)
            with store._connect() as con:
                con.execute('INSERT INTO docs_quota_fifo(scope,expires) VALUES (?,?)',(gate._SCOPE,time.time()+.15))
            with self.assertRaises(QuotaDeferred):
                with gate.permit(False,time.monotonic()+.06): self.fail('cut the line')
            time.sleep(.16)
            with gate.permit(False,time.monotonic()+1): pass
            with store._connect() as con:
                self.assertEqual(con.execute('SELECT count(*) FROM docs_quota_fifo').fetchone()[0],0)
