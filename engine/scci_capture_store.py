"""Local validation adapter, NOT an ISA production register or live deployment."""
from pathlib import Path
import os, sqlite3, stat, hashlib, tempfile
from contextlib import contextmanager
from scci import Snapshot, Conflict, Integrity, Denied, Event, PREFIX

class LocalValidationTransport:
    def __init__(self, directory, *, storage_key=None):
        p=Path(directory).expanduser().absolute()
        if p.resolve()!=p: raise Denied('symlink directory refused')
        if storage_key is not None and (not isinstance(storage_key,bytes) or len(storage_key)!=32): raise Denied('32-byte storage key required')
        self._cipher=None
        if storage_key is not None:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            self._cipher=AESGCM(storage_key)
        self._domain=p.name.encode('utf-8')
        p.mkdir(mode=0o700,parents=True,exist_ok=True)
        if not p.is_dir() or p.stat().st_uid!=os.getuid() or stat.S_IMODE(p.stat().st_mode)&0o077:
            raise Denied('require owner-only directory (0700)')
        self.directory=p; self.db=p/'validation.sqlite3'
        if self.db.is_symlink() or (self.db.exists() and (not self.db.is_file() or self.db.stat().st_uid!=os.getuid() or stat.S_IMODE(self.db.stat().st_mode)&0o077)): raise Denied('unsafe database')
        if not self.db.exists():
            try:
                fd=os.open(self.db,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            except FileExistsError: pass
        with self._connect() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, line TEXT NOT NULL, eid TEXT UNIQUE NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS storage_profile (id INTEGER PRIMARY KEY CHECK(id=1), seal BLOB NOT NULL)')
            row=c.execute('SELECT seal FROM storage_profile WHERE id=1').fetchone()
            if row:
                if self._cipher is None:raise Denied('encrypted store requires its key')
                if self._unseal(row[0],b'profile')!=b'CHKC-AES256-GCM-v1':raise Integrity('invalid storage profile')
            elif self._cipher is not None:
                if c.execute('SELECT 1 FROM journal LIMIT 1').fetchone() or any(x.name.startswith(('source-','archive-','projection-')) for x in p.iterdir()):raise Denied('legacy store: migration requires separate authorization and verification')
                c.execute('INSERT INTO storage_profile VALUES(1,?)',(self._seal(b'CHKC-AES256-GCM-v1',b'profile'),))
            c.commit()
    @property
    def encrypted(self):return self._cipher is not None
    def _aad(self,label):return b'CHKC-AES256-GCM-v1\0'+self._domain+b'\0'+label
    def _seal(self,raw,label):
        if self._cipher is None:return raw
        nonce=os.urandom(12)
        return b'CHKC1'+nonce+self._cipher.encrypt(nonce,raw,self._aad(label))
    def _unseal(self,raw,label):
        if self._cipher is None:return raw
        from cryptography.exceptions import InvalidTag
        if not isinstance(raw,bytes) or len(raw)<33 or raw[:5]!=b'CHKC1':raise Integrity('encrypted record format mismatch')
        try:return self._cipher.decrypt(raw[5:17],raw[17:],self._aad(label))
        except InvalidTag as e:raise Integrity('storage authentication failed') from e
    def _row_line(self,row):
        seq,line,eid=row
        if self._cipher is None:
            if not isinstance(line,str):raise Integrity('unexpected encrypted journal')
            return line
        line=self._unseal(line,('journal:'+str(seq)+':'+eid).encode()).decode('utf-8')
        if hashlib.sha256(Event.parse(line).event_id.encode()).hexdigest()!=eid:raise Integrity('event identity mismatch')
        return line
    def read_blob(self,prefix,digest,suffix):
        if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest) or (prefix,suffix) not in {('source-','.json'),('archive-','.zip'),('projection-','.json'),('projection-','.md')}:raise Integrity('invalid blob identity')
        p=self.directory/(prefix+digest+suffix)
        try:
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                st=os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:raise Integrity('unsafe blob')
                raw=self._unseal(f.read(),('blob:'+p.name).encode())
        except OSError as e:raise Integrity('blob missing or unsafe') from e
        if hashlib.sha256(raw).hexdigest()!=digest:raise Integrity('blob digest mismatch')
        return raw
    @contextmanager
    def _connect(self):
        c=sqlite3.connect(self.db,timeout=10,isolation_level=None)
        try:
            c.execute('PRAGMA synchronous=FULL')
            with c: yield c
        finally: c.close()
    def read(self):
        with self._connect() as c:
            rows=c.execute('SELECT seq,line,eid FROM journal ORDER BY seq').fetchall()
        if [r[0] for r in rows]!=list(range(1,len(rows)+1)): raise Integrity('journal sequence gap')
        return Snapshot(str(len(rows)),tuple(self._row_line(r) for r in rows))
    def append(self,expected_revision,line):
        if not line.startswith(PREFIX):raise Denied('only SCCI structured events')
        event=Event.parse(line)
        with self._connect() as c:
            c.execute('BEGIN IMMEDIATE')
            rows=c.execute('SELECT seq,line,eid FROM journal ORDER BY seq').fetchall()
            if [r[0] for r in rows]!=list(range(1,len(rows)+1)):raise Integrity('journal sequence gap')
            if str(len(rows))!=expected_revision:raise Conflict('stale revision')
            Snapshot(expected_revision,tuple(self._row_line(r) for r in rows)+(line,)).events()
            seq=len(rows)+1;eid=event.event_id
            if self.encrypted:
                eid=hashlib.sha256(eid.encode()).hexdigest()
                line=self._seal(line.encode('utf-8'),('journal:'+str(seq)+':'+eid).encode())
            c.execute('INSERT INTO journal(seq,line,eid) VALUES (?,?,?)',(seq,line,eid))
            c.commit()
    def _retain_blob(self,raw,prefix,suffix):
        h=hashlib.sha256(raw).hexdigest(); p=self.directory/(prefix+h+suffix)
        if not p.exists():
            fd,tmp=tempfile.mkstemp(prefix='.source-',dir=self.directory)
            try:
                with os.fdopen(fd,'wb') as f:f.write(self._seal(raw,('blob:'+p.name).encode()));f.flush();os.fsync(f.fileno())
                try:os.link(tmp,p)
                except FileExistsError:pass
                d=os.open(self.directory,os.O_RDONLY);os.fsync(d);os.close(d)
            finally:os.unlink(tmp)
        if self.read_blob(prefix,h,suffix)!=raw:raise Integrity('source collision')
        return h
    def retain_source(self,raw):
        """Immutable content-addressed source; no overwrite, readback required."""
        return self._retain_blob(raw,'source-','.json')
    def retain_projection(self,raw,kind):
        if kind not in ('json','md'):raise Denied('unsupported projection type')
        return self._retain_blob(raw,'projection-','.'+kind)


class SharedDocsQuota:
    """FIFO admissions for the QA connector, using the existing local validation DB.

    One DB and private OS lock on the same host; never use a network filesystem.
    Credential and document effects remain the transport's responsibility.
    """
    _SCOPE = 'fixture:docs:qa-b'
    _TICKET_TTL = 180.0

    def __init__(self, store, clock=None, wall=None, sleep=None):
        import time
        self.store = store
        self._clock = clock or time.monotonic
        self._wall = wall or time.time
        self._sleep = sleep or time.sleep
        with store._connect() as c:
            c.execute('CREATE TABLE IF NOT EXISTS docs_quota_state (scope TEXT PRIMARY KEY, held REAL NOT NULL, read_at REAL NOT NULL, write_at REAL NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS docs_quota_fifo (ticket INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, expires REAL NOT NULL)')
            c.execute('INSERT OR IGNORE INTO docs_quota_state VALUES (?,0,0,0)',(self._SCOPE,))

    def defer(self, seconds):
        with self.store._connect() as c:
            c.execute('UPDATE docs_quota_state SET held=max(held,?) WHERE scope=?',
                      (self._wall()+seconds,self._SCOPE))

    @contextmanager
    def permit(self, write, deadline):
        import fcntl
        from scci import QuotaDeferred
        with self.store._connect() as c:
            ticket=c.execute('INSERT INTO docs_quota_fifo(scope,expires) VALUES (?,?)',
                             (self._SCOPE,self._wall()+self._TICKET_TTL)).lastrowid
        fd=None
        column='write_at' if write else 'read_at'
        try:
            fd=os.open(self.store.directory/'docs-quota.lock',
                       os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,0o600)
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)&0o077:
                raise Denied('unsafe quota lock')
            while True:
                left=deadline-self._clock()
                if left<=0:
                    raise QuotaDeferred(0.25)
                delay=0.05
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    try:
                        with self.store._connect() as c:
                            c.execute('BEGIN IMMEDIATE')
                            now=self._wall()
                            c.execute('DELETE FROM docs_quota_fifo WHERE scope=? AND expires <= ?',(self._SCOPE,now))
                            held,ready=c.execute(f'SELECT held,{column} FROM docs_quota_state WHERE scope=?',(self._SCOPE,)).fetchone()
                            head=c.execute('SELECT min(ticket) FROM docs_quota_fifo WHERE scope=?',(self._SCOPE,)).fetchone()[0]
                            if not c.execute('SELECT 1 FROM docs_quota_fifo WHERE ticket=?',(ticket,)).fetchone():
                                raise QuotaDeferred(0.25)
                            delay=max(held-now,0.0)
                            if head==ticket and delay==0:
                                delay=max(ready-now,0.0)
                                if delay==0:
                                    c.execute(f'UPDATE docs_quota_state SET {column}=? WHERE scope=?',
                                              (now+(1.25 if write else .25),self._SCOPE))
                                    c.execute('DELETE FROM docs_quota_fifo WHERE ticket=?',(ticket,))
                                    c.commit()
                                    admitted=True
                                else: admitted=False
                            else: admitted=False
                        if admitted:
                            # Hold the common lock until any 429 cooldown has been committed.
                            yield
                            return
                        delay=max(delay,.05)
                    finally:
                        fcntl.flock(fd,fcntl.LOCK_UN)
                if delay>deadline-self._clock():
                    raise QuotaDeferred(delay)
                self._sleep(delay)
        finally:
            if fd is not None:
                os.close(fd)
            with self.store._connect() as c:
                c.execute('DELETE FROM docs_quota_fifo WHERE ticket=? AND scope=?',(ticket,self._SCOPE))
