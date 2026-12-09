"""Candidate add-on to SCCI 0.1.1. No native ChatGPT collector, no live writes.
Reuses Event/Snapshot/Journal and CAS; no secondary authoritative store.
Only explicitly isolated MemoryTransport is supported in this candidate.
"""
from dataclasses import dataclass
import base64, hashlib, re
from scci import MODULE, Event, Journal, MemoryTransport, Integrity, Denied, sha

PREFIX = MODULE + '-CAPTURE-'
KINDS = frozenset('DEC ACT RES REQ MSG OBJ RUL ARC CMP TSK EVD INC BLK DEP SRC CP VER QST PRP CRT'.split())

def byte_digest(data):
    return hashlib.sha256(data).hexdigest()

@dataclass(frozen=True)
class Occurrence:
    source: str
    conversation: str
    message: str
    version: str
    role: str
    original: bytes
    native_identity_verified: bool = False
    parent: str | None = None
    occurred_at_utc: str | None = None
    def __post_init__(self):
        if not all(isinstance(x,str) and x.strip() for x in (self.source,self.conversation,self.message,self.version,self.role)):
            raise Integrity('source, conversation, occurrence, version, role required')
        if not isinstance(self.original,bytes): raise Integrity('original must be bytes')
        if self.role not in ('user','assistant','tool','system','other'): raise Integrity('invalid role')
        if type(self.native_identity_verified) is not bool: raise Integrity('invalid identity status')
    @property
    def key(self): return PREFIX+sha([self.source,self.conversation,self.message,self.version])
    def raw(self):
        return {'source':self.source,'conversation':self.conversation,'message':self.message,'version':self.version,'role':self.role,'parent':self.parent,'native_identity_verified':self.native_identity_verified,'occurred_at_utc':self.occurred_at_utc,'encoding':'base64','original':base64.b64encode(self.original).decode('ascii'),'bytes':len(self.original),'sha256':byte_digest(self.original),'coverage':'SOURCE_BOUNDED'}

class Capture:
    def __init__(self,journal,authorize,verify_source,verify_classification,allowed_nodes,*,local_validation=False):
        from scci_capture_store import LocalValidationTransport
        if type(journal.transport) is not MemoryTransport and not (local_validation is True and type(journal.transport) is LocalValidationTransport):
            raise Denied('candidate: isolated fixture only, live adapter not admitted')
        self.journal=journal; self.authorize=authorize; self.verify_source=verify_source; self.verify_classification=verify_classification; self.allowed_nodes=frozenset(allowed_nodes)
    def _guard(self,o,stage):
        def guard(snapshot):
            if self.authorize(o,stage,snapshot) is not True: raise Denied('capture authorization refused')
        return guard
    def _write(self,o,stage,role,payload,parents=()):
        guard=self._guard(o,stage); guard(self.journal.transport.read())
        e=Event.build(o.key,stage,role,o.source,o.version,payload,parents=parents,occurred_at_utc=o.occurred_at_utc)
        return self.journal.append_once(e,before_write=guard)
    def capture_raw(self,o):
        if self.verify_source(o) is not True: raise Denied('source provenance not verified')
        return self._write(o,'RAW_CAPTURE','collector',o.raw())
    def _raw(self,o):
        event=self.journal.transport.read().events().get(o.key+'-RAW_CAPTURE')
        if not event or event.payload!=o.raw(): raise Integrity('raw occurrence absent or conflicting')
        if base64.b64decode(event.payload['original'],validate=True)!=o.original: raise Integrity('raw bytes mismatch')
        return event
    def _checked_units(self,o,units):
        if not isinstance(units,list) or (not units and o.original): raise Integrity('missing units or explicit gaps')
        checked=[]; ids=set(); spans=[]
        for u in units:
            if not isinstance(u,dict) or set(u)!={'id','kind','node','start','end','status','text'}: raise Integrity('invalid unit fields')
            if not isinstance(u['id'],str) or not u['id'] or u['id'] in ids: raise Integrity('duplicate or empty unit id')
            if u['kind'] not in KINDS or u['node'] not in self.allowed_nodes: raise Integrity('unknown kind or node')
            if type(u['start']) is not int or type(u['end']) is not int or not 0<=u['start']<u['end']<=len(o.original): raise Integrity('invalid byte span')
            if u['status'] not in ('CLASSIFIED','GAP') or not isinstance(u['text'],str) or not u['text'].strip(): raise Integrity('invalid status/text')
            ids.add(u['id']); spans.append((u['start'],u['end'],u['status'])); checked.append(dict(u))
        if self.verify_classification(o,checked) is not True: raise Denied('classification provenance not verified')
        end=0; gaps=False
        for l,r,status in sorted(spans):
            if l>end: raise Integrity('unmapped byte range')
            end=max(end,r); gaps|=status=='GAP'
        if end!=len(o.original): raise Integrity('unmapped byte range')
        return {'raw_sha256':byte_digest(o.original),'units':checked,'coverage':'PARTIAL_EXPLICIT_GAPS' if gaps else 'ALL_BYTES_MAPPED','semantic_certification':False}
    def classify(self,o,units):
        raw=self._raw(o)
        payload=self._checked_units(o,units)
        stage='KNOWLEDGE_GAP' if payload['coverage']=='PARTIAL_EXPLICIT_GAPS' else 'KNOWLEDGE_CAPTURE'
        return self._write(o,stage,'classifier',payload,(raw.event_id,))
    def verify(self,o):
        raw=self._raw(o); k=self.journal.transport.read().events().get(o.key+'-KNOWLEDGE_CAPTURE')
        if not k or k.payload['raw_sha256']!=byte_digest(o.original): raise Integrity('knowledge absent or conflicting')
        if k.payload['coverage']!='ALL_BYTES_MAPPED': raise Integrity('explicit gaps prevent completion')
        return self._write(o,'CAPTURE_VERIFY','collector',{'raw_sha256':byte_digest(o.original),'knowledge_digest':k.digest,'coverage':'OCCURRENCE_MAPPED','native_identity_verified':o.native_identity_verified,'global_history_complete':False},(raw.event_id,k.event_id))
    def process(self,o,classifier):
        """Bounded one-invocation chain; source/classifier are injected, not native."""
        self.capture_raw(o)
        self.classify(o,classifier(o))
        return self.verify(o)
    def pending(self,occurrences):
        # Cursor derived from verified contiguous prefix, not an independent store.
        events=self.journal.transport.read().events(); n=0
        for o in occurrences:
            v=events.get(o.key+'-CAPTURE_VERIFY')
            if not v: break
            self._raw(o)
            k=events.get(o.key+'-KNOWLEDGE_CAPTURE')
            if not k or v.payload.get('knowledge_digest')!=k.digest or v.payload.get('raw_sha256')!=byte_digest(o.original) or k.payload.get('coverage')!='ALL_BYTES_MAPPED': raise Integrity('invalid capture receipt')
            n+=1
        return n
