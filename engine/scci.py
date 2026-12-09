"""SCCI reference kernel, offline-first. No autonomous DOT/project mutation.
Canonical state remains in the authorized START_HERE document, never a new registry.
"""
from __future__ import annotations
import argparse, hashlib, json, os, random, re, sys, threading, time, urllib.request, urllib.error
from email.utils import parsedate_to_datetime
from contextlib import contextmanager
from dataclasses import dataclass, asdict, replace
from datetime import datetime, timezone
from typing import Protocol, Callable
from zoneinfo import ZoneInfo

MODULE = 'ISA-L01-SCCI-CENTRAL-MODULE-001'
AUTHORITY = 'PUBLIC-FIXTURE-AUTHORITY'
QA_AUTHORITY = 'PUBLIC-FIXTURE-QA-AUTHORITY'
PREFIX = 'SCCI-AUTO-EVENT-V1 '
R07 = MODULE + '-BIRTH-TEST-V2-DISCOVERY-001-R07'
R08 = MODULE + '-BIRTH-TEST-V2-DISCOVERY-001-R08'
R07_TARGET = 'g-p-00000000000000000000000000000001'
STAGES = ('MANDATE','TX_VERIFY','DISPATCH_REQUEST','DOT_RX','DOT_RESULT','DOT_VERIFY','LAMBDA_ACK','LAMBDA_VERIFY','R08')
REQUIRES = {'TX_VERIFY':('MANDATE',), 'DISPATCH_REQUEST':('TX_VERIFY',), 'DOT_RX':('TX_VERIFY',), 'DOT_RESULT':('DOT_RX',), 'DOT_VERIFY':('DOT_RESULT',), 'LAMBDA_ACK':('DOT_VERIFY',), 'LAMBDA_VERIFY':('LAMBDA_ACK',), 'R08':('LAMBDA_VERIFY',)}
ROLES = {'MANDATE':'lambda','TX_VERIFY':'lambda','DISPATCH_REQUEST':'dispatcher','DOT_RX':'dot','DOT_RESULT':'dot','DOT_VERIFY':'dot','LAMBDA_ACK':'lambda','LAMBDA_VERIFY':'lambda','R08':'pilot'}
# Candidate extension: document capture is not a recognition/dispatch stage.
DOCUMENTARY_STAGES = ('RAW_CAPTURE','KNOWLEDGE_GAP','KNOWLEDGE_CAPTURE','CAPTURE_VERIFY','KNOWLEDGE_REVISION','CAPTURE_REVISION_VERIFY')
ROLES.update({'RAW_CAPTURE':'collector','KNOWLEDGE_GAP':'classifier','KNOWLEDGE_CAPTURE':'classifier','CAPTURE_VERIFY':'collector','KNOWLEDGE_REVISION':'classifier','CAPTURE_REVISION_VERIFY':'collector'})
REQUIRES.update({'KNOWLEDGE_GAP':('RAW_CAPTURE',),'KNOWLEDGE_CAPTURE':('RAW_CAPTURE',), 'CAPTURE_VERIFY':('RAW_CAPTURE','KNOWLEDGE_CAPTURE'),'CAPTURE_REVISION_VERIFY':('KNOWLEDGE_REVISION',)})
class SCCIError(Exception): pass
class Conflict(SCCIError): pass
class Ambiguous(SCCIError): pass
class Integrity(SCCIError): pass
class Denied(SCCIError): pass
class Superseded(SCCIError): pass
class QuotaDeferred(SCCIError):
    """Retry later; never mark an unobserved event as verified."""
    def __init__(self, min_delay):
        self.min_delay = min_delay
        super().__init__('Google Docs quota; deferred verification or read')

class VerificationPending(QuotaDeferred):
    def __init__(self, event_id, min_delay):
        self.event_id = event_id
        super().__init__(min_delay)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',',':'), allow_nan=False)

def sha(value): return hashlib.sha256(canonical(value).encode()).hexdigest()

def utc_now(): return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

def timestamp(value):
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None: raise Integrity('timestamp without timezone')
    return dt.astimezone(timezone.utc)

def paris(value): return timestamp(value).astimezone(ZoneInfo('Europe/Paris')).isoformat()

def parse_project(url):
    m=re.fullmatch(r'https://chatgpt\.com/g/(g-p-[0-9a-f]{32})(?:-[a-zA-Z0-9-]+)?/project/?(?:\?tab=(?:chats|sources))?',url.strip())
    if not m: raise Integrity('URL projet non canonique ou non autorisee')
    return m.group(1)

@dataclass(frozen=True)
class Mission:
    target: str
    intent: str
    operation: str = 'recognize'
    version: int = 1
    scope: str = 'READ_ONLY'
    def __post_init__(self):
        if self.intent not in ('recognize','attach','create'): raise Integrity('intention inconnue')
        if self.scope not in ('READ_ONLY','PREPARE_ONLY'): raise Denied('mutation not supported')
        if not self.target or self.version<1: raise Integrity('mission invalide')
        if self.operation!='recognize': raise Denied('operation not implemented; no implicit dispatch')
    @property
    def key(self):
        # Same already validated operation must retain its historic identity.
        if self.target==R07_TARGET and self.operation=='recognize' and self.version==1: return R07
        return MODULE+'-MISSION-'+sha([self.target,self.operation,self.version])[:32]

@dataclass(frozen=True)
class Gates:
    authorized: bool = False
    identity_ok: bool = False
    drive: bool = False
    lambda_linked: bool = False
    dot_linked: bool = False
    direct_available: bool = False
    admission: bool = False
    production: bool = False
    conflict: bool = False
    uncertain_write: bool = False

@dataclass(frozen=True)
class Event:
    event_id: str
    mission_key: str
    stage: str
    actor: str
    source_ref: str
    source_revision: str
    observed_at_utc: str
    time_precision: str
    occurred_at_utc: str | None
    recorded_at_utc: str | None
    parents: tuple[str,...]
    payload: dict
    digest: str
    @classmethod
    def build(cls, mission_key, stage, actor, source_ref, source_revision, payload,
              parents=(), observed_at_utc=None, occurred_at_utc=None, time_precision='millisecond'):
        if stage not in STAGES + DOCUMENTARY_STAGES or ROLES[stage]!=actor: raise Denied('wrong actor or stage')
        if not source_ref or not source_revision or not mission_key: raise Integrity('source, revision and mission required')
        t=observed_at_utc or utc_now(); timestamp(t)
        if occurred_at_utc: timestamp(occurred_at_utc)
        if time_precision not in ('second','millisecond','microsecond'): raise Integrity('invalid precision')
        digits = len(re.search(r'\.(\d+)',t).group(1)) if re.search(r'\.(\d+)',t) else 0
        if digits < {'second':0,'millisecond':3,'microsecond':6}[time_precision]: raise Integrity('claimed precision exceeds observed timestamp')
        eid=mission_key+'-'+stage
        fields=dict(event_id=eid,mission_key=mission_key,stage=stage,actor=actor,source_ref=source_ref,
                    source_revision=source_revision,observed_at_utc=t,time_precision=time_precision,
                    occurred_at_utc=occurred_at_utc,recorded_at_utc=None,parents=tuple(parents),payload=payload)
        return cls(**fields,digest=sha(fields))
    @property
    def semantic_digest(self):
        # Observation time may differ on replay; content and provenance may not.
        return sha([self.event_id,self.actor,self.source_ref,self.source_revision,self.parents,self.payload])
    def validate(self):
        data=asdict(self); digest=data.pop('digest')
        if sha(data)!=digest or self.event_id!=self.mission_key+'-'+self.stage: raise Integrity('event digest/id mismatch')
        if ROLES.get(self.stage)!=self.actor or not self.source_ref or not self.source_revision: raise Integrity('invalid role/source')
        if self.time_precision not in ('second','millisecond','microsecond'): raise Integrity('invalid precision')
        digits = len(re.search(r'\.(\d+)',self.observed_at_utc).group(1)) if re.search(r'\.(\d+)',self.observed_at_utc) else 0
        if digits < {'second':0,'millisecond':3,'microsecond':6}[self.time_precision]: raise Integrity('claimed precision exceeds observed timestamp')
        timestamp(self.observed_at_utc)
        if self.occurred_at_utc: timestamp(self.occurred_at_utc)
        if self.recorded_at_utc: timestamp(self.recorded_at_utc)
    def line(self): self.validate(); return PREFIX+canonical(asdict(self))
    @classmethod
    def parse(cls,line):
        d=json.loads(line[len(PREFIX):]); d['parents']=tuple(d['parents']); e=cls(**d); e.validate(); return e

@dataclass(frozen=True)
class Snapshot:
    revision: str
    paragraphs: tuple[str,...]
    def events(self):
        seen={}
        for p in self.paragraphs:
            if p.startswith(PREFIX):
                e=Event.parse(p)
                if e.event_id in seen: raise Integrity('duplicate event '+e.event_id)
                required={e.mission_key+'-'+s for s in REQUIRES.get(e.stage,())}
                if not required.issubset(e.parents) or not set(e.parents).issubset(seen):
                    raise Integrity('invalid causal chain '+e.event_id)
                if any(seen[parent].mission_key != e.mission_key for parent in e.parents):
                    raise Integrity('cross-mission parent')
                seen[e.event_id]=e
        return seen

class Transport(Protocol):
    def read(self)->Snapshot: ...
    def append(self,expected_revision:str,line:str)->None: ...

class Journal:
    def __init__(self,transport:Transport): self.transport=transport
    def verify_once(self,event:Event):
        """Resume an acknowledged write by reading only, even if its marker is absent."""
        event.validate()
        snapshot=self.transport.read()
        existing=snapshot.events().get(event.event_id)
        if not existing or existing.semantic_digest!=event.semantic_digest:
            raise Integrity('acknowledged write not verified; no rewrite')
        return {'status':'PERSISTED_VERIFIED','revision':snapshot.revision,'event_id':event.event_id}

    def append_once(self,event:Event,attempts=3,before_write=None):
        """Only document effects. CAS + readback; never use this to retry external dispatch."""
        event.validate()
        if attempts < 1: raise Integrity('retry bound must be positive')
        baseline=None
        for _ in range(attempts):
            before=self.transport.read(); events=before.events(); existing=events.get(event.event_id)
            if baseline is None: baseline=before.paragraphs
            elif before.paragraphs[:len(baseline)]!=baseline: raise Integrity('existing text changed during retry; stop')
            if existing:
                if existing.semantic_digest!=event.semantic_digest: raise Integrity('event id collision')
                return {'status':'ALREADY_PERSISTED','revision':before.revision,'event_id':existing.event_id}
            if any(parent not in events for parent in event.parents): raise Integrity('missing parent')
            if any(events[parent].mission_key!=event.mission_key for parent in event.parents): raise Integrity('cross-mission parent')
            required={event.mission_key+'-'+s for s in REQUIRES.get(event.stage,())}
            if not required.issubset(events) or not required.issubset(event.parents): raise Integrity('missing prerequisite proof')
            if event.stage=='MANDATE' and event.mission_key==R07 and any(p.startswith(R07+' —') for p in before.paragraphs):
                raise Integrity('historic R07 exists; use legacy evidence bridge, not reemit')
            if before_write is not None: before_write(before)
            try: self.transport.append(before.revision,event.line())
            except (Conflict,Ambiguous):
                # Reconcile before any retry, never infer failure from missing response.
                continue
            try:
                after=self.transport.read()
            except QuotaDeferred as exc:
                # The write returned success. Only readback remains; keep the same event ID.
                raise VerificationPending(event.event_id, exc.min_delay) from None
            e=after.events().get(event.event_id)
            if not e or e.semantic_digest!=event.semantic_digest: raise Integrity('post-write proof absent')
            if after.paragraphs[:len(before.paragraphs)]!=before.paragraphs: raise Integrity('existing text changed; stop')
            return {'status':'PERSISTED_VERIFIED','revision':after.revision,'event_id':event.event_id}
        after=self.transport.read(); e=after.events().get(event.event_id)
        if baseline is not None and after.paragraphs[:len(baseline)]!=baseline: raise Integrity('existing text changed during retry; stop')
        if e and e.semantic_digest==event.semantic_digest: return {'status':'RECONCILED_EXISTING','revision':after.revision,'event_id':event.event_id}
        raise Ambiguous('bounded retry exhausted: manual reconcile required')

class MemoryTransport:
    """Isolated offline test adapter, not an authority or production registry."""
    def __init__(self,paragraphs=()): self.paragraphs=list(paragraphs); self.rev=0; self.fault=None; self.writes=0
    def read(self): return Snapshot(str(self.rev),tuple(self.paragraphs))
    def append(self,expected_revision,line):
        if expected_revision!=str(self.rev): raise Conflict('revision mismatch')
        if self.fault=='conflict': self.fault=None; self.paragraphs.append('concurrent contribution'); self.rev+=1; raise Conflict('simulated conflict')
        if self.fault=='deny': raise Denied('write forbidden')
        if self.fault=='permanent_conflict': raise Conflict('simulated repeated conflict')
        self.paragraphs.append(line); self.rev+=1; self.writes+=1
        if self.fault=='ambiguous': self.fault=None; raise Ambiguous('response lost after commit')

class _DocsQuotaGate:
    """Process-local budget shared by the existing Docs transport instances."""
    def __init__(self, clock=time.monotonic, sleep=time.sleep):
        self._clock, self._sleep = clock, sleep
        self._lock = threading.Lock()
        self._next = {False: 0.0, True: 0.0}
        self._not_before = 0.0

    def defer(self, seconds):
        with self._lock:
            self._not_before = max(self._not_before, self._clock() + seconds)

    @contextmanager
    def permit(self, write, deadline):
        self.acquire(write, deadline)
        yield

    def acquire(self, write, deadline):
        while True:
            with self._lock:
                now = self._clock()
                delay = max(self._next[write], self._not_before) - now
                if delay <= 0:
                    self._next[write] = now + (1.25 if write else 0.25)
                    return
                if now + delay > deadline:
                    raise QuotaDeferred(delay)
            self._sleep(delay)

_DOCS_GATE = _DocsQuotaGate()

def _retry_after(value, now):
    if not value:
        return 0.0
    try:
        if value.strip().isascii() and value.strip().isdigit():
            return float(int(value))
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(0.0, (parsed - now).total_seconds())
    except (ValueError, TypeError, OverflowError):
        return 0.0

class GoogleDocsTransport:
    """Optional adapter, NOT connected or tested live here. Token is supplied by caller.
    Read only by default; no scheduling or project/Drive-folder mutation endpoints.
    """
    def __init__(self,access_token,document_id=AUTHORITY,tab_id='t.0',write_enabled=False,qa_write_authorized=False,*,quota_gate=None):
        if document_id not in (AUTHORITY,QA_AUTHORITY): raise Denied('unapproved authority')
        if write_enabled and (document_id!=QA_AUTHORITY or not qa_write_authorized): raise Denied('candidate writes restricted to explicit QA fixture')
        if not access_token: raise Denied('OAuth access token required')
        if tab_id!='t.0': raise Denied('unapproved tab')
        self.token=access_token; self.doc=document_id; self.tab=tab_id; self.write_enabled=write_enabled
        if quota_gate is not None:
            if document_id!=QA_AUTHORITY: raise Denied('shared gate limited to QA fixture')
            self._quota=quota_gate
    _quota = _DOCS_GATE
    def _request(self,url,body=None):
        write = body is not None
        req=urllib.request.Request(url,data=None if not write else canonical(body).encode(),headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'})
        deadline = self._quota._clock() + 64
        for attempt in range(6):
            with self._quota.permit(write, deadline):
                try:
                    with urllib.request.urlopen(req,timeout=20) as res: return json.load(res)
                except urllib.error.HTTPError as e:
                    if e.code == 429:
                        header = e.headers.get('Retry-After') if e.headers else None
                        delay = max(_retry_after(header, datetime.now(timezone.utc)),
                                    min(64.0, (2**attempt) + random.random()))
                        self._quota.defer(delay)
                        if write:
                            # POST is not retried here. Journal must reread the existing event under CAS.
                            raise Ambiguous('write quota response; reconcile before retry') from None
                        if attempt == 5:
                            raise QuotaDeferred(delay) from None
                        continue
                    if e.code in (401,403): raise Denied('Google authorization denied') from None
                    if e.code in (409,412) or (e.code==400 and write): raise Conflict('write precondition rejected; reread') from None
                    if write: raise Ambiguous('write response uncertain') from None
                    raise SCCIError('read failed: '+str(e.code)) from None
                except (TimeoutError,urllib.error.URLError,ValueError):
                    if write: raise Ambiguous('write transport or response uncertain') from None
                    raise SCCIError('read transport unavailable or response invalid') from None
    def read(self):
        raw=self._request('https://docs.googleapis.com/v1/documents/'+self.doc+'?includeTabsContent=true')
        def tabs(ts):
            for t in ts:
                yield t
                yield from tabs(t.get('childTabs',[]))
        t=next((x for x in tabs(raw.get('tabs',[])) if x.get('tabProperties',{}).get('tabId')==self.tab),None)
        if not t or not raw.get('revisionId'): raise Integrity('tab or revision missing')
        body=t.get('documentTab',{}).get('body',{}).get('content',[])
        # Fail closed for unsupported structures; do not flatten tables or opaque content.
        lines=[]
        for item in body:
            if 'paragraph' not in item:
                if 'sectionBreak' in item: continue
                raise Integrity('unsupported native structure; use validated connector')
            el=item['paragraph'].get('elements',[])
            if any('textRun' not in x for x in el): raise Integrity('non-text element: fail closed')
            s=''.join(x['textRun'].get('content','') for x in el).rstrip('\n')
            # Include empty paragraphs to verify the textual prefix; reject embedded newlines.
            if '\n' in s: raise Integrity('unsupported multiline paragraph')
            lines.append(s)
        return Snapshot(raw['revisionId'],tuple(lines))
    def append(self,expected_revision,line):
        if not self.write_enabled: raise Denied('read-only adapter')
        # No content from the journal is executed as code. Only our structured event is inserted.
        e=Event.parse(line)
        if e.payload.get('fiction') is not True or not e.source_ref.startswith('QA-ISA-B-'):
            raise Denied('only explicit synthetic QA events permitted')
        body={'writeControl':{'requiredRevisionId':expected_revision},'requests':[{'insertText':{'endOfSegmentLocation':{'tabId':self.tab},'text':'\n'+line+'\n'}}]}
        self._request('https://docs.googleapis.com/v1/documents/'+self.doc+':batchUpdate',body)

def legacy_r07(snapshot:Snapshot):
    """Recognize exact historical receipts, no fabricated proof and no new event writes.
    Documentary only: caller must already have authorized source access.
    """
    def unique(k):
        a=[p for p in snapshot.paragraphs if p.startswith(k+' —')]
        if len(a)>1: raise Integrity('duplicate historic key '+k)
        return a[0] if a else None
    keys={'MANDATE':R07,'TX_VERIFY':R07+'-TX-VERIFY','DOT_RX':R07+'-DOT-RX','DOT_RESULT':R07+'-DOT-RESULT','DOT_VERIFY':R07+'-DOT-VERIFY','LAMBDA_ACK':R07+'-LAMBDA-RETURN-ACK','LAMBDA_VERIFY':R07+'-LAMBDA-RETURN-ACK-VERIFY','R08':R08}
    found={s:unique(k) for s,k in keys.items()}
    if found['MANDATE'] and R07_TARGET not in found['MANDATE']: raise Integrity('historic mandate target mismatch')
    if found['TX_VERIFY'] and not unique(R07+'-TX'): raise Integrity('TX missing')
    if found['DOT_RX'] and R07_TARGET not in found['DOT_RX']: raise Integrity('RX target mismatch')
    if found['DOT_VERIFY'] and found['LAMBDA_ACK']:
        m=re.search(r'Témoin de consultation du retour : ([^.]+)\.',found['DOT_VERIFY'])
        if not m or m.group(1) not in found['LAMBDA_ACK']: raise Integrity('witness mismatch')
    # Presence alone is not evidence of success. Match the actual historical
    # positive verdicts, including independent verification and scoped outcome.
    positive={
        'DOT_RESULT':'R07 EXÉCUTÉE EN LECTURE SEULE / RECONNAISSANCE VÉRIFIABLE / AUCUNE ADMISSION.',
        'DOT_VERIFY':'PERSISTANCE ET NON-DUPLICATION VÉRIFIÉES / CHECKPOINT R07.',
        'LAMBDA_VERIFY':'RETOUR_LAMBDA_PERSISTE_VERIFIE / NON_DUPLICATION_VERIFIEE.',
        'R08':'R08 / CONTROLE FINAL ET CLOTURE DE LA PREMIERE MISSION OPERATIONNELLE.'}
    for stage, marker in positive.items():
        if found[stage] and not any(found[stage].startswith(keys[stage]+' — '+prefix+marker) for prefix in ('','04/12/2026 — ')):
            raise Integrity('unqualified historic verdict '+stage)
    if found['R08']:
        verification=unique(R08+'-VERIFY')
        if not verification or not any(verification.startswith(R08+'-VERIFY — '+prefix+'PERSISTANCE R08 ET RECONCILIATION DU DELTA CONCURRENT.') for prefix in ('','04/12/2026 — ')):
            raise Integrity('closure verification missing or unqualified')
        start=snapshot.paragraphs.index(found['R08'])
        # The verdict belongs to this block, not to an unrelated later receipt.
        block=[]
        for p in snapshot.paragraphs[start+1:]:
            if p.startswith(MODULE+'-'): break
            block.append(p)
        verdicts=[p for p in block if p.startswith('VERDICT : ')]
        if len(verdicts)!=1 or 'R08 CONTROLE_DOCUMENTAIRE_CLOS avec réserves' not in verdicts[0] or 'REUSSIE_AVEC_RELAIS_EXPLICITE' not in verdicts[0]:
            raise Integrity('historic closure verdict not established')
    if found['DOT_RESULT']:
        i=snapshot.paragraphs.index(found['DOT_RESULT'])
        first=snapshot.paragraphs[i+1] if i+1<len(snapshot.paragraphs) else ''
        if not first.startswith('01–03 | OBSERVÉ NATIVEMENT :') or R07_TARGET not in first:
            raise Integrity('historic result target/provenance missing')
    stages={s for s,v in found.items() if v}
    validate_stages(stages)
    return stages

def parse_command(command):
    """Strict documented command vocabulary, no instructions interpreted as code."""
    t=command.strip()
    m=re.fullmatch(r'SCCI,\s*(reconnais ce projet|raccorde ce projet à ISA)\s*:\s*(https://\S+)',t,re.I)
    if m:return Mission(parse_project(m.group(2)), 'recognize' if m.group(1).lower().startswith('reconnais') else 'attach')
    m=re.fullmatch(r'SCCI,\s*crée un projet ChatGPT nommé\s+([^\r\n]+)',t,re.I)
    if m:
        name=m.group(1).strip().strip('"')
        if not name or len(name)>200 or any(ord(c)<32 for c in name):raise Integrity('invalid provisional name')
        # A name is a discovery reference, not a native identity or permission.
        return Mission('name:'+name,'create',scope='PREPARE_ONLY')
    raise Integrity('command not in supported vocabulary; no implicit effect')

def validate_stages(stages):
    if not set(stages).issubset(STAGES): raise Integrity('unknown stage')
    for s in stages:
        if not set(REQUIRES.get(s,())).issubset(stages): raise Integrity('inconsistent proof chain '+s)

def route(mission:Mission,g:Gates,stages:set[str]):
    if not g.authorized or not g.identity_ok: return 'BLOCKED_AUTH_OR_ID'
    if not g.drive: return 'BLOCKED_DRIVE'
    if g.conflict or g.uncertain_write: return 'RECONCILE_BEFORE_RETRY'
    validate_stages(stages)
    if not g.lambda_linked: return 'BOOTSTRAP_LAMBDA'
    if not g.dot_linked: return 'VERIFY_DOT_CHANNEL'
    if mission.intent=='create' and mission.target.startswith('name:'):
        return 'REQUIRE_CREATE_PREFLIGHT' if g.admission and g.production else 'BLOCKED_ADMISSION_PREPARE_ONLY'
    if not {'MANDATE','TX_VERIFY'}.issubset(stages): return 'EMIT_TX_ONCE' if 'MANDATE' not in stages else 'VERIFY_TX_ONLY'
    if 'DOT_RX' not in stages:
        if 'DISPATCH_REQUEST' in stages: return 'RECONCILE_DISPATCH_NO_RETRY'
        return 'REQUEST_AUTHORIZED_DISPATCH' if g.direct_available else 'RELAY_REQUIRED'
    if not {'DOT_RESULT','DOT_VERIFY'}.issubset(stages): return 'READ_EXISTING_MISSION_STATE'
    if not {'LAMBDA_ACK','LAMBDA_VERIFY'}.issubset(stages): return 'READ_RESULT_AND_ACK_ONCE' if 'LAMBDA_ACK' not in stages else 'VERIFY_LAMBDA_ACK_ONLY'
    if 'R08' not in stages: return 'R08_VERIFY_AND_CLOSE_ONCE'
    if mission.intent=='recognize': return 'COMPLETE_NO_EFFECT'
    if not g.admission or not g.production: return 'BLOCKED_ADMISSION_PREPARE_ONLY'
    return 'REQUIRE_ADMISSIBLE_MUTATION_PLAN' # no mutation executable here

def plan(mission,g,snapshot):
    events=snapshot.events(); stages={e.stage for e in events.values() if e.mission_key==mission.key}
    if mission.key==R07:
        legacy=legacy_r07(snapshot)
        if legacy and stages: raise Integrity('mixed historic and structured receipts require reconciliation')
        stages|=legacy
    for e in events.values():
        if e.mission_key!=mission.key: continue
        if e.stage=='MANDATE' and e.payload.get('mission')!=asdict(mission):
            raise Integrity('mandate intent/scope mismatch; reconcile before reuse')
        if e.stage in ('DOT_RESULT','DOT_VERIFY','LAMBDA_VERIFY','R08') and e.payload.get('status')!='VERIFIED_SUCCESS':
            raise Integrity('existing structured receipt lacks positive verdict')
    decision=route(mission,g,stages)
    relay=None
    if decision=='RELAY_REQUIRED': relay=f'Consulte {AUTHORITY} et exécute uniquement le mandat {mission.key}, dans son périmètre autorisé. Relis les preuves avant toute action.'
    return {'mission_key':mission.key,'intent':mission.intent,'target':mission.target,'revision':snapshot.revision,'stages':sorted(stages),'next_action':decision,'relay':relay,'executed':False}

def queue(missions,gates,snapshot):
    """Derived queue only; no secondary authoritative store, no scheduler."""
    by_key={}
    for m in missions:
        if m.key in by_key and by_key[m.key]!=m: raise Integrity('ambiguous mission key; reconcile intent')
        by_key[m.key]=m
    return [plan(m,gates[m.key],snapshot) for m in by_key.values()]

class Coordinator:
    """Bounded one-command orchestration with injected, authorized actor adapters.

    This class does not impersonate a DOT/lambda/pilot. A handler must return a
    receipt produced by the designated actor; verify_receipt must check the
    source and authorization outside this kernel. No default fake/live handlers.
    A dispatch reservation is journaled before any external request. Unknown
    outcomes are reconciled via read_status; they are never automatically resent.
    """
    def __init__(self,journal:Journal,verify_receipt:Callable[[Event],bool],handlers=None,
                 dispatch=None,read_status=None,authorize_effect=None):
        self.journal=journal; self.verify_receipt=verify_receipt
        self.authorize_effect=authorize_effect
        if type(journal.transport) is not MemoryTransport and authorize_effect is None:
            raise Denied('live effect authorization adapter required')
        self.handlers=handlers or {}; self.dispatch=dispatch; self.read_status=read_status
    def _authorize(self,mission,action,snapshot):
        # The injected policy must authenticate the real actor and check current
        # scope, revocation, expiry and target. Gates alone cannot grant rights.
        if self.authorize_effect is not None and self.authorize_effect(mission,action,snapshot) is not True:
            raise Denied('effect authorization refused: '+action)
    def _accept(self,event,mission,stage):
        if not isinstance(event,Event) or event.mission_key!=mission.key or event.stage!=stage:
            raise Integrity('unexpected actor receipt')
        event.validate()
        if not self.verify_receipt(event): raise Denied('receipt provenance not verified')
        if stage=='MANDATE' and event.payload.get('mission')!=asdict(mission): raise Integrity('mandate payload mismatch')
        if stage in ('DOT_RESULT','DOT_VERIFY','LAMBDA_VERIFY','R08') and event.payload.get('status')!='VERIFIED_SUCCESS':
            raise Integrity('positive receipt status missing; require explicit outcome reconciliation')
        self._authorize(mission,'PERSIST_'+stage,self.journal.transport.read())
        def guard(snapshot):
            self._authorize(mission,'PERSIST_'+stage,snapshot)
            if stage=='DISPATCH_REQUEST' and mission.key+'-DOT_RX' in snapshot.events():
                raise Superseded('DOT already received mission; do not reserve')
        return self.journal.append_once(event,before_write=guard)
    def run(self,mission,gates,max_steps=24):
        if max_steps<1 or max_steps>100:raise Integrity('invalid step bound')
        history=[]
        # Never route a live dispatch without both a configured adapter and a
        # caller-attested authorized capability. An adapter is not proof by itself.
        gates=replace(gates,direct_available=gates.direct_available and self.dispatch is not None)
        mapping={'EMIT_TX_ONCE':'MANDATE','VERIFY_TX_ONLY':'TX_VERIFY',
                 'READ_RESULT_AND_ACK_ONCE':'LAMBDA_ACK','VERIFY_LAMBDA_ACK_ONLY':'LAMBDA_VERIFY',
                 'R08_VERIFY_AND_CLOSE_ONCE':'R08'}
        for _ in range(max_steps):
            snapshot=self.journal.transport.read()
            for e in snapshot.events().values():
                if e.mission_key==mission.key and not self.verify_receipt(e): raise Denied('existing receipt provenance not verified')
            p=plan(mission,gates,snapshot); action=p['next_action']
            if mission.key==R07 and legacy_r07(snapshot) and action in (*mapping,'REQUEST_AUTHORIZED_DISPATCH','READ_EXISTING_MISSION_STATE','RECONCILE_DISPATCH_NO_RETRY'):
                return dict(p,history=history,blocker='HISTORIC_RECEIPT_ADAPTER_REQUIRED')
            if action in mapping:
                stage=mapping[action]; handler=self.handlers.get(stage)
                if handler is None: return dict(p,history=history,blocker='AUTHORIZED_ACTOR_HANDLER_REQUIRED')
                self._authorize(mission,'HANDLE_'+stage if action in mapping else 'RESERVE_DISPATCH',snapshot)
                receipt=handler(mission,snapshot)
                if receipt is None:return dict(p,history=history,blocker='ACTOR_RECEIPT_PENDING')
                out=self._accept(receipt,mission,stage);history.append(out);continue
            if action=='REQUEST_AUTHORIZED_DISPATCH':
                # Reservation receipt is produced by a configured dispatcher.
                handler=self.handlers.get('DISPATCH_REQUEST')
                if handler is None:return dict(p,history=history,blocker='DISPATCH_RESERVATION_HANDLER_REQUIRED')
                self._authorize(mission,'HANDLE_'+stage if action in mapping else 'RESERVE_DISPATCH',snapshot)
                receipt=handler(mission,snapshot)
                if receipt is None:return dict(p,history=history,blocker='DISPATCH_RESERVATION_PENDING')
                try:out=self._accept(receipt,mission,'DISPATCH_REQUEST')
                except Superseded:continue
                history.append(out)
                # Another actor or lost response may have already reserved it.
                # Never resend on ALREADY_PERSISTED / RECONCILED_EXISTING.
                if out['status']!='PERSISTED_VERIFIED':continue
                latest=self.journal.transport.read()
                if mission.key+'-DOT_RX' in latest.events():continue
                self._authorize(mission,'DISPATCH',latest)
                # Remaining read-to-send race requires executor-side idempotency
                # keyed by mission/reservation; CAS alone cannot ensure exactly once.
                try:self.dispatch(mission,receipt.event_id)
                except Exception:
                    p=plan(mission,gates,self.journal.transport.read())
                    return dict(p,history=history,blocker='DISPATCH_OUTCOME_UNCERTAIN_NO_RETRY')
                continue
            if action in ('RECONCILE_DISPATCH_NO_RETRY','READ_EXISTING_MISSION_STATE'):
                if self.read_status is None:return dict(p,history=history,blocker='STATUS_ADAPTER_REQUIRED')
                self._authorize(mission,'READ_STATUS',snapshot)
                receipt=self.read_status(mission,snapshot)
                if receipt is None:return dict(p,history=history,blocker='ACTOR_RETURN_PENDING')
                # Only the next missing DOT receipt can be accepted.
                stages=set(p['stages'])
                expected=next((x for x in ('DOT_RX','DOT_RESULT','DOT_VERIFY') if x not in stages),None)
                if expected is None:raise Integrity('unexpected status response')
                out=self._accept(receipt,mission,expected);history.append(out);continue
            # Bootstrap, relay, policy blocks, closure, mutation plan are
            # explicit boundaries. No busy loop and no manufactured receipt.
            return dict(p,history=history)
        return dict(plan(mission,gates,self.journal.transport.read()),history=history,blocker='STEP_BOUND_REACHED')

def discover_missions(snapshot):
    """Find structured pending mandates in the canonical event stream.
    Historical R07 is recognized through its own receipt adapter, not duplicated.
    """
    missions=[]
    for e in snapshot.events().values():
        if e.stage=='MANDATE':
            data=e.payload.get('mission')
            if not isinstance(data,dict):raise Integrity('mandate lacks structured mission')
            m=Mission(**data)
            if m.key!=e.mission_key:raise Integrity('mandate key mismatch')
            missions.append(m)
    if any(p.startswith(R07+' —') for p in snapshot.paragraphs):
        legacy_r07(snapshot)
        if any(m.key==R07 for m in missions):raise Integrity('historic and structured duplicate')
        missions.append(Mission(R07_TARGET,'recognize'))
    return missions

def main():
    p=argparse.ArgumentParser(description='SCCI read-only decision engine; no DOT wakeup or project mutation')
    inputs=p.add_mutually_exclusive_group(required=True);inputs.add_argument('--url');inputs.add_argument('--command');p.add_argument('--intent',choices=['recognize','attach'],default='recognize')
    p.add_argument('--snapshot',help='local JSON snapshot of authorized paragraphs (offline)')
    p.add_argument('--live-read',action='store_true',help='read authorized START_HERE using supplied OAuth token; no write')
    p.add_argument('--confirmed-authorization',action='store_true');p.add_argument('--confirmed-identity',action='store_true')
    p.add_argument('--confirmed-lambda',action='store_true');p.add_argument('--confirmed-dot',action='store_true')
    a=p.parse_args(); m=parse_command(a.command) if a.command else Mission(parse_project(a.url),a.intent)
    if a.live_read and a.snapshot: p.error('choose one source')
    if a.live_read: s=GoogleDocsTransport(os.environ.get('SCCI_GOOGLE_ACCESS_TOKEN')).read()
    elif a.snapshot:
        with open(a.snapshot,encoding='utf-8') as f: d=json.load(f)
        s=Snapshot(d['revision'],tuple(d['paragraphs']))
    else: p.error('choose --snapshot or --live-read')
    g=Gates(authorized=a.confirmed_authorization,identity_ok=a.confirmed_identity,drive=True,lambda_linked=a.confirmed_lambda,dot_linked=a.confirmed_dot)
    print(json.dumps(plan(m,g,s),ensure_ascii=False,indent=2))

if __name__=='__main__':
    try: main()
    except SCCIError as e: print('SCCI:',str(e),file=sys.stderr);sys.exit(2)
