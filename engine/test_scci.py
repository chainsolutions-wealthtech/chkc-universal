import json, unittest
from dataclasses import replace
from scci import *

OK=Gates(authorized=True,identity_ok=True,drive=True,lambda_linked=True,dot_linked=True)
M=Mission('g-p-'+'a'*32,'recognize')
FULL={'MANDATE','TX_VERIFY','DOT_RX','DOT_RESULT','DOT_VERIFY','LAMBDA_ACK','LAMBDA_VERIFY','R08'}

def event(stage='MANDATE',m=M,rev='r1',payload=None,parents=None):
    return Event.build(m.key,stage,ROLES[stage],'source:'+stage,rev,payload or ({'mission':asdict(m)} if stage=='MANDATE' else {'proof':'test-only','status':'VERIFIED_SUCCESS'}),parents=tuple(m.key+'-'+x for x in REQUIRES.get(stage,())) if parents is None else parents,observed_at_utc='2026-12-04T07:00:00.123Z')

def fixture(complete=True):
    # Synthetic structural fixture, never treated as proof of live access.
    a=[R07+' — target '+R07_TARGET,R07+'-TX — fixture',R07+'-TX-VERIFY — fixture',R07+'-DOT-RX — '+R07_TARGET,R07+'-DOT-RESULT — R07 EXÉCUTÉE EN LECTURE SEULE / RECONNAISSANCE VÉRIFIABLE / AUCUNE ADMISSION.','01–03 | OBSERVÉ NATIVEMENT : '+R07_TARGET,R07+'-DOT-VERIFY — PERSISTANCE ET NON-DUPLICATION VÉRIFIÉES / CHECKPOINT R07. Témoin de consultation du retour : fixture-witness.',R07+'-LAMBDA-RETURN-ACK — fixture-witness',R07+'-LAMBDA-RETURN-ACK-VERIFY — RETOUR_LAMBDA_PERSISTE_VERIFIE / NON_DUPLICATION_VERIFIEE.']
    if complete:a += [R08+' — R08 / CONTROLE FINAL ET CLOTURE DE LA PREMIERE MISSION OPERATIONNELLE.','VERDICT : R08 CONTROLE_DOCUMENTAIRE_CLOS avec réserves ; REUSSIE_AVEC_RELAIS_EXPLICITE',R08+'-VERIFY — PERSISTANCE R08 ET RECONCILIATION DU DELTA CONCURRENT.']
    return Snapshot('fixture',tuple(a))

class Routing(unittest.TestCase):
    def test_complete(self): self.assertEqual(route(M,OK,FULL),'COMPLETE_NO_EFFECT')
    def test_r08(self): self.assertEqual(route(M,OK,FULL-{'R08'}),'R08_VERIFY_AND_CLOSE_ONCE')
    def test_unlinked(self): self.assertEqual(route(M,replace(OK,lambda_linked=False),set()),'BOOTSTRAP_LAMBDA')
    def test_dot_unlinked(self): self.assertEqual(route(M,replace(OK,dot_linked=False),set()),'VERIFY_DOT_CHANNEL')
    def test_no_drive(self): self.assertEqual(route(M,replace(OK,drive=False),set()),'BLOCKED_DRIVE')
    def test_no_auth(self): self.assertEqual(route(M,replace(OK,authorized=False),set()),'BLOCKED_AUTH_OR_ID')
    def test_wrong_id(self): self.assertEqual(route(M,replace(OK,identity_ok=False),set()),'BLOCKED_AUTH_OR_ID')
    def test_no_tx(self): self.assertEqual(route(M,OK,set()),'EMIT_TX_ONCE')
    def test_only_mandate(self): self.assertEqual(route(M,OK,{'MANDATE'}),'VERIFY_TX_ONLY')
    def test_relay(self): self.assertEqual(route(M,OK,{'MANDATE','TX_VERIFY'}),'RELAY_REQUIRED')
    def test_future_adapter(self): self.assertEqual(route(M,replace(OK,direct_available=True),{'MANDATE','TX_VERIFY'}),'REQUEST_AUTHORIZED_DISPATCH')
    def test_dispatch_uncertain(self): self.assertEqual(route(M,replace(OK,direct_available=True),{'MANDATE','TX_VERIFY','DISPATCH_REQUEST'}),'RECONCILE_DISPATCH_NO_RETRY')
    def test_rx_no_result(self): self.assertEqual(route(M,OK,{'MANDATE','TX_VERIFY','DOT_RX'}),'READ_EXISTING_MISSION_STATE')
    def test_result_unverified(self): self.assertEqual(route(M,OK,{'MANDATE','TX_VERIFY','DOT_RX','DOT_RESULT'}),'READ_EXISTING_MISSION_STATE')
    def test_result_no_ack(self): self.assertEqual(route(M,OK,FULL-{'R08','LAMBDA_ACK','LAMBDA_VERIFY'}),'READ_RESULT_AND_ACK_ONCE')
    def test_ack_unverified(self): self.assertEqual(route(M,OK,FULL-{'R08','LAMBDA_VERIFY'}),'VERIFY_LAMBDA_ACK_ONLY')
    def test_conflict(self): self.assertEqual(route(M,replace(OK,conflict=True),FULL),'RECONCILE_BEFORE_RETRY')
    def test_ambiguous(self): self.assertEqual(route(M,replace(OK,uncertain_write=True),FULL),'RECONCILE_BEFORE_RETRY')
    def test_attach_closed(self): self.assertEqual(route(replace(M,intent='attach'),OK,FULL),'BLOCKED_ADMISSION_PREPARE_ONLY')
    def test_create_closed(self): self.assertEqual(route(replace(M,intent='create'),OK,FULL),'BLOCKED_ADMISSION_PREPARE_ONLY')
    def test_open_gates_no_mutation(self): self.assertEqual(route(replace(M,intent='attach'),replace(OK,admission=True,production=True),FULL),'REQUIRE_ADMISSIBLE_MUTATION_PLAN')
    def test_invalid_chain(self):
        with self.assertRaises(Integrity): route(M,OK,{'R08'})
    def test_queue_dedup(self): self.assertEqual(len(queue([M,M],{M.key:OK},Snapshot('a',()))),1)
    def test_queue_ambiguous_intent(self):
        with self.assertRaises(Integrity): queue([M,replace(M,intent='attach')],{M.key:OK},Snapshot('a',()))
    def test_plan_no_effect(self): self.assertFalse(plan(M,OK,Snapshot('a',()))['executed'])
    def test_mission_key_stable(self): self.assertEqual(M.key,replace(M,intent='attach').key)
    def test_mission_version(self): self.assertNotEqual(M.key,replace(M,version=2).key)
    def test_mutation_denied(self):
        with self.assertRaises(Denied): replace(M,scope='WRITE')

class Persistence(unittest.TestCase):
    def setUp(self): self.t=MemoryTransport(['existing text']); self.j=Journal(self.t)
    def test_append_and_preserve(self):
        self.assertEqual(self.j.append_once(event())['status'],'PERSISTED_VERIFIED');self.assertEqual(self.t.paragraphs[0],'existing text')
    def test_replay(self):
        e=event();self.j.append_once(e);self.assertEqual(self.j.append_once(e)['status'],'ALREADY_PERSISTED');self.assertEqual(self.t.writes,1)
    def test_id_collision(self):
        self.j.append_once(event());
        with self.assertRaises(Integrity): self.j.append_once(event(payload={'proof':'different'}))
    def test_conflict(self):
        self.t.fault='conflict';self.j.append_once(event());self.assertEqual(self.t.writes,1);self.assertIn('concurrent contribution',self.t.paragraphs)
    def test_ambiguous_commit(self):
        self.t.fault='ambiguous';self.assertEqual(self.j.append_once(event())['status'],'ALREADY_PERSISTED');self.assertEqual(self.t.writes,1)
    def test_bounded_retries(self):
        self.t.fault='permanent_conflict'
        with self.assertRaises(Ambiguous): self.j.append_once(event(),attempts=2)
        self.assertEqual(self.t.writes,0)
    def test_no_permission(self):
        self.t.fault='deny'
        with self.assertRaises(Denied): self.j.append_once(event())
    def test_missing_parent(self):
        with self.assertRaises(Integrity): self.j.append_once(event('DOT_RESULT'))
    def test_wrong_role(self):
        with self.assertRaises(Denied): Event.build(M.key,'DOT_RX','lambda','src','rev',{})
    def test_full_chain(self):
        for s in STAGES:self.j.append_once(event(s))
        self.assertEqual(plan(M,OK,self.t.read())['next_action'],'COMPLETE_NO_EFFECT');self.assertEqual(self.t.writes,9)
    def test_duplicate_existing(self):
        self.t.paragraphs.extend([event().line(),event().line()])
        with self.assertRaises(Integrity): self.t.read().events()
    def test_tampering(self):
        e=event(); d=json.loads(e.line()[len(PREFIX):]);d['payload']={'changed':True}
        with self.assertRaises(Integrity):Event.parse(PREFIX+json.dumps(d))
    def test_invalid_time(self):
        with self.assertRaises(Integrity):Event.build(M.key,'MANDATE','lambda','src','rev',{},observed_at_utc='2026-12-04T07:00:00')
    def test_paris_winter(self): self.assertEqual(paris('2026-12-04T07:00:00.123Z'),'2026-12-04T08:00:00.123000+01:00')
    def test_paris_summer(self): self.assertTrue(paris('2026-07-04T07:00:00Z').endswith('+02:00'))
    def test_unknown_occurred_recorded(self):self.assertIsNone(event().occurred_at_utc);self.assertIsNone(event().recorded_at_utc)
    def test_causal_chain_bad(self):
        self.t.paragraphs.append(event('DOT_RESULT').line())
        with self.assertRaises(Integrity):self.t.read().events()
    def test_cross_mission_parent(self):
        self.j.append_once(event()); m=replace(M,target='another')
        with self.assertRaises(Integrity):self.j.append_once(event(m=m,parents=(M.key+'-MANDATE',)))
    def test_false_precision(self):
        with self.assertRaises(Integrity):Event.build(M.key,'MANDATE','lambda','src','rev',{},observed_at_utc='2026-12-04T07:00:00Z',time_precision='millisecond')
    def test_zero_retry(self):
        with self.assertRaises(Integrity):self.j.append_once(event(),attempts=0)
    def test_historical_no_reemit(self):
        self.t.paragraphs.extend(fixture().paragraphs)
        with self.assertRaises(Integrity):self.j.append_once(event(m=Mission(R07_TARGET,'recognize')))

class Legacy(unittest.TestCase):
    def test_closed(self):self.assertEqual(plan(Mission(R07_TARGET,'recognize'),OK,fixture())['next_action'],'COMPLETE_NO_EFFECT')
    def test_open(self):self.assertEqual(plan(Mission(R07_TARGET,'recognize'),OK,fixture(False))['next_action'],'R08_VERIFY_AND_CLOSE_ONCE')
    def test_duplicate(self):
        f=fixture();f=replace(f,paragraphs=f.paragraphs+(f.paragraphs[0],))
        with self.assertRaises(Integrity):legacy_r07(f)
    def test_witness(self):
        f=fixture();f=replace(f,paragraphs=tuple(x.replace('fixture-witness','wrong') if x.startswith(R07+'-LAMBDA-RETURN-ACK —') else x for x in f.paragraphs))
        with self.assertRaises(Integrity):legacy_r07(f)
    def test_missing_closure_verify(self):
        f=fixture();f=replace(f,paragraphs=f.paragraphs[:-1])
        with self.assertRaises(Integrity):legacy_r07(f)
    def test_target(self):self.assertEqual(parse_project('https://chatgpt.com/g/'+R07_TARGET+'/project'),R07_TARGET)
    def test_host_invalid(self):
        with self.assertRaises(Integrity):parse_project('https://chatgpt.com.evil.example/g/'+R07_TARGET+'/project')
    def test_bad_path(self):
        with self.assertRaises(Integrity):parse_project('https://chatgpt.com/c/abc')
    def test_no_token(self):
        with self.assertRaises(Denied):GoogleDocsTransport('')
    def test_wrong_doc(self):
        with self.assertRaises(Denied):GoogleDocsTransport('fake-test-token',document_id='other')
    def test_ro_adapter(self):
        with self.assertRaises(Denied):GoogleDocsTransport('fake-test-token').append('rev',event().line())

class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.t=MemoryTransport(); self.j=Journal(self.t);self.sent=[]
        self.handlers={s:(lambda m,snap,s=s:event(s,m,rev=snap.revision,payload={'mission':asdict(m)} if s=='MANDATE' else {'proof':'offline fixture','status':'VERIFIED_SUCCESS'})) for s in ('MANDATE','TX_VERIFY','DISPATCH_REQUEST','LAMBDA_ACK','LAMBDA_VERIFY','R08')}
    def dispatch(self,m,key):self.sent.append(key)
    def status(self,m,snapshot):
        stages={e.stage for e in snapshot.events().values()}
        nxt=next((s for s in ('DOT_RX','DOT_RESULT','DOT_VERIFY') if s not in stages),None)
        return event(nxt,m,rev=snapshot.revision) if nxt else None
    def coordinator(self,**kwargs):
        return Coordinator(self.j,kwargs.pop('verify_receipt',lambda e:True),kwargs.pop('handlers',self.handlers),kwargs.pop('dispatch',self.dispatch),kwargs.pop('read_status',self.status),kwargs.pop('authorize_effect',None))
    def test_one_command_offline(self):
        c=self.coordinator();g=replace(OK,direct_available=True);r=c.run(M,g)
        self.assertEqual(r['next_action'],'COMPLETE_NO_EFFECT');self.assertEqual(self.t.writes,9);self.assertEqual(len(self.sent),1)
        again=c.run(M,g);self.assertEqual(again['history'],[]);self.assertEqual(len(self.sent),1)
    def test_no_adapter_relay(self):
        c=self.coordinator(dispatch=None);r=c.run(M,replace(OK,direct_available=True));self.assertEqual(r['next_action'],'RELAY_REQUIRED');self.assertEqual(self.t.writes,2)
    def test_unknown_dispatch_never_resend(self):
        def fail(m,key):self.sent.append(key);raise TimeoutError()
        c=self.coordinator(dispatch=fail,read_status=lambda m,s:None);g=replace(OK,direct_available=True)
        r=c.run(M,g);self.assertEqual(r['blocker'],'DISPATCH_OUTCOME_UNCERTAIN_NO_RETRY');self.assertEqual(len(self.sent),1)
        r=c.run(M,g);self.assertEqual(r['blocker'],'ACTOR_RETURN_PENDING');self.assertEqual(len(self.sent),1)
    def test_unverified_actor_proof(self):
        with self.assertRaises(Denied):self.coordinator(verify_receipt=lambda e:False).run(M,OK)
        self.assertEqual(self.t.writes,0)
    def test_no_handler(self):self.assertEqual(self.coordinator(handlers={}).run(M,OK)['blocker'],'AUTHORIZED_ACTOR_HANDLER_REQUIRED')
    def test_no_status(self):
        c=self.coordinator(read_status=None);r=c.run(M,replace(OK,direct_available=True));self.assertEqual(r['blocker'],'STATUS_ADAPTER_REQUIRED');self.assertEqual(len(self.sent),1)
    def test_existing_unverified_receipt(self):
        self.j.append_once(event())
        with self.assertRaises(Denied):self.coordinator(verify_receipt=lambda e:False).run(M,OK)
        self.assertEqual(self.t.writes,1)
    def test_wrong_actor_receipt(self):
        h=dict(self.handlers);h['MANDATE']=lambda m,s:event('TX_VERIFY',m)
        with self.assertRaises(Integrity):self.coordinator(handlers=h).run(M,OK)
    def test_step_limit(self):self.assertEqual(self.coordinator().run(M,OK,max_steps=1)['blocker'],'STEP_BOUND_REACHED')
    def test_derived_queue(self):
        self.coordinator(dispatch=None).run(M,OK);self.assertEqual(discover_missions(self.t.read()),[M])
    def test_legacy_queue(self):self.assertEqual(discover_missions(fixture()),[Mission(R07_TARGET,'recognize')])
    def test_historical_replay_no_write(self):
        self.t=MemoryTransport(fixture().paragraphs);self.j=Journal(self.t)
        r=self.coordinator().run(Mission(R07_TARGET,'recognize'),OK);self.assertEqual(r['next_action'],'COMPLETE_NO_EFFECT');self.assertEqual(self.t.writes,0)
    def test_attach_closed_no_mutation(self):
        self.t=MemoryTransport(fixture().paragraphs);self.j=Journal(self.t)
        r=self.coordinator().run(Mission(R07_TARGET,'attach'),OK);self.assertEqual(r['next_action'],'BLOCKED_ADMISSION_PREPARE_ONLY');self.assertEqual(self.t.writes,0)

class Hardening(unittest.TestCase):
    def altered(self,prefix,new):
        f=fixture();return replace(f,paragraphs=tuple(new if x.startswith(prefix) else x for x in f.paragraphs))
    def test_refused_result(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered(R07+'-DOT-RESULT —',R07+'-DOT-RESULT — REFUS'))
    def test_unclosed_header(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered(R08+' —',R08+' — NON CLOS'))
    def test_unclosed_verdict(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered('VERDICT : ','VERDICT : PENDING'))
    def test_wrong_result_identity(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered('01–03 |','01–03 | OBSERVÉ NATIVEMENT : wrong'))
    def test_unqualified_verify(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered(R08+'-VERIFY —',R08+'-VERIFY — pending'))
    def test_refused_dot_verify(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered(R07+'-DOT-VERIFY —',R07+'-DOT-VERIFY — REFUS'))
    def test_unqualified_lambda_verify(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered(R07+'-LAMBDA-RETURN-ACK-VERIFY —',R07+'-LAMBDA-RETURN-ACK-VERIFY — pending'))
    def test_scope_mismatch(self):
        t=MemoryTransport();Journal(t).append_once(event());
        with self.assertRaises(Integrity):plan(replace(M,scope='PREPARE_ONLY'),OK,t.read())
    def test_intent_mismatch(self):
        t=MemoryTransport();Journal(t).append_once(event());
        with self.assertRaises(Integrity):plan(replace(M,intent='attach'),OK,t.read())
    def test_unsupported_operation(self):
        with self.assertRaises(Denied):replace(M,operation='delete')
    def test_live_requires_policy(self):
        class OtherTransport(MemoryTransport):pass
        with self.assertRaises(Denied):Coordinator(Journal(OtherTransport()),lambda e:True)
    def test_revoke_before_handler(self):
        t=MemoryTransport();c=Coordinator(Journal(t),lambda e:True,{'MANDATE':lambda m,s:event(m=m)},authorize_effect=lambda *a:False)
        with self.assertRaises(Denied):c.run(M,OK)
        self.assertEqual(t.writes,0)
    def test_revoke_before_persist(self):
        t=MemoryTransport();c=Coordinator(Journal(t),lambda e:True,{'MANDATE':lambda m,s:event(m=m)},authorize_effect=lambda m,a,s:a!='PERSIST_MANDATE')
        with self.assertRaises(Denied):c.run(M,OK)
        self.assertEqual(t.writes,0)
    def test_wrong_mandate_payload(self):
        t=MemoryTransport();c=Coordinator(Journal(t),lambda e:True,{'MANDATE':lambda m,s:event(m=m,payload={'mission':asdict(replace(m,intent='attach'))})})
        with self.assertRaises(Integrity):c.run(M,OK)
        self.assertEqual(t.writes,0)
    def test_negative_structured_result(self):
        t=MemoryTransport();j=Journal(t)
        for stage in ('MANDATE','TX_VERIFY','DOT_RX'):j.append_once(event(stage))
        c=Coordinator(j,lambda e:True,read_status=lambda m,s:event('DOT_RESULT',m,payload={'status':'REFUSED'}))
        with self.assertRaises(Integrity):c.run(M,OK)
        self.assertEqual(t.writes,3)
    def test_partial_legacy_no_mixed_write(self):
        t=MemoryTransport(fixture(False).paragraphs);c=Coordinator(Journal(t),lambda e:True)
        self.assertEqual(c.run(Mission(R07_TARGET,'recognize'),OK)['blocker'],'HISTORIC_RECEIPT_ADAPTER_REQUIRED');self.assertEqual(t.writes,0)
    def test_revocation_after_reservation_no_send(self):
        t=MemoryTransport();j=Journal(t);sent=[]
        handlers={x:(lambda m,s,x=x:event(x,m,rev=s.revision)) for x in ('MANDATE','TX_VERIFY','DISPATCH_REQUEST')}
        c=Coordinator(j,lambda e:True,handlers,lambda m,k:sent.append(k),authorize_effect=lambda m,a,s:a!='DISPATCH')
        with self.assertRaises(Denied):c.run(M,replace(OK,direct_available=True))
        self.assertEqual(sent,[]);self.assertEqual(t.writes,3)

    def test_refusal_with_quoted_positive_marker(self):
        with self.assertRaises(Integrity):legacy_r07(self.altered(R07+'-DOT-RESULT —',R07+'-DOT-RESULT — REFUS, citation : R07 EXÉCUTÉE EN LECTURE SEULE / RECONNAISSANCE VÉRIFIABLE / AUCUNE ADMISSION.'))
    def test_revoke_during_cas_retry(self):
        t=MemoryTransport();t.fault='conflict'; calls=[]
        def gate(snapshot):
            calls.append(snapshot.revision)
            if len(calls)>1:raise Denied('revoked')
        with self.assertRaises(Denied):Journal(t).append_once(event(),before_write=gate)
        self.assertEqual(t.writes,0)
        self.assertEqual(len(calls),2)
    def test_existing_negative_result_not_complete(self):
        t=MemoryTransport();j=Journal(t)
        for stage in ('MANDATE','TX_VERIFY','DOT_RX'):j.append_once(event(stage))
        j.append_once(event('DOT_RESULT',payload={'status':'REFUSED'}))
        with self.assertRaises(Integrity):plan(M,OK,t.read())

    def test_canonical_write_forbidden_candidate(self):
        with self.assertRaises(Denied):GoogleDocsTransport('fake-test-token',write_enabled=True)
    def test_qa_write_needs_explicit_permission(self):
        with self.assertRaises(Denied):GoogleDocsTransport('fake-test-token',document_id=QA_AUTHORITY,write_enabled=True)
    def test_qa_nonfiction_refused_before_network(self):
        t=GoogleDocsTransport('fake-test-token',document_id=QA_AUTHORITY,write_enabled=True,qa_write_authorized=True)
        with self.assertRaises(Denied):t.append('rev',event().line())
    def test_rx_before_reservation_no_send(self):
        t=MemoryTransport();j=Journal(t);sent=[]
        def reserve(m,s):
            j.append_once(event('DOT_RX',m,rev=s.revision))
            return event('DISPATCH_REQUEST',m,rev=s.revision)
        h={x:(lambda m,s,x=x:event(x,m,rev=s.revision)) for x in ('MANDATE','TX_VERIFY')};h['DISPATCH_REQUEST']=reserve
        c=Coordinator(j,lambda e:True,h,lambda m,k:sent.append(k))
        self.assertEqual(c.run(M,replace(OK,direct_available=True))['blocker'],'STATUS_ADAPTER_REQUIRED')
        self.assertEqual(sent,[]);self.assertNotIn(M.key+'-DISPATCH_REQUEST',t.read().events())
    def test_rx_after_reservation_no_send(self):
        class Concurrent(MemoryTransport):
            def append(self,rev,line):
                super().append(rev,line)
                if Event.parse(line).stage=='DISPATCH_REQUEST':
                    super().append(str(self.rev),event('DOT_RX',rev=str(self.rev)).line())
        t=Concurrent();j=Journal(t);sent=[]
        h={x:(lambda m,s,x=x:event(x,m,rev=s.revision)) for x in ('MANDATE','TX_VERIFY','DISPATCH_REQUEST')}
        c=Coordinator(j,lambda e:True,h,lambda m,k:sent.append(k),authorize_effect=lambda *a:True)
        self.assertEqual(c.run(M,replace(OK,direct_available=True))['blocker'],'STATUS_ADAPTER_REQUIRED')
        self.assertEqual(sent,[]);self.assertIn(M.key+'-DOT_RX',t.read().events())

    def test_command_recognize(self):self.assertEqual(parse_command('SCCI, reconnais ce projet : https://chatgpt.com/g/'+R07_TARGET+'/project'),Mission(R07_TARGET,'recognize'))
    def test_command_attach(self):self.assertEqual(parse_command('SCCI, raccorde ce projet à ISA : https://chatgpt.com/g/'+R07_TARGET+'/project').intent,'attach')
    def test_command_create_gate(self):
        m=parse_command('SCCI, crée un projet ChatGPT nommé Démo');self.assertEqual(m.target,'name:Démo');self.assertEqual(route(m,OK,set()),'BLOCKED_ADMISSION_PREPARE_ONLY')
    def test_command_create_open_still_preflight(self):
        m=parse_command('SCCI, crée un projet ChatGPT nommé Démo');self.assertEqual(route(m,replace(OK,admission=True,production=True),set()),'REQUIRE_CREATE_PREFLIGHT')
    def test_unknown_command(self):
        with self.assertRaises(Integrity):parse_command('SCCI, supprime tous les projets')

if __name__=='__main__':unittest.main(verbosity=2)
