#[path = "../fixtures/v1.rs"]
mod v1;
use loxi_core::*;
use v1::*;

#[test]
fn two_domains_and_frozen_canon() {
    let hashes = fixture_hashes();
    let actual: Vec<String> = hashes
        .iter()
        .map(|h| h.0.iter().map(|v| format!("{v:02x}")).collect())
        .collect();
    let expected: Vec<&str> = include_str!("../fixtures/v1-sha256.txt")
        .split_whitespace()
        .collect();
    assert_eq!(actual, expected);
    assert_ne!(hashes[0], hashes[4]);
    assert_ne!(hashes[1], hashes[5]);
}
#[test]
fn framing_closed_bounded_and_exact() {
    let f = fixture("ai", "chat");
    let bytes = encode(&f.task).unwrap();
    for i in 0..bytes.len() {
        assert!(decode::<TaskRequest>(&bytes[..i]).is_err());
    }
    let mut b = bytes.clone();
    b.push(0);
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Trailing));
    let mut b = bytes.clone();
    b[5] = 2;
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Header));
    let mut b = bytes.clone();
    b[6] = 2;
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Header));
    assert_eq!(decode::<OwnerGrant>(&bytes), Err(Error::Type));
    assert_eq!(
        decode::<TaskRequest>(&vec![0; MAX_FRAME_BYTES + 1]),
        Err(Error::Limit)
    );
    let mut b = bytes.clone();
    b[9] = 255;
    b[10] = 255;
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Limit));
    let mut b = bytes.clone();
    b[11] = 0xff;
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Invalid));
    assert!(Name::new("AI").is_err());
    assert!(Name::new("a\u{0301}").is_err());
}
#[test]
fn duplicates_order_and_bounds() {
    let mut f = fixture("compute", "sha256");
    f.task
        .requirement
        .required
        .0
        .push(f.task.requirement.required.0[0].clone());
    assert_eq!(encode(&f.task), Err(Error::Order));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.affinities = List(vec![d(2), d(1)]);
    assert_eq!(encode(&f.task), Err(Error::Order));
    let mut f = fixture("compute", "sha256");
    f.task
        .requirement
        .inputs
        .0
        .push(f.task.requirement.inputs.0[0].clone());
    assert_eq!(encode(&f.task), Err(Error::Binding));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.inputs.0[0].bytes = MAX_PAYLOAD_BYTES + 1;
    assert_eq!(encode(&f.task), Err(Error::Limit));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.resources.minimum.0[0].unit = Unit::Bytes;
    assert_eq!(encode(&f.task), Err(Error::Invalid));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.resources.minimum.0[0].amount = u64::MAX;
    assert_eq!(encode(&f.task), Err(Error::Invalid));
}
#[test]
fn duplicate_raw_wire_and_unknown_enum_are_rejected() {
    for (i, passed) in negative_canon_cases().into_iter().enumerate() {
        assert!(passed, "negative canon case {i}");
    }
}
#[test]
fn hard_capabilities_affinity_is_only_preference() {
    let f = fixture("ai", "chat");
    assert!(!f
        .task
        .requirement
        .capability_match(&List(vec![q("compute", "sha256")])));
    assert!(f
        .task
        .requirement
        .capability_match(&f.announcement.declared_capabilities));
    assert!(f.announcement.declared_affinities.0.is_empty());
    let mut a = f.admission.clone();
    a.capabilities = List(vec![]);
    assert!(a
        .bind(
            &f.task,
            &f.grant,
            &f.profile,
            &f.announcement,
            &f.observation,
            &f.inventory,
            &f.offer,
            &f.policy,
            NOW
        )
        .is_err());
}
#[test]
fn cross_domain_and_full_binding_fail_closed() {
    let a = fixture("ai", "chat");
    let b = fixture("compute", "sha256");
    assert!(a
        .admission
        .bind(
            &b.task,
            &b.grant,
            &b.profile,
            &b.announcement,
            &b.observation,
            &b.inventory,
            &b.offer,
            &b.policy,
            NOW
        )
        .is_err());
    let mut altered = a.grant.clone();
    altered.session = d(99);
    assert!(a
        .admission
        .bind(
            &a.task,
            &altered,
            &a.profile,
            &a.announcement,
            &a.observation,
            &a.inventory,
            &a.offer,
            &a.policy,
            NOW
        )
        .is_err());
    for mutate in [
        |x: &mut Admission| x.epoch = EpochId([99; 16]),
        |x: &mut Admission| x.report = ReportId([99; 16]),
        |x: &mut Admission| x.worker = WorkerId([99; 16]),
        |x: &mut Admission| x.context.purpose = Purpose::Recovery,
        |x: &mut Admission| x.context.audience = Audience::DataPlane,
        |x: &mut Admission| x.context.policy_generation = 2,
        |x: &mut Admission| x.resources.slices.0[0].quantity.amount = 1,
        |x: &mut Admission| x.offer_digest = d(99),
        |x: &mut Admission| x.requirement_digest = d(99),
        |x: &mut Admission| x.dispatch_deadline_ms = 20_000,
    ] {
        let mut changed = a.admission.clone();
        mutate(&mut changed);
        assert!(changed
            .bind(
                &a.task,
                &a.grant,
                &a.profile,
                &a.announcement,
                &a.observation,
                &a.inventory,
                &a.offer,
                &a.policy,
                NOW
            )
            .is_err());
    }
    let mut foreign = a.task.clone();
    foreign.key.domain = n("compute");
    assert_eq!(encode(&foreign), Err(Error::Binding));
}
#[test]
fn persistent_overlap_across_domains_and_epochs() {
    let a = fixture("ai", "chat");
    let mut b = fixture("compute", "sha256");
    b.hold.epoch = EpochId([99; 16]);
    b.hold.resources.slices.0[0].resource = ResourceId([99; 16]);
    assert!(a.hold.resources.overlaps(&b.hold.resources));
    b.hold.resources.slices.0[0].atoms = List(vec![ResourceId([99; 16])]);
    assert!(!a.hold.resources.overlaps(&b.hold.resources));
    let mut claim = a.hold.resources.clone();
    let mut alias = claim.slices.0[0].clone();
    alias.resource = ResourceId([99; 16]);
    claim.slices.0.push(alias);
    assert_eq!(encode(&claim), Err(Error::Binding));
}
#[test]
fn ttl_skew_and_stale_reports() {
    let a = fixture("ai", "chat");
    assert!(a
        .admission
        .bind(
            &a.task,
            &a.grant,
            &a.profile,
            &a.announcement,
            &a.observation,
            &a.inventory,
            &a.offer,
            &a.policy,
            19_500
        )
        .is_err());
    assert!(a.observation.live(19_500, 20_000, 10_000).is_err());
    assert!(window().live(30_000, 0).is_err());
    assert!(window().live(8_999, 0).is_err());
    assert!(window().live(8_999, 1).is_ok());
    assert!(window().live(10_000, MAX_SKEW_MS + 1).is_err());
    assert_eq!(window().live(u64::MAX, 1), Err(Error::Overflow));
    assert!(encode(&Validity {
        issued_ms: 100,
        expires_ms: 99
    })
    .is_err());
}
#[test]
fn stable_idempotency_and_renewed_credential() {
    let a = fixture("ai", "chat");
    let entry = JournalEntry {
        key: a.task.key.clone(),
        semantic_digest: a.task.semantic_digest().unwrap(),
        state: TaskState::Unknown,
        lease: Some(a.hold.lease),
        revision: 3,
    };
    let mut grant = a.grant.clone();
    grant.grant = GrantId([88; 16]);
    grant.session = d(88);
    let mut admission = a.admission.clone();
    admission.grant = grant.grant;
    admission.grant_digest = digest(&grant).unwrap();
    admission
        .bind(
            &a.task,
            &grant,
            &a.profile,
            &a.announcement,
            &a.observation,
            &a.inventory,
            &a.offer,
            &a.policy,
            NOW,
        )
        .unwrap();
    assert_ne!(digest(&admission).unwrap(), digest(&a.admission).unwrap());
    assert_eq!(
        entry.compare(&a.task).unwrap(),
        IdempotencyDecision::Existing
    );
    let mut changed = a.task.clone();
    changed.requirement.inputs.0[0].content = d(88);
    assert_eq!(
        entry.compare(&changed).unwrap(),
        IdempotencyDecision::Conflict
    );
    changed.key.owner.subject = OwnerId([88; 16]);
    assert_eq!(entry.compare(&changed), Err(Error::Binding));
}
#[test]
fn registered_domain_policy_and_inventory_are_hard_boundaries() {
    for (domain, op) in [("ai", "chat"), ("compute", "sha256")] {
        let f = fixture(domain, op);
        let mut unknown = f.task.clone();
        unknown.requirement.operation.version = 2;
        assert!(f.policy.permits_task(&unknown, &f.profile).is_err());
        let mut unknown = f.grant.context.clone();
        unknown.key = KeyId([99; 16]);
        assert!(f.policy.permits_credential(&unknown).is_err());
        unknown = f.grant.context.clone();
        unknown.audience_id = ServiceId([99; 16]);
        assert!(f.policy.permits_credential(&unknown).is_err());
        let mut admission = f.admission.clone();
        admission.resources.slices.0[0].resource = ResourceId([99; 16]);
        assert!(admission
            .bind(
                &f.task,
                &f.grant,
                &f.profile,
                &f.announcement,
                &f.observation,
                &f.inventory,
                &f.offer,
                &f.policy,
                NOW
            )
            .is_err());
        let mut admission = f.admission.clone();
        admission.connection = ConnectionId([99; 16]);
        assert!(admission
            .bind(
                &f.task,
                &f.grant,
                &f.profile,
                &f.announcement,
                &f.observation,
                &f.inventory,
                &f.offer,
                &f.policy,
                NOW
            )
            .is_err());
        let mut changed = f.task.clone();
        changed.requirement.policy.payment = PaymentPolicy::ExternallyAuthorized;
        assert!(f.policy.permits_task(&changed, &f.profile).is_err());
        let mut changed = f.task.clone();
        changed.requirement.policy.retry = RetryPolicy::ExplicitNewRequest;
        assert!(f.policy.permits_task(&changed, &f.profile).is_err());
    }
}
#[test]
fn key_rotation_is_not_semantic_change() {
    let f = fixture("compute", "sha256");
    let entry = JournalEntry {
        key: f.task.key.clone(),
        semantic_digest: f.task.semantic_digest().unwrap(),
        state: TaskState::Unknown,
        lease: Some(f.hold.lease),
        revision: 2,
    };
    let mut policy = f.policy.clone();
    policy.generation = 2;
    for scope in &mut policy.keys.0 {
        scope.key = KeyId([24; 16]);
    }
    let mut offer = f.offer.clone();
    offer.policy_generation = 2;
    let mut grant = f.grant.clone();
    grant.context.key = KeyId([24; 16]);
    grant.context.policy_generation = 2;
    grant.grant = GrantId([88; 16]);
    grant.session = d(88);
    let mut admission = f.admission.clone();
    admission.context.key = KeyId([24; 16]);
    admission.context.policy_generation = 2;
    admission.grant = grant.grant;
    admission.grant_digest = digest(&grant).unwrap();
    admission.offer_digest = digest(&offer).unwrap();
    admission.policy_digest = digest(&policy).unwrap();
    admission
        .bind(
            &f.task,
            &grant,
            &f.profile,
            &f.announcement,
            &f.observation,
            &f.inventory,
            &offer,
            &policy,
            NOW,
        )
        .unwrap();
    assert_eq!(
        entry.compare(&f.task).unwrap(),
        IdempotencyDecision::Existing
    );
    assert_ne!(digest(&admission).unwrap(), digest(&f.admission).unwrap());
    assert!(admission
        .bind(
            &f.task,
            &grant,
            &f.profile,
            &f.announcement,
            &f.observation,
            &f.inventory,
            &offer,
            &f.policy,
            NOW
        )
        .is_err());
}
#[test]
fn signature_shape_does_not_authenticate() {
    let f = fixture("ai", "chat");
    // Intentionally synthetic, not a real signature or attestation.
    let mut signed = SignedAdmission {
        body: f.admission,
        signature: Signature(List(vec![0; 64])),
    };
    roundtrip(&signed);
    signed.signature = Signature(List(vec![0; 63]));
    assert!(encode(&signed).is_err());
    signed.body.context.algorithm = SignatureAlgorithm::Rs256;
    signed.signature = Signature(List(vec![0; 64]));
    assert!(encode(&signed).is_err());
}
#[test]
fn review_p1_a_ticket_rejects_inconsistent_grant_and_profile() {
    for (domain, operation) in [("ai", "chat"), ("compute", "sha256")] {
        for variant in 0..3 {
            let mut f = fixture(domain, operation);
            let mut grant = f.grant.clone();
            let mut admission = f.admission.clone();
            match variant {
                0 => grant.requirement_digest = d(98),
                1 => {
                    grant.context.audience_id = ServiceId([98; 16]);
                    let mut scope = f.policy.keys.0[0].clone();
                    scope.audience_id = grant.context.audience_id;
                    f.policy.keys.0.insert(3, scope);
                    admission.policy_digest = digest(&f.policy).unwrap();
                }
                2 => admission.profile.identity = d(98),
                _ => unreachable!(),
            }
            admission.grant_digest = digest(&grant).unwrap();
            let mut hold = f.hold.clone();
            hold.admission_digest = digest(&admission).unwrap();
            let ticket = DataTicket {
                context: context(domain, Purpose::DataAccess, Audience::DataPlane),
                ticket: TicketId([20; 16]),
                key: admission.key.clone(),
                grant: grant.grant,
                admission_digest: hold.admission_digest,
                lease: hold.lease,
                worker: hold.worker,
                epoch: hold.epoch,
                report: hold.report,
                connection: hold.connection,
                profile: admission.profile.clone(),
                resources_digest: digest(&hold.resources).unwrap(),
                fence: hold.fence,
                access: DataAccess::Read,
                payload: f.task.requirement.inputs.0[0].clone(),
            };
            assert_eq!(
                admission.bind(
                    &f.task,
                    &grant,
                    &f.profile,
                    &f.announcement,
                    &f.observation,
                    &f.inventory,
                    &f.offer,
                    &f.policy,
                    NOW
                ),
                Err(Error::Binding)
            );
            assert_eq!(
                ticket.bind(&admission, &f.task, &grant, &hold, &f.policy, NOW),
                Err(Error::Binding),
                "{domain} variant {variant}"
            );
        }
    }
}
#[test]
fn review_p1_b_admission_requires_exact_announced_slice() {
    for (domain, operation) in [("ai", "chat"), ("compute", "sha256")] {
        let f = fixture(domain, operation);
        check(&f);
        for variant in 0..2 {
            let mut announcement = f.announcement.clone();
            if variant == 0 {
                announcement.declared_resources.0.clear();
            } else {
                announcement.declared_resources.0[0].quantity.amount += 1;
            }
            let mut observation = f.observation.clone();
            observation.announcement_digest = digest(&announcement).unwrap();
            let mut admission = f.admission.clone();
            admission.observation_digest = digest(&observation).unwrap();
            assert!(f.inventory.permits(&admission.resources).unwrap());
            assert_eq!(
                admission.bind(
                    &f.task,
                    &f.grant,
                    &f.profile,
                    &announcement,
                    &observation,
                    &f.inventory,
                    &f.offer,
                    &f.policy,
                    NOW
                ),
                Err(Error::Binding),
                "{domain} variant {variant}"
            );
        }
    }
}
#[test]
fn review_p1_c_revocation_and_replay_keys() {
    let fresh = RevocationFreshness {
        max_staleness_ms: 100,
    };
    assert_eq!(fresh.deadline(9_901, NOW), Ok(10_001));
    assert_eq!(fresh.deadline(9_900, NOW), Err(Error::Invalid));
    assert_eq!(fresh.deadline(NOW + 1, NOW), Err(Error::Invalid));
    assert_eq!(fresh.deadline(u64::MAX, u64::MAX), Err(Error::Overflow));
    assert_eq!(
        RevocationFreshness {
            max_staleness_ms: 0
        }
        .deadline(NOW, NOW),
        Err(Error::Invalid)
    );
    assert_eq!(
        RevocationFreshness {
            max_staleness_ms: MAX_OWNER_GRANT_TTL_MS + 1
        }
        .deadline(NOW, NOW),
        Err(Error::Invalid)
    );
    let f = fixture("compute", "sha256");
    let mut g = f.grant.clone();
    g.context.key = KeyId([98; 16]);
    g.context.policy_generation += 1;
    g.session = d(98);
    assert_eq!(g.replay_key().unwrap(), f.grant.replay_key().unwrap());
    g.grant = GrantId([98; 16]);
    assert_ne!(g.replay_key().unwrap(), f.grant.replay_key().unwrap());
    assert_eq!(g.requirement_digest, f.grant.requirement_digest);
    let k = WorkerInvocationKey::from_hold(&f.hold).unwrap();
    let mut hold = f.hold.clone();
    hold.epoch = EpochId([98; 16]);
    assert_eq!(WorkerInvocationKey::from_hold(&hold).unwrap(), k);
    hold.lease = LeaseId([98; 16]);
    assert_ne!(WorkerInvocationKey::from_hold(&hold).unwrap(), k);
    assert_eq!(WorkerInvocationKey::from_hold(&hold).unwrap().key, k.key);
}
#[test]
fn hold_intent_ack_recovery_and_ticket_correlation() {
    let a = fixture("compute", "sha256");
    let c = LeaseCorrelation::from_hold(&a.hold).unwrap();
    let intent = DispatchIntent {
        key: a.hold.key.clone(),
        lease: a.hold.lease,
        hold_digest: digest(&a.hold).unwrap(),
        fence: a.hold.fence,
        admission_digest: a.hold.admission_digest,
        dispatch_deadline_ms: a.admission.dispatch_deadline_ms,
    };
    intent.bind(&a.hold, &a.admission, NOW).unwrap();
    let mut unknown = a.hold.clone();
    unknown.slot_state = SlotState::Quarantined;
    assert!(intent.bind(&unknown, &a.admission, NOW).is_err());
    let ack = TerminalAck {
        correlation: c.clone(),
        terminal: TerminalState::Completed,
        evidence: EvidenceKind::OriginalProcessStopped,
        evidence_digest: d(20),
        result: Some(d(21)),
    };
    roundtrip(&ack);
    ReleaseProof::Ack(ack.clone())
        .matches_hold(&unknown)
        .unwrap();
    let mut stale = unknown.clone();
    stale.fence += 1;
    assert!(ReleaseProof::Ack(ack.clone()).matches_hold(&stale).is_err());
    let mut invalid = ack.clone();
    invalid.evidence = EvidenceKind::NeverEnqueued;
    assert!(encode(&invalid).is_err());
    let recovery = RecoveryBinding {
        context: context("compute", Purpose::Recovery, Audience::Grid),
        key: c.key.clone(),
        lease: c.lease,
        worker: c.worker,
        epoch: c.epoch,
        report: c.report,
        connection: c.connection,
        admission_digest: c.admission_digest,
        resources_digest: c.resources_digest,
        fence: c.fence,
        proof_digest: a.hold.recovery_commitment,
    };
    recovery.bind(&unknown, &a.policy, NOW).unwrap();
    let proof = Reconciliation {
        correlation: c.clone(),
        recovery_binding_digest: digest(&recovery).unwrap(),
        recovery_commitment: a.hold.recovery_commitment,
        evidence: EvidenceKind::RecoveredStopped,
        evidence_digest: d(22),
    };
    roundtrip(&proof);
    proof.bind(&recovery, &unknown, &a.policy, NOW).unwrap();
    ReleaseProof::Recovery(proof.clone())
        .matches_hold(&unknown)
        .unwrap();
    let mut wrong = proof;
    wrong.recovery_commitment = d(99);
    assert!(ReleaseProof::Recovery(wrong)
        .matches_hold(&unknown)
        .is_err());
    let ticket = DataTicket {
        context: context("compute", Purpose::DataAccess, Audience::DataPlane),
        ticket: TicketId([20; 16]),
        key: c.key.clone(),
        grant: a.grant.grant,
        admission_digest: c.admission_digest,
        lease: c.lease,
        worker: c.worker,
        epoch: c.epoch,
        report: c.report,
        connection: c.connection,
        profile: a.admission.profile.clone(),
        resources_digest: c.resources_digest,
        fence: c.fence,
        access: DataAccess::Read,
        payload: a.task.requirement.inputs.0[0].clone(),
    };
    ticket
        .bind(&a.admission, &a.task, &a.grant, &a.hold, &a.policy, NOW)
        .unwrap();
    let mut wrong = ticket.clone();
    wrong.payload.id = d(99);
    assert!(wrong
        .bind(&a.admission, &a.task, &a.grant, &a.hold, &a.policy, NOW)
        .is_err());
    let no_dispatch = NoDispatchProof {
        correlation: c.clone(),
        intent_digest: Some(digest(&intent).unwrap()),
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(24),
    };
    no_dispatch.bind(&a.hold, Some(&intent)).unwrap();
    assert!(no_dispatch.bind(&a.hold, None).is_err());
    assert!(ticket
        .bind(&a.admission, &a.task, &a.grant, &unknown, &a.policy, NOW)
        .is_err());
    roundtrip(&ticket);
    let receipt = SettlementReceipt {
        correlation: c,
        receipt: ReceiptId([23; 16]),
        proof_digest: digest(&ack).unwrap(),
        evidence_digest: d(20),
        evidence: EvidenceKind::OriginalProcessStopped,
        settled_ms: NOW,
    };
    roundtrip(&receipt);
    receipt
        .matches_proof(&ReleaseProof::Ack(ack.clone()))
        .unwrap();
    let mut foreign = ack;
    foreign.result = Some(d(99));
    assert!(receipt.matches_proof(&ReleaseProof::Ack(foreign)).is_err());
}
