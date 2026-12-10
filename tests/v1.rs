#[path = "../fixtures/v1.rs"]
mod fixture_data;
use fixture_data::*;
use loxi_core::*;

fn fail<T: core::fmt::Debug>(r: Result<T, Error>) {
    assert!(r.is_err(), "unexpected success: {r:?}")
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

#[test]
fn two_domains_and_independent_exact_canon() {
    let frames = fixture_vectors();
    let hashes = fixture_hashes();
    assert_eq!(
        frames.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        include_str!("../fixtures/contract-bytes.txt")
            .split_whitespace()
            .collect::<Vec<_>>()
    );
    assert_eq!(
        hashes.iter().map(|h| hex(&h.0)).collect::<Vec<_>>(),
        include_str!("../fixtures/v1-sha256.txt")
            .split_whitespace()
            .collect::<Vec<_>>()
    );
    assert_ne!(hashes[3], hashes[23]);
    assert_ne!(hashes[4], hashes[24]);
}
#[test]
fn framing_closed_bounded_and_exact() {
    let f = fixture("ai", "chat");
    let bytes = encode(&f.task).unwrap();
    for i in 0..bytes.len() {
        fail(decode::<TaskRequest>(&bytes[..i]));
    }
    let mut b = bytes.clone();
    b.push(0);
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Trailing));
    b = bytes.clone();
    b[5] = 1;
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Header));
    b = bytes.clone();
    b[6] = 2;
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Header));
    assert_eq!(decode::<OwnerGrant>(&bytes), Err(Error::Type));
    assert_eq!(
        decode::<TaskRequest>(&vec![0; MAX_FRAME_BYTES + 1]),
        Err(Error::Limit)
    );
    b = bytes.clone();
    b[9..11].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Limit));
    b = bytes;
    b[11] = 0xff;
    assert_eq!(decode::<TaskRequest>(&b), Err(Error::Invalid));
    fail(Name::new("AI"));
    fail(Name::new("a\u{0301}"));
    let mut f = fixture("compute", "sha256");
    f.task.key.request = RequestId([0; 16]);
    fail(encode(&f.task));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.operation.version = 0;
    fail(encode(&f.task));
}
#[test]
fn duplicate_order_payload_and_axis_bounds() {
    let mut f = fixture("compute", "sha256");
    f.task
        .requirement
        .required
        .0
        .push(f.task.requirement.required.0[0].clone());
    assert_eq!(encode(&f.task), Err(Error::Order));
    let mut f = fixture("compute", "sha256");
    f.task
        .requirement
        .inputs
        .0
        .push(f.task.requirement.inputs.0[0].clone());
    assert_eq!(encode(&f.task), Err(Error::Binding));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.parameters = Some(f.task.requirement.inputs.0[0].clone());
    fail(encode(&f.task));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.inputs.0[0].bytes = MAX_PAYLOAD_BYTES + 1;
    assert_eq!(encode(&f.task), Err(Error::Limit));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.resources.axes.0[0].unit = Unit::Bytes;
    assert_eq!(encode(&f.task), Err(Error::Invalid));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.resources.axes.0[0].max = u64::MAX;
    assert_eq!(encode(&f.task), Err(Error::Invalid));
    let mut f = fixture("compute", "sha256");
    f.task.requirement.resources.axes.0.reverse();
    assert_eq!(encode(&f.task), Err(Error::Order));
    let mut f = fixture("compute", "sha256");
    f.policy.profiles = List(vec![d(2), d(1)]);
    assert_eq!(encode(&f.policy), Err(Error::Order));
    let mut f = fixture("compute", "sha256");
    f.inventory.topology.pools.0[0]
        .axes
        .0
        .push(ResourceKind::Ram);
    assert_eq!(encode(&f.inventory), Err(Error::Order));
}
#[test]
fn duplicate_raw_wire_and_unknown_enum_are_rejected() {
    for (i, p) in negative_canon_cases().into_iter().enumerate() {
        assert!(p, "negative canon case {i}");
    }
}
#[test]
fn hard_capabilities_without_affinity_or_idle() {
    let f = fixture("ai", "chat");
    assert!(!f
        .task
        .requirement
        .capability_match(&List(vec![q("compute", "sha256")])));
    assert!(f.task.requirement.capability_match(&f.profile.capabilities));
    let mut a = f.admission.clone();
    a.capabilities = List(vec![]);
    fail(a.bind(&f.inputs(), NOW));
    let mut f = f;
    f.observation.eligibility = Eligibility::Unknown;
    f.rehash();
    fail(f.admission.bind(&f.inputs(), NOW));
}
#[test]
fn cross_domain_and_full_placement_binding_fail_closed() {
    let a = fixture("ai", "chat");
    let b = fixture("compute", "sha256");
    fail(a.admission.bind(&b.inputs(), NOW));
    let mut inputs = a.inputs();
    inputs.owner_session = d(99);
    fail(a.admission.bind(&inputs, NOW));
    for mutate in [
        |p: &mut Placement| p.grid = ServiceId([99; 16]),
        |p: &mut Placement| p.authority_epoch = 2,
        |p: &mut Placement| p.host = HostId([99; 16]),
        |p: &mut Placement| p.worker = WorkerId([99; 16]),
        |p: &mut Placement| p.executor = ExecutorId([99; 16]),
        |p: &mut Placement| p.epoch = EpochId([99; 16]),
        |p: &mut Placement| p.report = ReportId([99; 16]),
        |p: &mut Placement| p.connection = ConnectionId([99; 16]),
        |p: &mut Placement| p.seq = 2,
        |p: &mut Placement| p.registry_rev = 2,
        |p: &mut Placement| p.inventory_digest = d(99),
        |p: &mut Placement| p.topology_digest = d(99),
        |p: &mut Placement| p.snapshot_digest = d(99),
        |p: &mut Placement| p.expected_custody_rev = 2,
        |p: &mut Placement| p.node_policy_rev = 2,
        |p: &mut Placement| p.node_policy_digest = d(99),
        |p: &mut Placement| p.announcement_digest = d(99),
        |p: &mut Placement| p.node_report_digest = d(99),
        |p: &mut Placement| p.observation_digest = d(99),
        |p: &mut Placement| p.descriptor_digest = d(99),
        |p: &mut Placement| p.manifest_digest = d(99),
        |p: &mut Placement| p.provision_digest = d(99),
        |p: &mut Placement| p.authorization_digest = d(99),
        |p: &mut Placement| p.grid_ledger_digest = d(99),
        |p: &mut Placement| p.claim_digest = d(99),
    ] {
        let mut f = a.clone();
        mutate(&mut f.admission.placement);
        f.offer.placement = f.admission.placement.clone();
        f.admission.offer_digest = digest(&f.offer).unwrap();
        fail(f.admission.bind(&f.inputs(), NOW));
    }
    for mutate in [
        |x: &mut Admission| x.context.purpose = Purpose::Recovery,
        |x: &mut Admission| x.context.audience = Audience::DataPlane,
        |x: &mut Admission| x.context.policy_generation = 2,
        |x: &mut Admission| x.context.issuer = AuthorityId([99; 16]),
        |x: &mut Admission| x.context.key = KeyId([99; 16]),
        |x: &mut Admission| x.grant = GrantId([99; 16]),
        |x: &mut Admission| x.requirement_digest = d(99),
        |x: &mut Admission| x.dispatch_deadline_ms = 20000,
        |x: &mut Admission| x.offer_digest = d(99),
        |x: &mut Admission| x.policy_digest = d(99),
        |x: &mut Admission| x.resources.pools.0[0].axes.0[0].amount = 1,
    ] {
        let mut c = a.admission.clone();
        mutate(&mut c);
        fail(c.bind(&a.inputs(), NOW));
    }
    let mut foreign = a.task.clone();
    foreign.key.domain = n("compute");
    assert_eq!(encode(&foreign), Err(Error::Binding));
}
fn charge(f: &Fixture, id: u8) -> ChargeRow {
    ChargeRow {
        grid: f.admission.placement.grid,
        authority_epoch: 1,
        lease: LeaseId([id; 16]),
        invocation: InvocationId([id; 16]),
        fence: u64::from(id),
        claim: f.admission.resources.clone(),
    }
}
#[test]
fn persistent_pool_alias_and_exclusive_quota_across_domains() {
    let a = fixture("ai", "chat");
    let b = fixture("compute", "sha256");
    assert_eq!(a.inventory.topology, b.inventory.topology);
    assert_eq!(a.admission.resources, b.admission.resources);
    let t = &a.inventory.topology;
    let budget = &a.snapshot.budget;
    let mut g = a.grid_charges.clone();
    g.charges.0.push(charge(&a, 1));
    assert_eq!(
        can_charge(t, budget, &g, &b.admission.resources),
        Ok(ChargeDecision::Fits)
    );
    let mut x = b.admission.resources.clone();
    x.pools.0[0].axes.0[0].amount = 3100;
    assert!(matches!(
        can_charge(t, budget, &g, &x),
        Ok(ChargeDecision::Denied(ChargeDenial::Insufficient {
            kind: ResourceKind::Cpu,
            ..
        }))
    ));
    x.pools.0[0].axes.0[0].amount = 1000;
    x.pools.0[0].axes.0[1].amount = 13000;
    assert!(matches!(
        can_charge(t, budget, &g, &x),
        Ok(ChargeDecision::Denied(ChargeDenial::Insufficient {
            kind: ResourceKind::Ram,
            ..
        }))
    ));
    fail(t.resolve_aliases(&[
        (ResourceId([5; 16]), ResourceKind::Cpu),
        (ResourceId([7; 16]), ResourceKind::Cpu),
    ]));
    assert_eq!(
        t.resolve_aliases(&[
            (ResourceId([5; 16]), ResourceKind::Cpu),
            (ResourceId([6; 16]), ResourceKind::Ram)
        ])
        .unwrap()
        .len(),
        2
    );
    let mut dup = a.admission.resources.clone();
    let mut p = dup.pools.0[0].clone();
    p.pool = PoolId([99; 16]);
    dup.pools.0.push(p);
    fail(encode(&dup));
    let mut t = t.clone();
    t.pools.0[0].mode = PoolMode::Exclusive;
    let td = digest(&t).unwrap();
    let mut budget = budget.clone();
    budget.topology_digest = td;
    g.topology_digest = td;
    g.charges.0[0].claim.topology_digest = td;
    let mut c = a.admission.resources.clone();
    c.topology_digest = td;
    assert_eq!(
        remaining(&t, &budget, &g).unwrap().pools.0[0].occupancy,
        Occupancy::ExclusiveOccupied
    );
    assert!(matches!(
        can_charge(&t, &budget, &g, &c),
        Ok(ChargeDecision::Denied(
            ChargeDenial::ExclusiveOccupied { .. }
        ))
    ));
    let mut row = charge(&a, 2);
    row.claim.topology_digest = td;
    g.charges.0.push(row);
    fail(remaining(&t, &budget, &g));
}
#[test]
fn quota_unknown_zero_overcommit_and_union_bound() {
    let f = fixture("compute", "sha256");
    let t = &f.inventory.topology;
    let mut budget = f.snapshot.budget.clone();
    let mut g = f.grid_charges.clone();
    g.charges.0.push(charge(&f, 1));
    let mut n = g.clone();
    assert_eq!(merge_charges(&g, &n).unwrap(), g);
    let mut row = charge(&f, 2);
    n.charges.0.push(row.clone());
    let u = merge_charges(&g, &n).unwrap();
    assert_eq!(u.charges.0.len(), 2);
    let r = remaining(t, &budget, &u).unwrap();
    assert_eq!(r.pools.0[0].axes.0[0].used, 2000);
    n.charges.0[0].claim.pools.0[0].axes.0[0].amount += 1;
    assert_eq!(merge_charges(&g, &n), Err(Error::Binding));
    n = g.clone();
    row.invocation = g.charges.0[0].invocation;
    n.charges.0 = vec![row];
    assert_eq!(merge_charges(&g, &n), Err(Error::Binding));
    budget.rows.0[0].axes.0[0].value = 500;
    let rem = remaining(t, &budget, &g).unwrap();
    assert_eq!(
        rem.pools.0[0].axes.0[0].status,
        RemainingStatus::Overcommitted { budget: 500 }
    );
    assert!(matches!(
        can_charge(t, &budget, &g, &f.admission.resources),
        Ok(ChargeDecision::Denied(
            ChargeDenial::HostOvercommitted { .. }
        ))
    ));
    budget.rows.0[0].axes.0[0].state = BudgetState::Unknown;
    budget.rows.0[0].axes.0[0].reason = BudgetUnknownReason::Unenforceable;
    budget.rows.0[0].axes.0[0].value = 0;
    assert!(matches!(
        can_charge(t, &budget, &g, &f.admission.resources),
        Ok(ChargeDecision::Denied(ChargeDenial::UnknownBudget { .. }))
    ));
    assert_eq!(
        remaining(t, &budget, &g).unwrap().pools.0[0].axes.0[0].used,
        1000
    );
    budget.rows.0[0].axes.0[0].state = BudgetState::Known;
    budget.rows.0[0].axes.0[0].reason = BudgetUnknownReason::Known;
    assert_eq!(
        remaining(t, &budget, &f.grid_charges).unwrap().pools.0[0]
            .axes
            .0[0]
            .status,
        RemainingStatus::Known { remaining: 0 }
    );
    g.charges = List((1..=32).map(|i| charge(&f, i)).collect());
    assert_eq!(merge_charges(&g, &g).unwrap().charges.0.len(), 32);
    n = f.grid_charges.clone();
    n.charges = List(vec![charge(&f, 33)]);
    assert_eq!(merge_charges(&g, &n), Err(Error::Limit));
    g.charges = List((1..=20).map(|i| charge(&f, i)).collect());
    n.charges = List((21..=40).map(|i| charge(&f, i)).collect());
    assert_eq!(merge_charges(&g, &n), Err(Error::Limit));
    let mut wrong = f.grid_charges.clone();
    wrong.host = HostId([99; 16]);
    assert_eq!(merge_charges(&g, &wrong), Err(Error::Binding));
    let mut amount = ResourceAmount {
        kind: ResourceKind::Network,
        unit: Unit::BitsPerSecond,
        amount: 1_000_000_000_000_000,
    };
    roundtrip(&amount);
    amount.amount += 1;
    assert_eq!(encode(&amount), Err(Error::Invalid));
}
#[test]
fn independent_unknown_and_global_overcommit_uma() {
    let f = fixture("compute", "sha256");
    let mut t = f.inventory.topology.clone();
    let second = PoolId([30; 16]);
    t.pools.0.push(PoolDescriptor {
        pool: second,
        mode: PoolMode::Quota,
        axes: List(vec![ResourceKind::Storage]),
    });
    let td = digest(&t).unwrap();
    let mut budget = f.snapshot.budget.clone();
    budget.topology_digest = td;
    budget.rows.0.push(BudgetRow {
        pool: second,
        axes: List(vec![AxisBudget {
            kind: ResourceKind::Storage,
            state: BudgetState::Unknown,
            reason: BudgetUnknownReason::NotMeasured,
            value: 0,
        }]),
    });
    let mut c = f.admission.resources.clone();
    c.topology_digest = td;
    let mut g = f.grid_charges.clone();
    g.topology_digest = td;
    assert_eq!(can_charge(&t, &budget, &g, &c), Ok(ChargeDecision::Fits));
    let mut row = charge(&f, 1);
    row.claim = ResourceClaim {
        host: t.host,
        topology_digest: td,
        pools: List(vec![PoolCharge {
            pool: second,
            axes: List(vec![ResourceAmount {
                kind: ResourceKind::Storage,
                unit: Unit::Bytes,
                amount: 2,
            }]),
        }]),
    };
    g.charges.0.push(row);
    budget.rows.0[1].axes.0[0] = AxisBudget {
        kind: ResourceKind::Storage,
        state: BudgetState::Known,
        reason: BudgetUnknownReason::Known,
        value: 1,
    };
    assert!(
        matches!(can_charge(&t,&budget,&g,&c),Ok(ChargeDecision::Denied(ChargeDenial::HostOvercommitted{pool,..})) if pool==second)
    );
    let pool = PoolId([4; 16]);
    let t = ResourceTopology {
        host: t.host,
        generation: 1,
        pools: List(vec![PoolDescriptor {
            pool,
            mode: PoolMode::Quota,
            axes: List(vec![ResourceKind::UnifiedMemory]),
        }]),
        aliases: List(vec![]),
    };
    let td = digest(&t).unwrap();
    let budget = ResourceBudget {
        host: t.host,
        topology_digest: td,
        rows: List(vec![BudgetRow {
            pool,
            axes: List(vec![AxisBudget {
                kind: ResourceKind::UnifiedMemory,
                state: BudgetState::Known,
                reason: BudgetUnknownReason::Known,
                value: 6,
            }]),
        }]),
    };
    let c = ResourceClaim {
        host: t.host,
        topology_digest: td,
        pools: List(vec![PoolCharge {
            pool,
            axes: List(vec![ResourceAmount {
                kind: ResourceKind::UnifiedMemory,
                unit: Unit::Bytes,
                amount: 4,
            }]),
        }]),
    };
    let mut g = ResourceLedgerView {
        host: t.host,
        topology_digest: td,
        charges: List(vec![]),
    };
    assert_eq!(can_charge(&t, &budget, &g, &c), Ok(ChargeDecision::Fits));
    let mut row = charge(&f, 1);
    row.claim = c.clone();
    g.charges.0.push(row);
    let mut next = c.clone();
    next.pools.0[0].axes.0[0].amount = 3;
    assert!(matches!(
        can_charge(&t, &budget, &g, &next),
        Ok(ChargeDecision::Denied(ChargeDenial::Insufficient {
            kind: ResourceKind::UnifiedMemory,
            ..
        }))
    ));
    let mut wrong = c;
    wrong.pools.0[0].axes.0[0].kind = ResourceKind::Ram;
    fail(validate_plan(&t, &wrong));
}
#[test]
fn ttl_skew_snapshot_and_deadline_caps() {
    let a = fixture("ai", "chat");
    fail(a.admission.bind(&a.inputs(), 19500));
    fail(a.observation.live(19500, 20000, 10000));
    fail(window().live(30000, 0));
    fail(window().live(8999, 0));
    assert!(window().live(8999, 1).is_ok());
    fail(window().live(NOW, MAX_SKEW_MS + 1));
    assert_eq!(window().live(u64::MAX, 1), Err(Error::Overflow));
    fail(encode(&Validity {
        issued_ms: 100,
        expires_ms: 99,
    }));
    let mut inputs = a.inputs();
    inputs.owner_expires_ms = DD - 1;
    fail(a.admission.bind(&inputs, NOW));
    for mutation in [
        |f: &mut Fixture| f.observation.authenticated_until_ms = DD - 1,
        |f: &mut Fixture| f.observation.revocation_until_ms = DD - 1,
        |f: &mut Fixture| f.inventory.validity.expires_ms = DD - 1,
        |f: &mut Fixture| f.authorization.validity.expires_ms = DD - 1,
        |f: &mut Fixture| f.provision.validity.expires_ms = DD - 1,
        |f: &mut Fixture| f.executor.validity.expires_ms = DD - 1,
        |f: &mut Fixture| f.executor.guarantees.0[0].validity.expires_ms = DD - 1,
        |f: &mut Fixture| f.offer.validity.expires_ms = DD - 1,
        |f: &mut Fixture| f.grant.context.validity.expires_ms = DD - 1,
        |f: &mut Fixture| f.policy.freshness.report_ttl_ms = DD - 1 - 9200,
        |f: &mut Fixture| f.policy.freshness.heartbeat_ttl_ms = DD - 1 - 9500,
    ] {
        let mut f = a.clone();
        mutation(&mut f);
        f.announcement.executors.0[0].descriptor_digest = digest(&f.executor).unwrap();
        f.rehash();
        fail(f.admission.bind(&f.inputs(), NOW));
    }
    let mut f = a;
    f.snapshot.remaining_local_ttl_ms = 4901;
    fail(encode(&f.snapshot));
}
#[test]
fn revocation_checked_exact_example_and_observation_cap() {
    let fresh = RevocationFreshness {
        max_staleness_ms: 200,
    };
    assert_eq!(fresh.deadline(900, 1000), Ok(1100));
    assert_eq!(fresh.deadline(900, 1100), Err(Error::Invalid));
    assert_eq!(fresh.deadline(1001, 1000), Err(Error::Invalid));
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
    // Use the exact requested 1000/900/200 admission case with other sources shifted into the same time window.
    let mut f = fixture("compute", "sha256");
    fn shift(v: &mut Validity) {
        v.issued_ms = v.issued_ms.saturating_sub(9000).max(1);
        v.expires_ms -= 9000;
    }
    shift(&mut f.task.requirement.window);
    shift(&mut f.inventory.validity);
    shift(&mut f.challenge.validity);
    shift(&mut f.executor.validity);
    for e in &mut f.executor.guarantees.0 {
        shift(&mut e.validity)
    }
    shift(&mut f.provision.validity);
    shift(&mut f.authorization.validity);
    shift(&mut f.offer.validity);
    shift(&mut f.grant.context.validity);
    shift(&mut f.admission.context.validity);
    f.snapshot.started_ms = 1;
    f.snapshot.finished_ms = 100;
    f.snapshot.expires_ms = 5001;
    f.report.issued_ms = 200;
    f.observation.reported_ms = 200;
    f.observation.heartbeat_ms = 500;
    f.observation.observed_ms = 600;
    f.observation.authenticated_until_ms = 21000;
    f.observation.revocation_until_ms = 1200;
    f.announcement.executors.0[0].descriptor_digest = digest(&f.executor).unwrap();
    let semantic = f.task.semantic_digest().unwrap();
    f.grant.requirement_digest = semantic;
    f.admission.requirement_digest = semantic;
    f.hold.semantic_digest = semantic;
    f.admission.dispatch_deadline_ms = 1050;
    f.rehash();
    // Explicit fields avoid relying on a caller-derived cap.
    let mut b = f.inputs();
    b.confirmed_through_ms = Some(900);
    b.revocation_freshness = fresh;
    assert_eq!(f.admission.bind(&b, 1000), Ok(()));
    let mut a = f.admission.clone();
    a.dispatch_deadline_ms = 1101;
    fail(a.bind(&b, 1000));
    a.dispatch_deadline_ms = 1100;
    assert_eq!(a.bind(&b, 1000), Ok(()));
    fail(a.bind(&b, 1100));
    let mut b = f.inputs();
    b.revocation_freshness = fresh;
    b.confirmed_through_ms = None;
    fail(f.admission.bind(&b, 1000));
    b.confirmed_through_ms = Some(1001);
    fail(f.admission.bind(&b, 1000));
    b.confirmed_through_ms = Some(800);
    fail(f.admission.bind(&b, 1000));
    f.observation.revocation_until_ms = 1049;
    f.rehash();
    let mut b = f.inputs();
    b.confirmed_through_ms = Some(900);
    b.revocation_freshness = fresh;
    fail(f.admission.bind(&b, 1000));
}
#[test]
fn stable_idempotency_key_rotation_and_exact_replay() {
    let a = fixture("ai", "chat");
    let entry = JournalEntry {
        key: a.task.key.clone(),
        semantic_digest: a.task.semantic_digest().unwrap(),
        state: TaskState::Unknown,
        lease: Some(LeaseCorrelation::from_hold(&a.hold).unwrap().lease_key()),
        revision: 3,
    };
    let mut f = a.clone();
    f.policy.generation = 2;
    for s in &mut f.policy.keys.0 {
        s.key = KeyId([24; 16])
    }
    f.offer.policy_generation = 2;
    f.grant.context.key = KeyId([24; 16]);
    f.grant.context.policy_generation = 2;
    f.grant.session = d(88);
    f.admission.context.key = KeyId([24; 16]);
    f.admission.context.policy_generation = 2;
    assert_eq!(f.grant.replay_key().unwrap(), a.grant.replay_key().unwrap());
    f.grant.grant = GrantId([88; 16]);
    f.admission.grant = f.grant.grant;
    f.hold.grant = f.grant.grant;
    assert_ne!(f.grant.replay_key().unwrap(), a.grant.replay_key().unwrap());
    f.rehash();
    assert_eq!(f.admission.bind(&f.inputs(), NOW), Ok(()));
    assert_ne!(digest(&f.admission).unwrap(), digest(&a.admission).unwrap());
    assert_eq!(entry.compare(&f.task), Ok(IdempotencyDecision::Existing));
    let mut changed = f.task.clone();
    changed.requirement.inputs.0[0].content = d(88);
    assert_eq!(entry.compare(&changed), Ok(IdempotencyDecision::Conflict));
    changed.key.owner.subject = OwnerId([88; 16]);
    assert_eq!(entry.compare(&changed), Err(Error::Binding));
    fail(f.admission.bind(&a.inputs(), NOW));
    let k = WorkerInvocationKey::from_hold(&a.hold).unwrap();
    let mut h = a.hold.clone();
    h.placement.epoch = EpochId([98; 16]);
    let k2 = WorkerInvocationKey::from_hold(&h).unwrap();
    assert_eq!(k.key, k2.key);
    assert_eq!(k.lease, k2.lease);
    assert_ne!(k.hold_digest, k2.hold_digest);
    h.lease = LeaseId([98; 16]);
    assert_ne!(WorkerInvocationKey::from_hold(&h).unwrap().lease, k.lease);
    let mut j = entry;
    j.lease = None;
    fail(encode(&j));
    j.state = TaskState::Accepted;
    roundtrip(&j);
}
#[test]
fn domain_policy_exact_operation_and_scope_even_after_rehash() {
    let a = fixture("compute", "sha256");
    let mut f = a.clone();
    let other = q("compute", "other");
    f.policy.operations.0.insert(0, other.clone());
    f.task.requirement.operation = other.clone();
    let semantic = f.task.semantic_digest().unwrap();
    f.grant.requirement_digest = semantic;
    f.admission.requirement_digest = semantic;
    f.hold.semantic_digest = semantic;
    f.admission.operation = other.clone();
    f.offer.operation = other.clone();
    f.authorization.operation = other;
    f.rehash();
    roundtrip(&SignedAdmission {
        body: f.admission.clone(),
        signature: sig(),
    });
    fail(f.admission.bind(&f.inputs(), NOW)); // same domain, rehashed task+offer+admission, but profile/manifest operation is unchanged
    for mutate in [
        |f: &mut Fixture| f.authorization.operation = q("compute", "other"),
        |f: &mut Fixture| f.offer.operation = q("compute", "other"),
    ] {
        let mut f = a.clone();
        mutate(&mut f);
        f.rehash();
        fail(f.admission.bind(&f.inputs(), NOW));
    }
    let mut f = a.clone();
    f.grant.context.audience_id = ServiceId([98; 16]);
    let mut key = f.policy.keys.0[0].clone();
    key.audience_id = f.grant.context.audience_id;
    f.policy.keys.0.push(key);
    f.policy.keys.0.sort_by_key(|k| {
        (
            k.issuer,
            k.key,
            k.algorithm,
            k.audience,
            k.audience_id,
            k.purpose,
        )
    });
    f.rehash();
    fail(f.admission.bind(&f.inputs(), NOW));
    let mut ctx = a.grant.context.clone();
    ctx.key = KeyId([99; 16]);
    fail(a.policy.permits_credential(&ctx));
    ctx = a.grant.context.clone();
    ctx.audience_id = ServiceId([99; 16]);
    fail(a.policy.permits_credential(&ctx));
    let mut t = a.task.clone();
    t.requirement.policy.payment = PaymentPolicy::ExternallyAuthorized;
    fail(a.policy.permits_task(&t, &a.profile, &a.manifest));
    t = a.task.clone();
    t.requirement.policy.retry = RetryPolicy::ExplicitNewRequest;
    fail(a.policy.permits_task(&t, &a.profile, &a.manifest));
    let mut signed = SignedAdmission {
        body: a.admission.clone(),
        signature: sig(),
    };
    signed.body.context.purpose = Purpose::Recovery;
    fail(encode(&signed));
    signed.body = a.admission.clone();
    signed.body.context.issuer = AuthorityId([99; 16]);
    fail(encode(&signed));
}
#[test]
fn rehashed_snapshot_announcement_inventory_and_guard_fail_closed() {
    for (domain, operation) in [("ai", "chat"), ("compute", "sha256")] {
        let a = fixture(domain, operation);
        for mutate in [
            |f: &mut Fixture| f.announcement.executors.0.clear(),
            |f: &mut Fixture| f.announcement.executors.0[0].descriptor_digest = d(99),
            |f: &mut Fixture| f.report.worker = WorkerId([99; 16]),
            |f: &mut Fixture| f.challenge.connection = ConnectionId([99; 16]),
            |f: &mut Fixture| f.report.registry_rev = 2,
            |f: &mut Fixture| f.observation.seq = 2,
            |f: &mut Fixture| f.snapshot.evidence.0[0].axes.0[0].authorized.quantity -= 1,
            |f: &mut Fixture| f.snapshot.budget.rows.0[0].axes.0[0].value -= 1,
            |f: &mut Fixture| {
                f.snapshot.remaining.0[0].axes.0[0].status =
                    RemainingStatus::Known { remaining: 3999 }
            },
            |f: &mut Fixture| f.authorization.required_axes.0[0].pool = PoolId([99; 16]),
            |f: &mut Fixture| f.authorization.node_policy_rev = 2,
            |f: &mut Fixture| f.provision.items.0[0].source_kind = SourceKind::AuthorizedPeer,
        ] {
            let mut f = a.clone();
            mutate(&mut f);
            f.rehash();
            assert!(f.inventory.bind_claim(&f.admission.resources).is_ok());
            fail(f.admission.bind(&f.inputs(), NOW));
        }
        let mut f = a.clone();
        f.grid_charges.charges.0.push(charge(&f, 12));
        f.rehash();
        fail(f.admission.bind(&f.inputs(), NOW)); // candidate already present
        let mut f = a.clone();
        f.admission.resources.pools.0[0].pool = PoolId([99; 16]);
        f.rehash();
        fail(f.admission.bind(&f.inputs(), NOW));
    }
}
#[test]
fn manifest_closure_exact_profile_abi_guarantees_provision() {
    let f = fixture("compute", "sha256");
    for mutate in [
        |m: &mut Manifest| m.dependencies.0[0].children = List(vec![0]),
        |m: &mut Manifest| m.root_children = List(vec![1]),
        |m: &mut Manifest| m.root_children.0.clear(),
        |m: &mut Manifest| m.dependencies.0[0].artifact.content = m.main.content,
        |m: &mut Manifest| m.main.bytes = MAX_PAYLOAD_BYTES,
        |m: &mut Manifest| {
            m.guarantees.0.remove(5);
        },
    ] {
        let mut m = f.manifest.clone();
        mutate(&mut m);
        fail(encode(&m));
    }
    let mut m = f.manifest.clone();
    m.dependencies = List(
        (0..9)
            .map(|i| Dependency {
                artifact: ArtifactSpec {
                    content: d(90 + i),
                    ..m.dependencies.0[0].artifact.clone()
                },
                children: List(if i < 8 { vec![(i + 1) as u16] } else { vec![] }),
            })
            .collect(),
    );
    fail(encode(&m));
    let mut m = f.manifest.clone();
    m.runtime.abi.version = 2;
    fail(f.profile.bind_manifest(&m));
    let mut p = f.profile.clone();
    p.artifact = d(99);
    fail(p.bind_manifest(&f.manifest));
    let mut e = f.executor.clone();
    e.guarantees.0.remove(0);
    fail(e.bind_profile(&f.profile, NOW, DD));
    let mut e = f.executor.clone();
    e.guarantees.0[0].scheme = d(99);
    fail(e.bind_profile(&f.profile, NOW, DD));
    let mut e = f.executor.clone();
    e.permissions.0[0].limit = 63;
    fail(e.bind_profile(&f.profile, NOW, DD));
    let mut plan = f.provision.clone();
    plan.items.0.pop();
    fail(plan.bind(&f.manifest, &f.profile, &f.executor));
    let mut t = f.task.clone();
    t.requirement.inputs.0[0].schema_digest = d(99);
    fail(f.policy.permits_task(&t, &f.profile, &f.manifest));
    t = f.task.clone();
    t.requirement.inputs.0[0].bytes = 129;
    fail(f.policy.permits_task(&t, &f.profile, &f.manifest));
    t = f.task.clone();
    t.requirement.inputs.0[0].bytes = 0;
    assert!(f.policy.permits_task(&t, &f.profile, &f.manifest).is_ok());
}
#[test]
fn signature_shape_and_control_roles_do_not_authenticate() {
    let f = fixture("ai", "chat");
    let mut a = SignedAdmission {
        body: f.admission.clone(),
        signature: sig(),
    };
    roundtrip(&a);
    a.signature = Signature(List(vec![0; 63]));
    fail(encode(&a));
    a.body.context.algorithm = SignatureAlgorithm::Rs256;
    a.signature = sig();
    fail(encode(&a));
    let c = f.confirmed();
    let i = f.intent(&c);
    let start = f.start(&i);
    let signed = f.control(ControlBody::StartCommand(start), 73, INTENT_MS, D);
    roundtrip(&signed);
    let bytes = control_signing_bytes(&signed.message).unwrap();
    assert_eq!(&bytes[..19], b"LOXI-GRID-CONTROL\0\x02");
    assert_ne!(bytes, encode(&signed.message).unwrap());
    assert_ne!(&bytes[..7], &encode(&f.admission).unwrap()[..7]);
    let mut wrong = signed.clone();
    wrong.message.context.role = ControlRole::ConfirmRequest;
    fail(encode(&wrong));
    let mut wrong = signed.clone();
    wrong.message.context.host = HostId([99; 16]);
    fail(encode(&wrong));
    let mut wrong = signed.clone();
    wrong.message.context.validity.expires_ms = D + 1;
    fail(encode(&wrong));
    let c = &signed.message.context;
    let scope = ControlScope {
        issuer: c.issuer,
        key: c.key,
        algorithm: c.algorithm,
        role: c.role,
        grid: c.grid,
        authority_epoch: c.authority_epoch,
        host: c.host,
        sender: c.sender,
        recipient: c.recipient,
    };
    assert_eq!(scope.matches(c), Ok(true));
    let mut c2 = c.clone();
    c2.sender = ServiceId([99; 16]);
    assert_eq!(scope.matches(&c2), Ok(false));
    let mut rotated = signed.message.clone();
    rotated.context.key = KeyId([99; 16]);
    assert_eq!(rotated.replay_key(), signed.message.replay_key());
    let mut challenge = f.control(
        ControlBody::RegistrationChallenge(f.challenge.clone()),
        1,
        9000,
        30000,
    );
    roundtrip(&challenge);
    challenge.message.context.nonce = d(99);
    fail(encode(&challenge));
}
#[test]
fn intent_deadline_original_binding_and_no_new_permission_from_confirmation() {
    let f = fixture("compute", "sha256");
    let r = f.confirm();
    let c = f.confirmed();
    let i = f.intent(&c);
    let s = f.start(&i);
    assert_eq!(i.runtime_deadline_ms, D);
    assert_eq!(runtime_deadline(&f.task, &f.admission, INTENT_MS), Ok(D));
    assert_eq!(i.bind(&f.hold, &f.admission, &f.task, &r, &c), Ok(()));
    assert_eq!(s.bind(&f.hold, &f.admission, &f.task, &r, &c, &i), Ok(()));
    fail(i.live(INTENT_MS - 1));
    fail(i.live(D));
    fail(s.live(D));
    for mutate in [
        |i: &mut DispatchIntent| i.runtime_deadline_ms += 1,
        |i: &mut DispatchIntent| i.runtime_deadline_ms -= 1,
        |i: &mut DispatchIntent| i.intent_ms += 1,
        |i: &mut DispatchIntent| i.confirmed_custody_rev += 1,
        |i: &mut DispatchIntent| i.correlation.fence += 1,
        |i: &mut DispatchIntent| i.confirmation_digest = d(99),
    ] {
        let mut x = i.clone();
        mutate(&mut x);
        fail(x.bind(&f.hold, &f.admission, &f.task, &r, &c));
    }
    let mut wrong = s.clone();
    wrong.runtime_deadline_ms += 1;
    fail(wrong.bind(&f.hold, &f.admission, &f.task, &r, &c, &i));
    let mut rejected = c.clone();
    rejected.outcome = ConfirmationOutcomeKind::NeverConfirmed;
    fail(i.bind(&f.hold, &f.admission, &f.task, &r, &rejected));
    let mut late = c.clone();
    late.committed_ms = DD;
    fail(late.bind(&r, &f.hold, &f.admission, None));
    let mut h = f.hold.clone();
    h.fence += 1;
    fail(h.bind(&f.admission));
    fail(i.bind(&h, &f.admission, &f.task, &r, &c));
    let mut h = f.hold.clone();
    h.placement.epoch = EpochId([99; 16]);
    fail(i.bind(&h, &f.admission, &f.task, &r, &c));
}
#[test]
fn ticket_scope_limit_grant_profile_and_deadline() {
    let a = fixture("compute", "sha256");
    let r = a.confirm();
    let c = a.confirmed();
    let i = a.intent(&c);
    let t = a.ticket(&c, &i, DataAccess::Read);
    let b = a.ticket_inputs(&r, &c, &i, &a.read_target);
    assert_eq!(t.bind(&b, 10100), Ok(()));
    fail(t.bind(&b, D));
    for mutate in [
        |t: &mut DataTicket| t.payload.id = d(99),
        |t: &mut DataTicket| t.payload.content = d(99),
        |t: &mut DataTicket| t.payload.schema_digest = d(99),
        |t: &mut DataTicket| t.payload.bytes = 65,
        |t: &mut DataTicket| t.target = d(99),
        |t: &mut DataTicket| t.limit_bytes = 63,
        |t: &mut DataTicket| t.runtime_deadline_ms += 1,
        |t: &mut DataTicket| t.intent_digest = d(99),
        |t: &mut DataTicket| t.confirmation_digest = d(99),
        |t: &mut DataTicket| t.correlation.fence += 1,
        |t: &mut DataTicket| t.context.validity.expires_ms = D + 1,
        |t: &mut DataTicket| t.context.audience_id = ServiceId([99; 16]),
    ] {
        let mut wrong = t.clone();
        mutate(&mut wrong);
        fail(wrong.bind(&b, 10100));
    }
    let mut target = a.read_target.clone();
    target.scope_descriptor = d(99);
    let mut wrong = t.clone();
    wrong.target = digest(&target).unwrap();
    roundtrip(&SignedDataTicket {
        body: wrong.clone(),
        signature: sig(),
    });
    fail(wrong.bind(&a.ticket_inputs(&r, &c, &i, &target), 10100));
    let stage = a.ticket(&c, &i, DataAccess::StageWrite);
    assert_eq!(
        stage.bind(&a.ticket_inputs(&r, &c, &i, &a.stage_target), 10100),
        Ok(())
    );
    let mut wrong = stage;
    wrong.context.purpose = Purpose::DataAccess;
    fail(wrong.bind(&a.ticket_inputs(&r, &c, &i, &a.stage_target), 10100));
    // Rehashed grant/hold/confirm/intent/ticket with inconsistent semantic binding.
    let mut f = a.clone();
    f.grant.requirement_digest = d(98);
    f.rehash();
    let r = f.confirm();
    let c = f.confirmed();
    let i = f.intent(&c);
    let ticket = f.ticket(&c, &i, DataAccess::Read);
    roundtrip(&SignedDataTicket {
        body: ticket.clone(),
        signature: sig(),
    });
    fail(f.admission.bind(&f.inputs(), NOW));
    fail(ticket.bind(&f.ticket_inputs(&r, &c, &i, &f.read_target), 10100));
    let mut f = a.clone();
    f.executor.permissions.0[0].limit = 63;
    f.announcement.executors.0[0].descriptor_digest = digest(&f.executor).unwrap();
    f.rehash();
    let r = f.confirm();
    let c = f.confirmed();
    let i = f.intent(&c);
    let ticket = f.ticket(&c, &i, DataAccess::Read);
    fail(ticket.bind(&f.ticket_inputs(&r, &c, &i, &f.read_target), 10100));
}
#[test]
fn original_signed_ack_recovery_receipt_and_no_dispatch() {
    let f = fixture("compute", "sha256");
    let r = f.confirm();
    let c = f.confirmed();
    let i = f.intent(&c);
    let request = f.control(ControlBody::ConfirmRequest(r.clone()), 31, NOW, DD);
    let confirmation = f.control(
        ControlBody::NodeConfirmation(c.clone()),
        32,
        c.committed_ms,
        14000,
    );
    let records = ReleaseRecords {
        task: &f.task,
        admission: &f.admission,
        confirm_request: &request,
        confirmation: Some(&confirmation),
        intent: Some(&i),
        recovery: None,
        recovery_fence: None,
    };
    let ack = TerminalAck {
        correlation: i.correlation.clone(),
        confirmation_digest: digest(&c).unwrap(),
        intent_digest: digest(&i).unwrap(),
        terminal: TerminalState::Completed,
        evidence: EvidenceKind::OriginalProcessStopped,
        evidence_digest: d(20),
        result: Some(d(21)),
        stopped_custody_rev: 3,
        stopped_ms: 12100,
    };
    let signed = f.control(ControlBody::TerminalAck(ack.clone()), 33, 12100, 14000);
    let proof = ReleaseProof::Ack(signed.clone());
    roundtrip(&signed);
    assert_eq!(proof.matches_hold(&f.hold, &records), Ok(()));
    let mut wrong = ack.clone();
    wrong.evidence = EvidenceKind::NeverEnqueued;
    fail(encode(&wrong));
    let mut wrong = ack.clone();
    wrong.stopped_custody_rev = 2;
    fail(
        ReleaseProof::Ack(f.control(ControlBody::TerminalAck(wrong), 33, 12100, 14000))
            .matches_hold(&f.hold, &records),
    );
    let mut wrong = ack.clone();
    wrong.stopped_ms = 10000;
    fail(
        ReleaseProof::Ack(f.control(ControlBody::TerminalAck(wrong), 33, 12100, 14000))
            .matches_hold(&f.hold, &records),
    );
    let receipt = SettlementReceipt {
        correlation: i.correlation.clone(),
        confirmation_digest: Some(digest(&c).unwrap()),
        intent_digest: Some(digest(&i).unwrap()),
        receipt: ReceiptId([23; 16]),
        proof_digest: proof.proof_digest().unwrap(),
        evidence_digest: ack.evidence_digest,
        evidence: ack.evidence,
        stopped_custody_rev: 3,
        settled_ms: 12101,
    };
    roundtrip(&receipt);
    assert_eq!(receipt.matches_proof(&proof), Ok(()));
    let mut foreign = signed;
    foreign.signature.0 .0[0] = 1;
    fail(receipt.matches_proof(&ReleaseProof::Ack(foreign)));
    let mut wrong = receipt.clone();
    wrong.stopped_custody_rev += 1;
    fail(wrong.matches_proof(&proof));
    let recovery = f.recovery(Some(&c), Some(&i));
    assert_eq!(
        recovery
            .body
            .bind(&f.hold, Some(&c), Some(&i), &f.policy, 15100),
        Ok(())
    );
    let recovered = Reconciliation {
        correlation: i.correlation.clone(),
        confirmation_digest: digest(&c).unwrap(),
        intent_digest: Some(digest(&i).unwrap()),
        recovery_binding_digest: digest(&recovery).unwrap(),
        recovery_commitment: f.hold.recovery_commitment,
        evidence: EvidenceKind::RecoveredStopped,
        evidence_digest: d(22),
        stopped_custody_rev: 3,
        stopped_ms: 15100,
    };
    let rp = ReleaseProof::Recovery(f.control(
        ControlBody::Reconciliation(recovered.clone()),
        34,
        15100,
        17000,
    ));
    let records = ReleaseRecords {
        recovery: Some(&recovery),
        ..records
    };
    assert_eq!(rp.matches_hold(&f.hold, &records), Ok(()));
    let mut wrong = recovered;
    wrong.recovery_binding_digest = digest(&recovery.body).unwrap();
    fail(
        ReleaseProof::Recovery(f.control(ControlBody::Reconciliation(wrong), 34, 15100, 17000))
            .matches_hold(&f.hold, &records),
    );
    let nd = NoDispatchProof {
        correlation: i.correlation.clone(),
        confirmation_digest: Some(digest(&c).unwrap()),
        rejection_digest: None,
        intent_digest: Some(digest(&i).unwrap()),
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(24),
        stopped_custody_rev: 3,
        stopped_ms: 15100,
    };
    let np = ReleaseProof::NeverDispatched(f.control(
        ControlBody::NoDispatchProof(nd),
        35,
        15100,
        17000,
    ));
    assert_eq!(np.matches_hold(&f.hold, &records), Ok(()));
    let missing = ReleaseRecords {
        intent: None,
        ..records
    };
    fail(np.matches_hold(&f.hold, &missing));
    let missing = ReleaseRecords {
        confirmation: None,
        ..missing
    };
    fail(np.matches_hold(&f.hold, &missing));
}
#[test]
fn late_recovery_fence_exact_tombstone_and_no_effect_structure() {
    let f = fixture("compute", "sha256");
    let r = f.confirm();
    let request = f.control(ControlBody::ConfirmRequest(r.clone()), 31, NOW, DD);
    let mut recovery = f.recovery(None, None);
    recovery.body.context.validity = Validity {
        issued_ms: 31000,
        expires_ms: 33000,
    };
    let fence = RecoveryFenceRequest {
        correlation: r.correlation.clone(),
        confirm_request_digest: digest(&r).unwrap(),
        recovery_binding_digest: digest(&recovery).unwrap(),
    };
    assert_eq!(
        fence.bind(&f.hold, &f.admission, &r, &recovery, &f.policy, 31100),
        Ok(())
    );
    fail(r.live(31100));
    fail(f.grant.context.validity.live(31100, 0));
    let signed_fence = f.control(
        ControlBody::RecoveryFenceRequest(fence.clone()),
        37,
        31000,
        33000,
    );
    roundtrip(&signed_fence);
    let rejection = NodeConfirmation {
        correlation: r.correlation.clone(),
        request_digest: digest(&r).unwrap(),
        previous_custody_rev: 4,
        committed_custody_rev: 5,
        outcome: ConfirmationOutcomeKind::NeverConfirmed,
        committed_ms: 31100,
        evidence_digest: d(77),
        recovery_fence_digest: Some(digest(&fence).unwrap()),
    };
    let e = RecoveryFenceEvidence {
        fence: &signed_fence,
        recovery: &recovery,
    };
    assert_eq!(rejection.bind(&r, &f.hold, &f.admission, Some(&e)), Ok(()));
    fail(rejection.bind(&r, &f.hold, &f.admission, None));
    let mut late = rejection.clone();
    late.recovery_fence_digest = None;
    fail(late.bind(&r, &f.hold, &f.admission, None));
    let mut positive = rejection.clone();
    positive.outcome = ConfirmationOutcomeKind::Confirmed;
    fail(encode(&positive));
    let mut wrong = fence.clone();
    wrong.recovery_binding_digest = digest(&recovery.body).unwrap();
    fail(wrong.bind(&f.hold, &f.admission, &r, &recovery, &f.policy, 31100));
    let signed_rejection = f.control(
        ControlBody::NodeConfirmation(rejection.clone()),
        38,
        31100,
        33000,
    );
    let no = NoDispatchProof {
        correlation: r.correlation.clone(),
        confirmation_digest: None,
        rejection_digest: Some(digest(&rejection).unwrap()),
        intent_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(78),
        stopped_custody_rev: 5,
        stopped_ms: 31100,
    };
    let proof = ReleaseProof::NeverDispatched(f.control(
        ControlBody::NoDispatchProof(no.clone()),
        39,
        31100,
        33000,
    ));
    let records = ReleaseRecords {
        task: &f.task,
        admission: &f.admission,
        confirm_request: &request,
        confirmation: Some(&signed_rejection),
        intent: None,
        recovery: Some(&recovery),
        recovery_fence: Some(&signed_fence),
    };
    assert_eq!(proof.matches_hold(&f.hold, &records), Ok(())); // structural only, barrier must be proven by real Node
    let missing = ReleaseRecords {
        confirmation: None,
        ..records
    };
    fail(proof.matches_hold(&f.hold, &missing));
    let mut wrong = no;
    wrong.rejection_digest = None;
    fail(encode(&wrong));
    let positive = f.confirmed();
    let positive = f.control(
        ControlBody::NodeConfirmation(positive.clone()),
        40,
        positive.committed_ms,
        14000,
    );
    let records = ReleaseRecords {
        confirmation: Some(&positive),
        recovery: None,
        recovery_fence: None,
        ..missing
    };
    fail(proof.matches_hold(&f.hold, &records));
}

#[test]
fn pool_history_identity_and_snapshot_union_preserve_existing_fence() {
    let mut f = fixture("compute", "sha256");
    let t = f.inventory.topology.clone();
    let pool = t.pools.0[0].pool;
    let identity = t.pool_digest(pool).unwrap();
    let mut later = t.clone();
    later.generation += 1;
    assert_eq!(later.pool_digest(pool).unwrap(), identity);
    assert_ne!(digest(&later).unwrap(), digest(&t).unwrap());
    later.pools.0[0].mode = PoolMode::Exclusive;
    assert_ne!(later.pool_digest(pool).unwrap(), identity);
    let mut row = charge(&f, 30);
    row.fence = 30; // another valid later fence, not a revocation of this binding
    f.grid_charges.charges.0.push(row.clone());
    f.snapshot.charges.charges.0.push(row.clone());
    f.snapshot.states.0.push(ChargeStatus {
        grid: row.grid,
        authority_epoch: row.authority_epoch,
        lease: row.lease,
        state: ChargeState::Running,
    });
    f.snapshot.remaining = remaining(&t, &f.snapshot.budget, &f.snapshot.charges)
        .unwrap()
        .pools;
    f.rehash();
    assert_eq!(f.admission.bind(&f.inputs(), NOW), Ok(()));
    // Pure Core verifies arithmetic, not whether a new fence is authorized by durable highwater.
    assert_eq!(
        merge_charges(&f.grid_charges, &f.snapshot.charges)
            .unwrap()
            .charges
            .0
            .len(),
        1
    );
    f.snapshot.states.0[0].state = ChargeState::Unknown;
    f.rehash();
    fail(f.admission.bind(&f.inputs(), NOW));
    f.snapshot.states.0[0].state = ChargeState::Quarantined;
    f.rehash();
    fail(f.admission.bind(&f.inputs(), NOW));
}
#[test]
fn exact_correlation_mutations_and_runtime_overflow() {
    let f = fixture("compute", "sha256");
    let r = f.confirm();
    let c = f.confirmed();
    let i = f.intent(&c);
    for mutate in [
        |x: &mut LeaseCorrelation| x.key.request = RequestId([99; 16]),
        |x: &mut LeaseCorrelation| x.semantic_digest = d(99),
        |x: &mut LeaseCorrelation| x.grant = GrantId([99; 16]),
        |x: &mut LeaseCorrelation| x.profile.identity = d(99),
        |x: &mut LeaseCorrelation| x.lease = LeaseId([99; 16]),
        |x: &mut LeaseCorrelation| x.invocation = InvocationId([99; 16]),
        |x: &mut LeaseCorrelation| x.fence += 1,
        |x: &mut LeaseCorrelation| x.admission_digest = d(99),
        |x: &mut LeaseCorrelation| x.hold_digest = d(99),
        |x: &mut LeaseCorrelation| x.placement.authority_epoch += 1,
        |x: &mut LeaseCorrelation| x.placement.host = HostId([99; 16]),
        |x: &mut LeaseCorrelation| x.placement.executor = ExecutorId([99; 16]),
        |x: &mut LeaseCorrelation| x.resources_digest = d(99),
        |x: &mut LeaseCorrelation| x.recovery_commitment = d(99),
    ] {
        let mut wrong = i.clone();
        mutate(&mut wrong.correlation);
        let start = StartCommand {
            correlation: wrong.correlation.clone(),
            confirmation_digest: wrong.confirmation_digest,
            intent_digest: digest(&wrong).unwrap_or(d(99)),
            dispatch_deadline_ms: wrong.dispatch_deadline_ms,
            runtime_deadline_ms: wrong.runtime_deadline_ms,
        };
        fail(wrong.bind(&f.hold, &f.admission, &f.task, &r, &c));
        fail(start.bind(&f.hold, &f.admission, &f.task, &r, &c, &wrong));
    }
    let mut t = f.task.clone();
    let mut a = f.admission.clone();
    t.requirement.window = Validity {
        issued_ms: u64::MAX - 10000,
        expires_ms: u64::MAX,
    };
    a.context.validity = t.requirement.window.clone();
    a.dispatch_deadline_ms = u64::MAX;
    a.requirement_digest = t.semantic_digest().unwrap();
    assert_eq!(runtime_deadline(&t, &a, u64::MAX - 1), Err(Error::Overflow));
    let mut a = f.admission.clone();
    a.dispatch_deadline_ms = INTENT_MS + 10;
    assert_eq!(runtime_deadline(&f.task, &a, INTENT_MS), Ok(INTENT_MS + 10));
}
#[test]
fn rehashed_missing_data_permission_and_foreign_profile_denied() {
    let a = fixture("compute", "sha256");
    // Rebuild every digest of a new, structurally valid profile that does not
    // authorize DataRead. Even a correctly scoped ticket cannot invent it.
    let mut f = a.clone();
    f.manifest.permissions.0.remove(0);
    f.profile.permissions = f.manifest.permissions.clone();
    f.profile.manifest_digest = digest(&f.manifest).unwrap();
    let p = f.profile.reference().unwrap();
    f.task.requirement.profile = p.clone();
    f.policy.profiles = List(vec![p.identity]);
    f.offer.profile = p.clone();
    f.authorization.profile = p.clone();
    f.provision.profile = p.clone();
    f.admission.profile = p.clone();
    f.hold.profile = p;
    f.provision.manifest_digest = f.profile.manifest_digest;
    f.authorization.manifest_digest = f.profile.manifest_digest;
    f.admission.placement.manifest_digest = f.profile.manifest_digest;
    let semantic = f.task.semantic_digest().unwrap();
    f.grant.requirement_digest = semantic;
    f.admission.requirement_digest = semantic;
    f.hold.semantic_digest = semantic;
    f.rehash();
    assert_eq!(f.admission.bind(&f.inputs(), NOW), Ok(()));
    let r = f.confirm();
    let c = f.confirmed();
    let i = f.intent(&c);
    let ticket = f.ticket(&c, &i, DataAccess::Read);
    fail(ticket.bind(&f.ticket_inputs(&r, &c, &i, &f.read_target), 10100));
    // A rehashed different profile in the admission cannot match the task.
    let mut f = a.clone();
    f.admission.profile.identity = d(98);
    f.hold.profile = f.admission.profile.clone();
    f.rehash();
    let r = f.confirm();
    let c = f.confirmed();
    let i = DispatchIntent {
        correlation: r.correlation.clone(),
        confirmation_digest: digest(&c).unwrap(),
        confirmed_custody_rev: c.committed_custody_rev,
        dispatch_deadline_ms: DD,
        intent_ms: INTENT_MS,
        runtime_deadline_ms: D,
    };
    let ticket = f.ticket(&c, &i, DataAccess::Read);
    fail(ticket.bind(&f.ticket_inputs(&r, &c, &i, &f.read_target), 10100));
    let r = a.confirm();
    let c = a.confirmed();
    let i = a.intent(&c);
    let mut ticket = a.ticket(&c, &i, DataAccess::Read);
    ticket.context.validity.issued_ms = NOW;
    fail(ticket.bind(&a.ticket_inputs(&r, &c, &i, &a.read_target), 10100));
    let mut ticket = a.ticket(&c, &i, DataAccess::StageWrite);
    ticket.payload.schema_digest = d(99);
    fail(ticket.bind(&a.ticket_inputs(&r, &c, &i, &a.stage_target), 10100));
}
#[test]
fn placement_control_evidence_exact_and_scopes_bounded() {
    let f = fixture("compute", "sha256");
    let challenge = f.control(
        ControlBody::RegistrationChallenge(f.challenge.clone()),
        56,
        9000,
        30000,
    );
    let report = f.control(ControlBody::NodeReport(f.report.clone()), 57, 9200, 14000);
    let auth = f.control(
        ControlBody::ExecutionAuthorization(f.authorization.clone()),
        58,
        9200,
        14000,
    );
    let observation = f.control(
        ControlBody::GridObservation(f.observation.clone()),
        59,
        9600,
        14000,
    );
    let evidence = PlacementEvidence {
        challenge: &challenge,
        report: &report,
        authorization: &auth,
        observation: &observation,
    };
    assert_eq!(evidence.bind(&f.inputs()), Ok(()));
    let mut report_late = report.clone();
    report_late.message.context.validity = Validity {
        issued_ms: 30000,
        expires_ms: 31000,
    };
    let late = PlacementEvidence {
        report: &report_late,
        ..evidence
    };
    fail(late.bind(&f.inputs()));
    let c = &challenge.message.context;
    let scope = ControlScope {
        issuer: c.issuer,
        key: c.key,
        algorithm: c.algorithm,
        role: c.role,
        grid: c.grid,
        authority_epoch: c.authority_epoch,
        host: c.host,
        sender: c.sender,
        recipient: c.recipient,
    };
    assert_eq!(
        validate_control_scopes(c.host, &List(vec![scope.clone()])),
        Ok(())
    );
    fail(validate_control_scopes(
        c.host,
        &List(vec![scope.clone(), scope.clone()]),
    ));
    fail(validate_control_scopes(
        c.host,
        &List(vec![scope.clone(); 65]),
    ));
    fail(validate_control_scopes(
        HostId([99; 16]),
        &List(vec![scope]),
    ));
    let mut rotated = challenge.message.clone();
    rotated.context.key = KeyId([99; 16]);
    assert_eq!(rotated.replay_key(), challenge.message.replay_key());
}

#[test]
fn capability_match_validates_every_in_memory_argument() {
    let f = fixture("compute", "sha256");
    let req = &f.task.requirement;
    let caps = &f.profile.capabilities;
    assert!(req.capability_match(caps));

    let mut malformed = req.clone();
    malformed.operation.version = 0;
    assert!(malformed.validate().is_err());
    assert!(!malformed.capability_match(caps));
    let mut malformed = req.clone();
    malformed.inputs.0[0].bytes = MAX_PAYLOAD_BYTES + 1;
    assert!(!malformed.capability_match(caps));
    let mut malformed = req.clone();
    malformed.required.0.push(malformed.required.0[0].clone());
    assert!(!malformed.capability_match(caps));

    let mut duplicate = caps.clone();
    duplicate.0.push(duplicate.0[0].clone());
    assert!(!req.capability_match(&duplicate));

    let mut extra = caps.clone();
    extra.0.push(q("compute", "z"));
    assert!(req.capability_match(&extra));
    extra.0.reverse();
    assert!(!req.capability_match(&extra));

    let mut wrong_domain = caps.clone();
    wrong_domain.0.push(q("foreign", "z"));
    assert!(!req.capability_match(&wrong_domain));

    let mut invalid_id = caps.clone();
    let mut invalid = q("compute", "z");
    invalid.version = 0;
    invalid_id.0.push(invalid);
    assert!(!req.capability_match(&invalid_id));

    let mut invalid_name = caps.clone();
    let mut invalid = q("compute", "z");
    invalid.name = Name(Utf8("z!".into()));
    invalid_name.0.push(invalid);
    assert!(!req.capability_match(&invalid_name));

    let mut maximum = caps.clone();
    maximum
        .0
        .extend((0..63).map(|i| q("compute", &format!("z{i:02}"))));
    assert_eq!(maximum.0.len(), 64);
    assert!(req.capability_match(&maximum));
    maximum.0.push(q("compute", "z99"));
    assert!(!req.capability_match(&maximum));

    assert!(!req.capability_match(&List(vec![])));
    let mut empty_req = req.clone();
    empty_req.required.0.clear();
    assert!(empty_req.capability_match(&List(vec![])));
    assert!(empty_req.capability_match(caps));
    assert!(!empty_req.capability_match(&duplicate));
    assert!(!empty_req.capability_match(&wrong_domain));
    assert!(!empty_req.capability_match(&maximum));
    empty_req.operation.version = 0;
    assert!(!empty_req.capability_match(&List(vec![])));
}

#[test]
fn control_scope_configuration_validates_host_even_without_scopes() {
    let f = fixture("compute", "sha256");
    let host = f.inventory.host;
    assert_eq!(validate_control_scopes(host, &List(vec![])), Ok(()));
    assert_eq!(
        validate_control_scopes(HostId([0; 16]), &List(vec![])),
        Err(Error::Invalid)
    );

    let scope = ControlScope {
        issuer: AuthorityId([24; 16]),
        key: KeyId([1; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        role: ControlRole::RegistrationChallenge,
        grid: f.admission.placement.grid,
        authority_epoch: 1,
        host,
        sender: ServiceId([21; 16]),
        recipient: ServiceId([23; 16]),
    };
    assert_eq!(
        validate_control_scopes(host, &List(vec![scope.clone()])),
        Ok(())
    );
    assert_eq!(
        validate_control_scopes(HostId([0; 16]), &List(vec![scope.clone()])),
        Err(Error::Invalid)
    );
    let mut malformed = scope.clone();
    malformed.host = HostId([0; 16]);
    assert_eq!(
        validate_control_scopes(host, &List(vec![malformed])),
        Err(Error::Invalid)
    );
    let mut malformed = scope.clone();
    malformed.key = KeyId([0; 16]);
    assert_eq!(
        validate_control_scopes(host, &List(vec![malformed])),
        Err(Error::Invalid)
    );
    let mut malformed = scope.clone();
    malformed.authority_epoch = 0;
    assert_eq!(
        validate_control_scopes(host, &List(vec![malformed])),
        Err(Error::Invalid)
    );
    assert_eq!(
        validate_control_scopes(HostId([99; 16]), &List(vec![scope.clone()])),
        Err(Error::Binding)
    );
    assert_eq!(
        validate_control_scopes(host, &List(vec![scope.clone(), scope.clone()])),
        Err(Error::Order)
    );

    let mut maximum = List(
        (1..=64)
            .map(|i| ControlScope {
                key: KeyId([i; 16]),
                ..scope.clone()
            })
            .collect(),
    );
    assert_eq!(validate_control_scopes(host, &maximum), Ok(()));
    maximum.0.reverse();
    assert_eq!(validate_control_scopes(host, &maximum), Err(Error::Order));
    maximum.0.reverse();
    maximum.0.push(ControlScope {
        key: KeyId([65; 16]),
        ..scope
    });
    assert_eq!(validate_control_scopes(host, &maximum), Err(Error::Limit));
}
