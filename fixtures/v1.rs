// Shared deterministic fixtures. Domain labels live here, not in Core.
use loxi_core::*;

pub const NOW: u64 = 10_000;
pub fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}
pub fn q(domain: &str, name: &str) -> QualifiedId {
    QualifiedId {
        domain: n(domain),
        name: n(name),
        version: 1,
    }
}
pub fn d(byte: u8) -> Digest {
    Digest([byte; 32])
}
pub fn window() -> Validity {
    Validity {
        issued_ms: 9_000,
        expires_ms: 30_000,
    }
}
pub fn context(domain: &str, purpose: Purpose, audience: Audience) -> CredentialContext {
    CredentialContext {
        domain: n(domain),
        issuer: AuthorityId([1; 16]),
        key: KeyId([2; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        audience,
        audience_id: ServiceId([if audience == Audience::Grid { 21 } else { 22 }; 16]),
        purpose,
        policy_generation: 1,
        validity: window(),
    }
}
pub struct Fixture {
    pub profile: ProfileIdentity,
    pub task: TaskRequest,
    pub offer: Offer,
    pub announcement: WorkerAnnouncement,
    pub observation: GridObservation,
    pub inventory: ResourceInventory,
    pub policy: DomainPolicy,
    pub grant: OwnerGrant,
    pub admission: Admission,
    pub hold: Hold,
}
pub fn fixture(domain: &str, op: &str) -> Fixture {
    let cap = q(domain, op);
    let profile = ProfileIdentity {
        schema: q(domain, "profile"),
        artifact: d(11),
        descriptor: d(12),
        capabilities: List(vec![cap.clone()]),
    };
    let profile_ref = profile.reference().unwrap();
    let amount = ResourceAmount {
        kind: ResourceKind::Cpu,
        unit: Unit::Millicores,
        amount: 1000,
    };
    let resources = ResourceBounds {
        minimum: List(vec![amount.clone()]),
    };
    let claim = ResourceClaim {
        slices: List(vec![ResourceSlice {
            host: HostId([3; 16]),
            resource: ResourceId([4; 16]),
            quantity: amount,
            atoms: List(vec![ResourceId([5; 16])]),
        }]),
    };
    let task = TaskRequest {
        key: IdempotencyKey {
            domain: n(domain),
            owner: Owner {
                authority: AuthorityId([1; 16]),
                kind: OwnerKind::Client,
                subject: OwnerId([6; 16]),
            },
            request: RequestId([7; 16]),
        },
        requirement: Requirement {
            operation: cap.clone(),
            profile: profile_ref.clone(),
            required: List(vec![cap.clone()]),
            affinities: List(vec![d(13)]),
            resources: resources.clone(),
            inputs: List(vec![PayloadRef {
                id: d(14),
                content: d(15),
                schema: q(domain, "input"),
                bytes: 7,
            }]),
            parameters: None,
            window: window(),
            policy: ExecutionPolicy {
                retry: RetryPolicy::Never,
                payment: PaymentPolicy::FreeOnly,
                max_runtime_ms: 5_000,
            },
        },
    };
    let offer = Offer {
        profile: profile_ref.clone(),
        capabilities: List(vec![cap.clone()]),
        resources,
        validity: window(),
        policy_generation: 1,
    };
    let announcement = WorkerAnnouncement {
        worker: WorkerId([8; 16]),
        epoch: EpochId([9; 16]),
        report: ReportId([10; 16]),
        declared_capabilities: List(vec![cap.clone()]),
        declared_profiles: List(vec![profile_ref.identity]),
        declared_affinities: List(vec![]),
        declared_resources: List(claim.slices.0.clone()),
    };
    let inventory = ResourceInventory {
        issuer: AuthorityId([25; 16]),
        worker: announcement.worker,
        host: HostId([3; 16]),
        generation: 1,
        validity: window(),
        slices: List(claim.slices.0.clone()),
    };
    let observation = GridObservation {
        worker: announcement.worker,
        epoch: announcement.epoch,
        report: announcement.report,
        connection: ConnectionId([19; 16]),
        grid: ServiceId([21; 16]),
        announcement_digest: digest(&announcement).unwrap(),
        inventory_digest: digest(&inventory).unwrap(),
        authenticated_until_ms: 30_000,
        reported_ms: 9_000,
        heartbeat_ms: 9_500,
        observed_ms: 9_600,
        availability: Availability::Idle,
    };
    let policy = DomainPolicy {
        domain: n(domain),
        authority: task.key.owner.authority,
        generation: 1,
        operations: List(vec![cap.clone()]),
        profile_schemas: List(vec![profile.schema.clone()]),
        capabilities: List(vec![cap.clone()]),
        payload_schemas: List(vec![q(domain, "input")]),
        keys: List(
            [
                (Purpose::OwnerGrant, Audience::Grid),
                (Purpose::Admission, Audience::Grid),
                (Purpose::Recovery, Audience::Grid),
                (Purpose::DataAccess, Audience::DataPlane),
            ]
            .into_iter()
            .map(|(purpose, audience)| {
                let c = context(domain, purpose, audience);
                KeyScope {
                    issuer: c.issuer,
                    key: c.key,
                    algorithm: c.algorithm,
                    audience: c.audience,
                    audience_id: c.audience_id,
                    purpose: c.purpose,
                }
            })
            .collect(),
        ),
        execution: task.requirement.policy.clone(),
        freshness: FreshnessPolicy {
            report_ttl_ms: 20_000,
            heartbeat_ttl_ms: 10_000,
            issuance_skew_ms: 0,
        },
    };
    let grant = OwnerGrant {
        context: context(domain, Purpose::OwnerGrant, Audience::Grid),
        grant: GrantId([11; 16]),
        key: task.key.clone(),
        requirement_digest: task.semantic_digest().unwrap(),
        session: d(17),
    };
    let admission = Admission {
        context: context(domain, Purpose::Admission, Audience::Grid),
        key: task.key.clone(),
        grant: grant.grant,
        grant_digest: digest(&grant).unwrap(),
        requirement_digest: task.semantic_digest().unwrap(),
        profile: profile_ref,
        capabilities: List(vec![cap]),
        worker: announcement.worker,
        epoch: announcement.epoch,
        report: announcement.report,
        connection: observation.connection,
        observation_digest: digest(&observation).unwrap(),
        resources: claim.clone(),
        offer_digest: digest(&offer).unwrap(),
        policy_digest: digest(&policy).unwrap(),
        lease: LeaseId([12; 16]),
        dispatch_deadline_ms: 18_000,
    };
    let hold = Hold {
        key: task.key.clone(),
        semantic_digest: task.semantic_digest().unwrap(),
        lease: admission.lease,
        admission_digest: digest(&admission).unwrap(),
        worker: admission.worker,
        epoch: admission.epoch,
        report: admission.report,
        connection: admission.connection,
        grid: admission.context.audience_id,
        resources: claim,
        recovery_commitment: d(18),
        fence: 1,
        slot_state: SlotState::Held,
    };
    Fixture {
        profile,
        task,
        offer,
        announcement,
        observation,
        inventory,
        policy,
        grant,
        admission,
        hold,
    }
}
pub fn roundtrip<T: Canonical + core::fmt::Debug + PartialEq>(v: &T) {
    let bytes = encode(v).unwrap();
    assert_eq!(&decode::<T>(&bytes).unwrap(), v);
}
pub fn check(f: &Fixture) {
    roundtrip(&f.profile);
    roundtrip(&f.task);
    roundtrip(&f.offer);
    roundtrip(&f.announcement);
    roundtrip(&f.observation);
    roundtrip(&f.inventory);
    roundtrip(&f.policy);
    roundtrip(&f.grant);
    roundtrip(&f.admission);
    roundtrip(&f.hold);
    f.admission
        .bind(
            &f.task,
            &f.grant,
            &f.profile,
            &f.announcement,
            &f.observation,
            &f.inventory,
            &f.offer,
            &f.policy,
            NOW,
        )
        .unwrap();
    f.hold.bind(&f.admission).unwrap();
}
pub fn fixture_hashes() -> [Digest; 8] {
    let a = fixture("ai", "chat");
    let b = fixture("compute", "sha256");
    check(&a);
    check(&b);
    [
        digest(&a.profile).unwrap(),
        a.task.semantic_digest().unwrap(),
        digest(&a.admission).unwrap(),
        digest(&a.hold).unwrap(),
        digest(&b.profile).unwrap(),
        b.task.semantic_digest().unwrap(),
        digest(&b.admission).unwrap(),
        digest(&b.hold).unwrap(),
    ]
}

// Same bytes and exact error expectations on native and WASM, eight per domain.
pub const NEGATIVE_COUNT: usize = 16;
pub fn negative_canon_cases() -> [bool; NEGATIVE_COUNT] {
    let mut passed = [false; NEGATIVE_COUNT];
    for (i, (domain, op)) in [("ai", "chat"), ("compute", "sha256")]
        .into_iter()
        .enumerate()
    {
        let f = fixture(domain, op);
        let task = encode(&f.task).unwrap();
        let base = i * 8;
        let mut wire = task.clone();
        wire[5] = 2;
        passed[base] = decode::<TaskRequest>(&wire) == Err(Error::Header);
        wire = task.clone();
        wire[6] = 2;
        passed[base + 1] = decode::<TaskRequest>(&wire) == Err(Error::Header);
        wire = task.clone();
        wire[7..9].copy_from_slice(&u16::MAX.to_be_bytes());
        passed[base + 2] = decode::<TaskRequest>(&wire) == Err(Error::Type);
        wire = task.clone();
        wire.push(0);
        passed[base + 3] = decode::<TaskRequest>(&wire) == Err(Error::Trailing);
        let mut p = f.profile.clone();
        p.capabilities = List(vec![q(domain, "aa"), q(domain, "bb")]);
        wire = encode(&p).unwrap();
        let offset = wire.windows(2).position(|v| v == b"bb").unwrap();
        wire[offset..offset + 2].copy_from_slice(b"aa");
        passed[base + 4] = decode::<ProfileIdentity>(&wire) == Err(Error::Order);
        passed[base + 5] =
            decode::<TaskRequest>(&vec![0; MAX_FRAME_BYTES + 1]) == Err(Error::Limit);
        wire = task;
        wire[9..11].copy_from_slice(&u16::MAX.to_be_bytes());
        passed[base + 6] = decode::<TaskRequest>(&wire) == Err(Error::Limit);
        wire = encode(&ResourceAmount {
            kind: ResourceKind::Cpu,
            unit: Unit::Millicores,
            amount: 1,
        })
        .unwrap();
        wire[9] = 255;
        passed[base + 7] = decode::<ResourceAmount>(&wire) == Err(Error::Invalid);
    }
    passed
}
