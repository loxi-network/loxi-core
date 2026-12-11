// Shared deterministic structural fixtures. These are not authority evidence.
use loxi_core::*;
use sha2::{Digest as _, Sha256};
pub const NOW: u64 = 10_000;
pub const DD: u64 = 13_000;
pub const INTENT_MS: u64 = 10_030;
pub const BARRIER_MS: u64 = 10_040;
pub const ACCEPTED_MS: u64 = 10_050;
pub const D: u64 = 12_040;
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
        issued_ms: 9000,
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
pub fn bounds() -> ResourceBounds {
    ResourceBounds {
        axes: List(vec![
            AxisBounds {
                kind: ResourceKind::Cpu,
                unit: Unit::Millicores,
                min: 500,
                max: 2000,
            },
            AxisBounds {
                kind: ResourceKind::Ram,
                unit: Unit::Bytes,
                min: 1024,
                max: 8192,
            },
        ]),
    }
}
pub fn observed(value: u64) -> ObservationValue {
    ObservationValue {
        state: BudgetState::Known,
        reason: BudgetUnknownReason::Known,
        quantity: value,
        provenance: Some(d(60)),
    }
}
pub fn unknown(reason: BudgetUnknownReason) -> ObservationValue {
    ObservationValue {
        state: BudgetState::Unknown,
        reason,
        quantity: 0,
        provenance: None,
    }
}
pub fn sig() -> Signature {
    Signature(List(vec![0; 64]))
}
#[derive(Clone)]
pub struct Fixture {
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
    pub task: TaskRequest,
    pub offer: Offer,
    pub announcement: WorkerAnnouncement,
    pub observation: GridObservation,
    pub inventory: ResourceInventory,
    pub policy: DomainPolicy,
    pub provider_policy: ProviderPolicy,
    pub grant: OwnerGrant,
    pub admission: Admission,
    pub hold: Hold,
    pub challenge: RegistrationChallenge,
    pub report: NodeReport,
    pub snapshot: NodeSnapshot,
    pub executor: ExecutorDescriptor,
    pub provision: ProvisionPlan,
    pub authorization: ExecutionAuthorization,
    pub grid_charges: ResourceLedgerView,
    pub read_target: DataTarget,
    pub stage_target: DataTarget,
    pub result_target: DataTarget,
}
impl Fixture {
    pub fn inputs(&self) -> BindingInputs<'_> {
        BindingInputs {
            request: &self.task,
            grant: &self.grant,
            profile: &self.profile,
            manifest: &self.manifest,
            inventory: &self.inventory,
            challenge: &self.challenge,
            report: &self.report,
            announcement: &self.announcement,
            snapshot: &self.snapshot,
            observation: &self.observation,
            executor: &self.executor,
            provision: &self.provision,
            authorization: &self.authorization,
            offer: &self.offer,
            policy: &self.policy,
            provider_policy: &self.provider_policy,
            grid_charges: &self.grid_charges,
            owner_session: self.grant.session,
            owner_expires_ms: 30_000,
            revocation_freshness: RevocationFreshness {
                max_staleness_ms: 5000,
            },
            confirmed_through_ms: Some(9900),
        }
    }
    /// Recompute digest edges without changing any identity fields, so tests can
    /// build internally rehashed yet semantically inconsistent selections.
    pub fn rehash(&mut self) {
        self.snapshot.charges_digest = digest(&self.snapshot.charges).unwrap();
        self.announcement.snapshot_digest = digest(&self.snapshot).unwrap();
        self.announcement.inventory_digest = digest(&self.inventory).unwrap();
        self.report.challenge_digest = digest(&self.challenge).unwrap();
        self.report.announcement_digest = digest(&self.announcement).unwrap();
        self.report.snapshot_digest = digest(&self.snapshot).unwrap();
        self.observation.node_report_digest = digest(&self.report).unwrap();
        self.observation.announcement_digest = digest(&self.announcement).unwrap();
        self.observation.inventory_digest = digest(&self.inventory).unwrap();
        self.observation.snapshot_digest = digest(&self.snapshot).unwrap();
        self.authorization.domain_policy_digest = digest(&self.policy).unwrap();
        self.authorization.inventory_digest = digest(&self.inventory).unwrap();
        self.authorization.descriptor_digest = digest(&self.executor).unwrap();
        self.provision.descriptor_digest = digest(&self.executor).unwrap();
        self.authorization.provision_digest = digest(&self.provision).unwrap();
        let p = &mut self.admission.placement;
        p.inventory_digest = digest(&self.inventory).unwrap();
        p.snapshot_digest = digest(&self.snapshot).unwrap();
        p.announcement_digest = digest(&self.announcement).unwrap();
        p.node_report_digest = digest(&self.report).unwrap();
        p.observation_digest = digest(&self.observation).unwrap();
        p.descriptor_digest = digest(&self.executor).unwrap();
        p.provision_digest = digest(&self.provision).unwrap();
        p.authorization_digest = digest(&self.authorization).unwrap();
        p.grid_ledger_digest = digest(&self.grid_charges).unwrap();
        p.claim_digest = digest(&self.admission.resources).unwrap();
        self.offer.placement = p.clone();
        self.admission.offer_digest = digest(&self.offer).unwrap();
        self.admission.policy_digest = digest(&self.policy).unwrap();
        self.admission.grant_digest = digest(&self.grant).unwrap();
        self.hold.placement = p.clone();
        self.hold.resources = self.admission.resources.clone();
        self.hold.admission_digest = digest(&self.admission).unwrap();
    }
    /// Recommit the complete provider policy and exact descriptor chain for
    /// semantic-denial tests (no opaque digest-only replacement).
    pub fn rehash_provider(&mut self) {
        let d = digest(&self.provider_policy).unwrap();
        let rev = self.provider_policy.generation;
        self.snapshot.node_policy_digest = d;
        self.snapshot.node_policy_rev = rev;
        self.announcement.node_policy_digest = d;
        self.announcement.node_policy_rev = rev;
        self.executor.policy_digest = d;
        self.authorization.node_policy_digest = d;
        self.authorization.node_policy_rev = rev;
        self.admission.placement.node_policy_digest = d;
        self.admission.placement.node_policy_rev = rev;
        self.announcement.executors.0[0].descriptor_digest = digest(&self.executor).unwrap();
        self.rehash();
    }
    pub fn confirm(&self) -> ConfirmRequest {
        ConfirmRequest {
            correlation: LeaseCorrelation::from_hold(&self.hold).unwrap(),
            expected_custody_rev: self.admission.placement.expected_custody_rev,
            deadline_ms: self.admission.dispatch_deadline_ms,
        }
    }
    pub fn confirmed(&self) -> NodeConfirmation {
        let r = self.confirm();
        NodeConfirmation {
            correlation: r.correlation.clone(),
            request_digest: digest(&r).unwrap(),
            previous_custody_rev: r.expected_custody_rev,
            committed_custody_rev: r.expected_custody_rev + 1,
            outcome: ConfirmationOutcomeKind::Confirmed,
            committed_ms: 10020,
            evidence_digest: d(70),
            recovery_fence_digest: None,
        }
    }
    pub fn intent(&self, c: &NodeConfirmation) -> DispatchIntent {
        DispatchIntent {
            correlation: LeaseCorrelation::from_hold(&self.hold).unwrap(),
            confirmation_digest: digest(c).unwrap(),
            confirmed_custody_rev: c.committed_custody_rev,
            dispatch_deadline_ms: self.admission.dispatch_deadline_ms,
            intent_ms: INTENT_MS,
            max_execution_ms: self.admission.duration.max_execution_ms,
        }
    }
    pub fn start(&self, i: &DispatchIntent) -> StartCommand {
        StartCommand {
            correlation: i.correlation.clone(),
            confirmation_digest: i.confirmation_digest,
            intent_digest: digest(i).unwrap(),
            dispatch_deadline_ms: i.dispatch_deadline_ms,
            max_execution_ms: i.max_execution_ms,
        }
    }
    pub fn signed_start(&self, i: &DispatchIntent) -> SignedControl {
        self.control(ControlBody::StartCommand(self.start(i)), 73, INTENT_MS, DD)
    }
    pub fn barrier(&self, i: &DispatchIntent) -> ExecutionBarrier {
        ExecutionBarrier {
            correlation: i.correlation.clone(),
            confirmation_digest: i.confirmation_digest,
            intent_digest: digest(i).unwrap(),
            start_command_digest: digest(&self.signed_start(i)).unwrap(),
            execution_policy_digest: digest(&self.task.requirement.policy).unwrap(),
            barrier_ms: BARRIER_MS,
            runtime_deadline_ms: execution_deadline(BARRIER_MS, i.max_execution_ms).unwrap(),
            barrier_custody_rev: 3,
            evidence_digest: d(75),
        }
    }
    pub fn signed_barrier(&self, i: &DispatchIntent) -> SignedControl {
        self.control(
            ControlBody::ExecutionBarrier(self.barrier(i)),
            74,
            BARRIER_MS,
            14000,
        )
    }
    pub fn result_commit(&self, i: &DispatchIntent) -> ResultCommit {
        let mut ctx = context(
            &self.task.key.domain.0 .0,
            Purpose::ResultPublication,
            Audience::DataPlane,
        );
        ctx.validity = Validity {
            issued_ms: ACCEPTED_MS,
            expires_ms: D,
        };
        ResultCommit {
            context: ctx,
            commit: TicketId([25; 16]),
            correlation: i.correlation.clone(),
            confirmation_digest: i.confirmation_digest,
            intent_digest: digest(i).unwrap(),
            start_evidence_digest: digest(&self.signed_barrier(i)).unwrap(),
            target: digest(&self.result_target).unwrap(),
            payload: PayloadRef {
                id: d(71),
                content: d(72),
                schema: self.manifest.output.schema.clone(),
                schema_digest: self.manifest.output.definition,
                bytes: 8,
            },
            staged_digest: d(76),
        }
    }
    pub fn ticket(
        &self,
        c: &NodeConfirmation,
        i: &DispatchIntent,
        access: DataAccess,
    ) -> DataTicket {
        let (purpose, target, payload) = match access {
            DataAccess::Read => (
                Purpose::DataAccess,
                &self.read_target,
                self.task.requirement.inputs.0[0].clone(),
            ),
            DataAccess::StageWrite => (
                Purpose::StageWrite,
                &self.stage_target,
                PayloadRef {
                    id: d(71),
                    content: d(72),
                    schema: self.manifest.output.schema.clone(),
                    schema_digest: self.manifest.output.definition,
                    bytes: 8,
                },
            ),
            DataAccess::PublishResult => panic!("not a ticket"),
        };
        let mut ctx = context(&self.task.key.domain.0 .0, purpose, Audience::DataPlane);
        ctx.validity = Validity {
            issued_ms: ACCEPTED_MS,
            expires_ms: self.barrier(i).runtime_deadline_ms.unwrap_or(DD).min(DD),
        };
        DataTicket {
            context: ctx,
            ticket: TicketId([20; 16]),
            correlation: i.correlation.clone(),
            confirmation_digest: digest(c).unwrap(),
            intent_digest: digest(i).unwrap(),
            start_evidence_digest: Some(digest(&self.signed_barrier(i)).unwrap()),
            phase: DataPhase::Active,
            max_execution_ms: i.max_execution_ms,
            access,
            target: digest(target).unwrap(),
            limit_bytes: 64,
            payload,
        }
    }
    pub fn read_phase_ticket(
        &self,
        c: &NodeConfirmation,
        i: &DispatchIntent,
        phase: DataPhase,
    ) -> DataTicket {
        let mut t = self.ticket(c, i, DataAccess::Read);
        t.phase = phase;
        match phase {
            DataPhase::PreBarrierRead => {
                t.start_evidence_digest = None;
                t.context.validity = Validity {
                    issued_ms: INTENT_MS,
                    expires_ms: DD,
                };
            }
            DataPhase::FirstEffectRead => {
                t.context.validity.issued_ms = BARRIER_MS;
            }
            DataPhase::Active => {}
        }
        t
    }
    pub fn ticket_history<'a>(
        &'a self,
        r: &ConfirmRequest,
        c: &NodeConfirmation,
        i: &'a DispatchIntent,
    ) -> TicketHistory<'a> {
        TicketHistory {
            fixture: self,
            intent: i,
            admission: SignedAdmission {
                body: self.admission.clone(),
                signature: sig(),
            },
            grant: SignedOwnerGrant {
                body: self.grant.clone(),
                signature: sig(),
            },
            confirm_request: self.control(ControlBody::ConfirmRequest(r.clone()), 31, NOW, DD),
            confirmation: self.control(
                ControlBody::NodeConfirmation(c.clone()),
                32,
                c.committed_ms,
                14000,
            ),
            start_command: self.signed_start(i),
            barrier: self.signed_barrier(i),
        }
    }
    pub fn recovery(
        &self,
        c: Option<&NodeConfirmation>,
        i: Option<&DispatchIntent>,
    ) -> SignedRecoveryBinding {
        let mut ctx = context(
            &self.task.key.domain.0 .0,
            Purpose::Recovery,
            Audience::Grid,
        );
        ctx.validity = Validity {
            issued_ms: 15000,
            expires_ms: 17000,
        };
        SignedRecoveryBinding {
            body: RecoveryBinding {
                context: ctx,
                correlation: LeaseCorrelation::from_hold(&self.hold).unwrap(),
                confirmation_digest: c.map(|c| digest(c).unwrap()),
                intent_digest: i.map(|i| digest(i).unwrap()),
                start_evidence_digest: i.map(|i| digest(&self.signed_barrier(i)).unwrap()),
                proof_digest: self.hold.recovery_commitment,
            },
            signature: sig(),
        }
    }
    pub fn control(
        &self,
        body: ControlBody,
        nonce: u8,
        issued_ms: u64,
        expires_ms: u64,
    ) -> SignedControl {
        let role = body.role();
        let (sender, recipient) = match role {
            ControlRole::NodeReport
            | ControlRole::NodeConfirmation
            | ControlRole::StopAck
            | ControlRole::Reconcile
            | ControlRole::NoDispatch
            | ControlRole::ExecutionBarrier => (23, 21),
            _ => (21, 23),
        };
        let mut ctx = ControlContext {
            role,
            issuer: AuthorityId([24; 16]),
            key: KeyId([26; 16]),
            algorithm: SignatureAlgorithm::Ed25519,
            grid: self.admission.placement.grid,
            authority_epoch: self.admission.placement.authority_epoch,
            host: self.admission.placement.host,
            sender: ServiceId([sender; 16]),
            recipient: ServiceId([recipient; 16]),
            nonce: d(nonce),
            validity: Validity {
                issued_ms,
                expires_ms,
            },
        };
        if let ControlBody::RegistrationChallenge(x) = &body {
            ctx.nonce = x.nonce;
            ctx.validity = x.validity.clone()
        }
        if let ControlBody::ExecutionAuthorization(x) = &body {
            ctx.issuer = x.issuer
        }
        SignedControl {
            message: ControlMessage { context: ctx, body },
            signature: sig(),
        }
    }
}
pub struct TicketHistory<'a> {
    pub fixture: &'a Fixture,
    pub intent: &'a DispatchIntent,
    pub admission: SignedAdmission,
    pub grant: SignedOwnerGrant,
    pub confirm_request: SignedControl,
    pub confirmation: SignedControl,
    pub start_command: SignedControl,
    pub barrier: SignedControl,
}
impl TicketHistory<'_> {
    pub fn inputs<'a>(&'a self, target: &'a DataTarget) -> DataTicketInputs<'a> {
        let f = self.fixture;
        DataTicketInputs {
            admission: &self.admission,
            request: &f.task,
            grant: &self.grant,
            profile: &f.profile,
            manifest: &f.manifest,
            hold: &f.hold,
            confirm_request: &self.confirm_request,
            confirmation: &self.confirmation,
            intent: self.intent,
            start_command: &self.start_command,
            barrier: Some(&self.barrier),
            phase: DataPhase::Active,
            first_effect_accepted_ms: Some(ACCEPTED_MS),
            policy: &f.policy,
            provider_policy: &f.provider_policy,
            current_policy: &f.policy,
            current_scope_horizon_ms: 14900,
            expected_data_service: ServiceId([22; 16]),
            target_descriptor: target,
            executor: &f.executor,
            authorization: &f.authorization,
            provision: &f.provision,
            offer: &f.offer,
            owner_session: f.grant.session,
            owner_expires_ms: 30000,
            revocation_freshness: RevocationFreshness {
                max_staleness_ms: 5000,
            },
            confirmed_through_ms: Some(9900),
        }
    }
    pub fn start_records(&self) -> StartRecords<'_> {
        StartRecords {
            hold: &self.fixture.hold,
            admission: &self.admission.body,
            task: &self.fixture.task,
            confirm_request: &self.confirm_request,
            confirmation: &self.confirmation,
            intent: self.intent,
            start_command: &self.start_command,
        }
    }
}
pub fn acceptance() -> DurationAcceptance {
    DurationAcceptance {
        max_execution_ms: None,
        allow_unbounded: true,
        max_estimate_ms: None,
        allow_unknown_estimate: true,
    }
}
pub fn fixture(domain: &str, op: &str) -> Fixture {
    fixture_with_terms(
        domain,
        op,
        DurationTerms {
            estimate_ms: Some(1800),
            max_execution_ms: Some(2000),
        },
        true,
    )
}
pub fn fixture_with_terms(
    domain: &str,
    op: &str,
    terms: DurationTerms,
    profile_time_limit: bool,
) -> Fixture {
    let operation = q(domain, op);
    let host = HostId([3; 16]);
    let pool = PoolId([4; 16]);
    let worker = WorkerId([8; 16]);
    let grid = ServiceId([21; 16]);
    let executor_id = ExecutorId([27; 16]);
    let epoch = EpochId([9; 16]);
    let report_id = ReportId([10; 16]);
    let connection = ConnectionId([19; 16]);
    let topology = ResourceTopology {
        host,
        generation: 1,
        pools: List(vec![PoolDescriptor {
            pool,
            mode: PoolMode::Quota,
            axes: List(vec![ResourceKind::Cpu, ResourceKind::Ram]),
        }]),
        aliases: List(vec![
            AliasDescriptor {
                alias: ResourceId([5; 16]),
                logical_kind: ResourceKind::Cpu,
                pool,
                physical_kind: ResourceKind::Cpu,
            },
            AliasDescriptor {
                alias: ResourceId([6; 16]),
                logical_kind: ResourceKind::Ram,
                pool,
                physical_kind: ResourceKind::Ram,
            },
            AliasDescriptor {
                alias: ResourceId([7; 16]),
                logical_kind: ResourceKind::Cpu,
                pool,
                physical_kind: ResourceKind::Cpu,
            },
        ]),
    };
    let topology_digest = digest(&topology).unwrap();
    let budget = ResourceBudget {
        host,
        topology_digest,
        rows: List(vec![BudgetRow {
            pool,
            axes: List(vec![
                AxisBudget {
                    kind: ResourceKind::Cpu,
                    state: BudgetState::Known,
                    reason: BudgetUnknownReason::Known,
                    value: 4000,
                },
                AxisBudget {
                    kind: ResourceKind::Ram,
                    state: BudgetState::Known,
                    reason: BudgetUnknownReason::Known,
                    value: 16384,
                },
            ]),
        }]),
    };
    let claim = ResourceClaim {
        host,
        topology_digest,
        pools: List(vec![PoolCharge {
            pool,
            axes: List(vec![
                ResourceAmount {
                    kind: ResourceKind::Cpu,
                    unit: Unit::Millicores,
                    amount: 1000,
                },
                ResourceAmount {
                    kind: ResourceKind::Ram,
                    unit: Unit::Bytes,
                    amount: 4096,
                },
            ]),
        }]),
    };
    let grid_charges = ResourceLedgerView {
        host,
        topology_digest,
        charges: List(vec![]),
    };
    let evidence = List(vec![PoolEvidence {
        pool,
        axes: List(
            [(ResourceKind::Cpu, 4000), (ResourceKind::Ram, 16384)]
                .into_iter()
                .map(|(kind, value)| AxisEvidence {
                    kind,
                    physical: observed(value),
                    observed: unknown(BudgetUnknownReason::NotMeasured),
                    authorized: observed(value),
                    enforceable: observed(value),
                    safe_envelope: observed(value),
                })
                .collect(),
        ),
    }]);
    let mut snapshot = NodeSnapshot {
        host,
        worker,
        grid,
        authority_epoch: 1,
        epoch,
        report: report_id,
        connection,
        seq: 1,
        custody_rev: 1,
        topology_digest,
        node_policy_rev: 1,
        node_policy_digest: d(33),
        started_ms: 9000,
        finished_ms: 9100,
        expires_ms: 14000,
        remaining_local_ttl_ms: 4900,
        remaining: remaining(&topology, &budget, &grid_charges).unwrap().pools,
        budget,
        evidence,
        charges: grid_charges.clone(),
        charges_digest: digest(&grid_charges).unwrap(),
        states: List(vec![]),
    };
    let inventory = ResourceInventory {
        issuer: AuthorityId([25; 16]),
        worker,
        host,
        generation: 1,
        validity: window(),
        topology,
    };
    let input = SchemaSpec {
        schema: q(domain, "input"),
        definition: d(13),
        max_bytes: 128,
    };
    let output = SchemaSpec {
        schema: q(domain, "output"),
        definition: d(14),
        max_bytes: 128,
    };
    let read_target = DataTarget {
        service: ServiceId([22; 16]),
        access: DataAccess::Read,
        schema: input.schema.clone(),
        schema_digest: input.definition,
        scope_descriptor: d(54),
    };
    let stage_target = DataTarget {
        service: ServiceId([22; 16]),
        access: DataAccess::StageWrite,
        schema: output.schema.clone(),
        schema_digest: output.definition,
        scope_descriptor: d(55),
    };
    let result_target = DataTarget {
        service: ServiceId([22; 16]),
        access: DataAccess::PublishResult,
        schema: output.schema.clone(),
        schema_digest: output.definition,
        scope_descriptor: d(57),
    };
    let permissions = List(vec![
        Permission {
            kind: PermissionKind::DataRead,
            target: digest(&read_target).unwrap(),
            limit: 64,
        },
        Permission {
            kind: PermissionKind::DataStage,
            target: digest(&stage_target).unwrap(),
            limit: 64,
        },
    ]);
    let guarantees = List(
        [
            GuaranteeKind::CpuLimit,
            GuaranteeKind::MemoryLimit,
            GuaranteeKind::FsBoundary,
            GuaranteeKind::NetworkBoundary,
            GuaranteeKind::TimeLimit,
            GuaranteeKind::DescendantBoundary,
            GuaranteeKind::OriginalStop,
        ]
        .into_iter()
        .enumerate()
        .filter(|(_, kind)| profile_time_limit || *kind != GuaranteeKind::TimeLimit)
        .map(|(i, kind)| GuaranteeRef {
            kind,
            scheme: d(80 + i as u8),
        })
        .collect(),
    );
    let runtime = RuntimeSpec {
        runtime: q("runtime", "test"),
        binary: d(40),
        descriptor: d(41),
        platform: n("test"),
        arch: n("test"),
        abi: q("runtime", "abi"),
        format: n("test"),
    };
    let manifest = Manifest {
        module: q(domain, "module"),
        operation: operation.clone(),
        schema: q(domain, "profile"),
        main: ArtifactSpec {
            kind: ArtifactKind::Module,
            content: d(11),
            bytes: 10,
            descriptor: d(12),
            identity: q(domain, "artifact"),
            provenance: d(39),
        },
        entrypoint: n("run"),
        dependencies: List(vec![Dependency {
            artifact: ArtifactSpec {
                kind: ArtifactKind::Data,
                content: d(42),
                bytes: 4,
                descriptor: d(43),
                identity: q(domain, "dependency"),
                provenance: d(44),
            },
            children: List(vec![]),
        }]),
        root_children: List(vec![0]),
        runtime: runtime.clone(),
        inputs: List(vec![input.clone()]),
        parameters: None,
        output: output.clone(),
        bounds: bounds(),
        permissions: permissions.clone(),
        guarantees,
        verification_method: q(domain, "verify"),
        verification_descriptor: d(45),
    };
    let profile = ProfileIdentity {
        schema: manifest.schema.clone(),
        artifact: manifest.main.content,
        descriptor: manifest.main.descriptor,
        capabilities: List(vec![operation.clone()]),
        operation: operation.clone(),
        manifest_digest: digest(&manifest).unwrap(),
        runtime: runtime.clone(),
        bounds: bounds(),
        permissions: permissions.clone(),
        guarantees: manifest.guarantees.clone(),
    };
    let profile_ref = profile.reference().unwrap();
    let provider_policy = ProviderPolicy {
        host,
        provider_authority: AuthorityId([25; 16]),
        generation: 1,
        base_policy_digest: d(33),
        rules: List(vec![ProviderRule {
            operation: operation.clone(),
            module: manifest.module.clone(),
            profile: profile_ref.clone(),
            executor: executor_id,
            bounds: bounds(),
            permissions: permissions.clone(),
            required_guarantees: List(vec![]),
            duration: acceptance(),
            continuation: List(vec![
                ContinuationMode::OriginalProcessOnly,
                ContinuationMode::StopOnAuthorityLoss,
            ]),
        }]),
    };
    snapshot.node_policy_digest = digest(&provider_policy).unwrap();
    let mut executor = ExecutorDescriptor {
        host,
        executor: executor_id,
        registration_rev: 1,
        runtime,
        limits: bounds(),
        permissions,
        guarantees: List(
            profile
                .guarantees
                .0
                .iter()
                .map(|g| GuaranteeEvidence {
                    kind: g.kind,
                    scheme: g.scheme,
                    evidence: d(61),
                    validity: window(),
                })
                .collect(),
        ),
        source_kinds: List(vec![SourceKind::Cached, SourceKind::LocalPackage]),
        policy_digest: snapshot.node_policy_digest,
        validity: window(),
    };
    if !profile_time_limit {
        executor.guarantees.0.push(GuaranteeEvidence {
            kind: GuaranteeKind::TimeLimit,
            scheme: d(84),
            evidence: d(61),
            validity: window(),
        });
        executor.guarantees.0.sort_by_key(|g| g.kind);
    }
    let provision = ProvisionPlan {
        host,
        executor: executor_id,
        descriptor_digest: digest(&executor).unwrap(),
        profile: profile_ref.clone(),
        manifest_digest: digest(&manifest).unwrap(),
        items: List(vec![
            ProvisionItem {
                artifact: manifest.main.content,
                source_kind: SourceKind::LocalPackage,
                source_descriptor: d(50),
                consent: GrantId([15; 16]),
            },
            ProvisionItem {
                artifact: manifest.dependencies.0[0].artifact.content,
                source_kind: SourceKind::LocalPackage,
                source_descriptor: d(51),
                consent: GrantId([16; 16]),
            },
        ]),
        validity: window(),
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
            operation: operation.clone(),
            profile: profile_ref.clone(),
            required: List(vec![operation.clone()]),
            resources: bounds(),
            inputs: List(vec![PayloadRef {
                id: d(16),
                content: d(17),
                schema: input.schema.clone(),
                schema_digest: input.definition,
                bytes: 7,
            }]),
            parameters: None,
            result_target: Some(result_target.clone()),
            start_window: window(),
            policy: ExecutionPolicy {
                retry: RetryPolicy::Never,
                payment: PaymentPolicy::FreeOnly,
                duration: terms.clone(),
                continuation: ContinuationMode::OriginalProcessOnly,
            },
        },
    };
    let policy = DomainPolicy {
        domain: n(domain),
        authority: task.key.owner.authority,
        generation: 1,
        operations: List(vec![operation.clone()]),
        profile_schemas: List(vec![profile.schema.clone()]),
        profiles: List(vec![profile_ref.identity]),
        capabilities: List(vec![operation.clone()]),
        payload_schemas: List(vec![input.schema, output.schema]),
        keys: List(
            [
                (Purpose::OwnerGrant, Audience::Grid),
                (Purpose::Admission, Audience::Grid),
                (Purpose::Recovery, Audience::Grid),
                (Purpose::DataAccess, Audience::DataPlane),
                (Purpose::StageWrite, Audience::DataPlane),
                (Purpose::ResultPublication, Audience::DataPlane),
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
        execution: ExecutionAcceptance {
            retry: RetryPolicy::Never,
            payment: PaymentPolicy::FreeOnly,
            duration: acceptance(),
            continuation: List(vec![
                ContinuationMode::OriginalProcessOnly,
                ContinuationMode::StopOnAuthorityLoss,
            ]),
        },
        freshness: FreshnessPolicy {
            report_ttl_ms: 20000,
            heartbeat_ttl_ms: 10000,
            issuance_skew_ms: 0,
        },
    };
    let authorization = ExecutionAuthorization {
        issuer: AuthorityId([24; 16]),
        grid,
        authority_epoch: 1,
        host,
        worker,
        executor: executor_id,
        profile: profile_ref.clone(),
        operation: operation.clone(),
        manifest_digest: digest(&manifest).unwrap(),
        descriptor_digest: digest(&executor).unwrap(),
        provision_digest: digest(&provision).unwrap(),
        inventory_digest: digest(&inventory).unwrap(),
        topology_digest,
        registry_rev: 1,
        node_policy_rev: 1,
        node_policy_digest: snapshot.node_policy_digest,
        domain_policy_digest: digest(&policy).unwrap(),
        required_axes: List(vec![
            RequiredAxis {
                kind: ResourceKind::Cpu,
                pool,
            },
            RequiredAxis {
                kind: ResourceKind::Ram,
                pool,
            },
        ]),
        bounds: bounds(),
        time_limit: terms.max_execution_ms.map(|_| GuaranteeRef {
            kind: GuaranteeKind::TimeLimit,
            scheme: d(84),
        }),
        validity: window(),
    };
    let challenge = RegistrationChallenge {
        grid,
        authority_epoch: 1,
        host,
        worker,
        connection,
        nonce: d(56),
        registry_rev: 1,
        validity: window(),
    };
    let announcement = WorkerAnnouncement {
        host,
        worker,
        grid,
        authority_epoch: 1,
        epoch,
        report: report_id,
        connection,
        seq: 1,
        inventory_digest: digest(&inventory).unwrap(),
        topology_digest,
        node_policy_rev: 1,
        node_policy_digest: snapshot.node_policy_digest,
        executors: List(vec![ExecutorRef {
            executor: executor_id,
            descriptor_digest: digest(&executor).unwrap(),
        }]),
        snapshot_digest: digest(&snapshot).unwrap(),
    };
    let report = NodeReport {
        challenge_digest: digest(&challenge).unwrap(),
        host,
        worker,
        grid,
        authority_epoch: 1,
        epoch,
        report: report_id,
        connection,
        seq: 1,
        registry_rev: 1,
        announcement_digest: digest(&announcement).unwrap(),
        snapshot_digest: digest(&snapshot).unwrap(),
        issued_ms: 9200,
    };
    let observation = GridObservation {
        host,
        worker,
        grid,
        authority_epoch: 1,
        epoch,
        report: report_id,
        connection,
        seq: 1,
        registry_rev: 1,
        node_report_digest: digest(&report).unwrap(),
        announcement_digest: digest(&announcement).unwrap(),
        inventory_digest: digest(&inventory).unwrap(),
        snapshot_digest: digest(&snapshot).unwrap(),
        authenticated_until_ms: 30000,
        revocation_until_ms: 14000,
        reported_ms: 9200,
        heartbeat_ms: 9500,
        observed_ms: 9600,
        eligibility: Eligibility::Eligible,
    };
    let placement = Placement {
        grid,
        authority_epoch: 1,
        host,
        worker,
        executor: executor_id,
        epoch,
        report: report_id,
        connection,
        seq: 1,
        registry_rev: 1,
        inventory_digest: digest(&inventory).unwrap(),
        topology_digest,
        snapshot_digest: digest(&snapshot).unwrap(),
        expected_custody_rev: 1,
        node_policy_rev: 1,
        node_policy_digest: snapshot.node_policy_digest,
        announcement_digest: digest(&announcement).unwrap(),
        node_report_digest: digest(&report).unwrap(),
        observation_digest: digest(&observation).unwrap(),
        descriptor_digest: digest(&executor).unwrap(),
        manifest_digest: digest(&manifest).unwrap(),
        provision_digest: digest(&provision).unwrap(),
        authorization_digest: digest(&authorization).unwrap(),
        grid_ledger_digest: digest(&grid_charges).unwrap(),
        claim_digest: digest(&claim).unwrap(),
    };
    let offer = Offer {
        profile: profile_ref.clone(),
        operation: operation.clone(),
        duration: terms.clone(),
        continuation: task.requirement.policy.continuation,
        capabilities: profile.capabilities.clone(),
        resources: bounds(),
        placement: placement.clone(),
        validity: window(),
        policy_generation: 1,
    };
    let grant = OwnerGrant {
        context: context(domain, Purpose::OwnerGrant, Audience::Grid),
        grant: GrantId([11; 16]),
        key: task.key.clone(),
        requirement_digest: task.semantic_digest().unwrap(),
        session: d(18),
    };
    let admission = Admission {
        context: context(domain, Purpose::Admission, Audience::Grid),
        key: task.key.clone(),
        grant: grant.grant,
        grant_digest: digest(&grant).unwrap(),
        requirement_digest: task.semantic_digest().unwrap(),
        profile: profile_ref,
        operation,
        duration: terms,
        continuation: task.requirement.policy.continuation,
        capabilities: profile.capabilities.clone(),
        placement: placement.clone(),
        resources: claim.clone(),
        offer_digest: digest(&offer).unwrap(),
        policy_digest: digest(&policy).unwrap(),
        lease: LeaseId([12; 16]),
        invocation: InvocationId([28; 16]),
        fence: 1,
        dispatch_deadline_ms: DD,
    };
    let hold = Hold {
        key: task.key.clone(),
        semantic_digest: task.semantic_digest().unwrap(),
        grant: grant.grant,
        profile: admission.profile.clone(),
        lease: admission.lease,
        invocation: admission.invocation,
        fence: 1,
        admission_digest: digest(&admission).unwrap(),
        placement,
        resources: claim,
        recovery_commitment: d(19),
    };
    Fixture {
        profile,
        manifest,
        task,
        offer,
        announcement,
        observation,
        inventory,
        policy,
        provider_policy,
        grant,
        admission,
        hold,
        challenge,
        report,
        snapshot,
        executor,
        provision,
        authorization,
        grid_charges,
        read_target,
        stage_target,
        result_target,
    }
}
pub fn roundtrip<T: Canonical + core::fmt::Debug + PartialEq>(v: &T) {
    let bytes = encode(v).unwrap();
    assert_eq!(&decode::<T>(&bytes).unwrap(), v)
}
pub fn check(f: &Fixture) {
    roundtrip(&f.profile);
    roundtrip(&f.manifest);
    roundtrip(&f.task);
    roundtrip(&f.offer);
    roundtrip(&f.announcement);
    roundtrip(&f.observation);
    roundtrip(&f.inventory);
    roundtrip(&f.policy);
    roundtrip(&f.grant);
    roundtrip(&f.admission);
    roundtrip(&f.hold);
    roundtrip(&f.challenge);
    roundtrip(&f.report);
    roundtrip(&f.snapshot);
    roundtrip(&f.executor);
    roundtrip(&f.provision);
    roundtrip(&f.authorization);
    roundtrip(&f.read_target);
    f.admission.bind(&f.inputs(), NOW).unwrap();
    f.hold.bind(&f.admission).unwrap();
    let r = f.confirm();
    let c = f.confirmed();
    let i = f.intent(&c);
    let s = f.start(&i);
    roundtrip(&r);
    roundtrip(&c);
    roundtrip(&i);
    roundtrip(&s);
    c.bind(&r, &f.hold, &f.admission, None).unwrap();
    i.bind(&f.hold, &f.admission, &f.task, &r, &c).unwrap();
    s.bind(&f.hold, &f.admission, &f.task, &r, &c, &i).unwrap();
    for (access, target) in [
        (DataAccess::Read, &f.read_target),
        (DataAccess::StageWrite, &f.stage_target),
    ] {
        let t = f.ticket(&c, &i, access);
        roundtrip(&t);
        t.bind(&f.ticket_history(&r, &c, &i).inputs(target), 10100)
            .unwrap();
    }
}
pub const VECTOR_COUNT: usize = 68;
pub fn fixture_vectors() -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for (domain, op) in [("ai", "chat"), ("compute", "sha256")] {
        let f = fixture(domain, op);
        check(&f);
        let r = f.confirm();
        let c = f.confirmed();
        let i = f.intent(&c);
        let signed = f.signed_start(&i);
        let barrier = f.signed_barrier(&i);
        let recovery = f.recovery(None, None);
        let active_recovery = f.recovery(Some(&c), Some(&i));
        let evidence = Some(digest(&barrier).unwrap());
        let ack = TerminalAck {
            correlation: i.correlation.clone(),
            confirmation_digest: i.confirmation_digest,
            intent_digest: digest(&i).unwrap(),
            start_evidence_digest: evidence,
            terminal: TerminalState::Completed,
            evidence: EvidenceKind::OriginalProcessStopped,
            evidence_digest: d(20),
            result: Some(d(21)),
            stopped_custody_rev: 4,
            stopped_ms: 12100,
        };
        let ack_signed = f.control(ControlBody::TerminalAck(ack.clone()), 33, 12100, 14000);
        let receipt = SettlementReceipt {
            correlation: i.correlation.clone(),
            confirmation_digest: Some(i.confirmation_digest),
            intent_digest: Some(digest(&i).unwrap()),
            start_evidence_digest: evidence,
            receipt: ReceiptId([23; 16]),
            proof_digest: digest(&ack_signed).unwrap(),
            evidence_digest: ack.evidence_digest,
            evidence: ack.evidence,
            stopped_custody_rev: 4,
            settled_ms: 12101,
        };
        let recovered = Reconciliation {
            correlation: i.correlation.clone(),
            confirmation_digest: i.confirmation_digest,
            intent_digest: Some(digest(&i).unwrap()),
            start_evidence_digest: evidence,
            recovery_binding_digest: digest(&active_recovery).unwrap(),
            recovery_commitment: f.hold.recovery_commitment,
            evidence: EvidenceKind::RecoveredStopped,
            evidence_digest: d(22),
            stopped_custody_rev: 4,
            stopped_ms: 15100,
        };
        let no_effect = NoDispatchProof {
            correlation: i.correlation.clone(),
            confirmation_digest: Some(i.confirmation_digest),
            rejection_digest: None,
            intent_digest: Some(digest(&i).unwrap()),
            start_evidence_digest: evidence,
            evidence: EvidenceKind::NeverEffected,
            evidence_digest: d(24),
            stopped_custody_rev: 4,
            stopped_ms: 15100,
        };
        let fence = RecoveryFenceRequest {
            correlation: r.correlation.clone(),
            confirm_request_digest: digest(&r).unwrap(),
            recovery_binding_digest: digest(&recovery).unwrap(),
        };
        frames.extend([
            encode(&f.inventory.topology).unwrap(),
            encode(&f.admission.resources).unwrap(),
            encode(&f.manifest).unwrap(),
            encode(&f.profile).unwrap(),
            encode(&f.task.requirement).unwrap(),
            encode(&f.snapshot).unwrap(),
            encode(&f.authorization).unwrap(),
            encode(&f.offer).unwrap(),
            encode(&f.admission).unwrap(),
            encode(&f.hold).unwrap(),
            encode(&r).unwrap(),
            encode(&c).unwrap(),
            encode(&i).unwrap(),
            encode(&f.ticket(&c, &i, DataAccess::Read)).unwrap(),
            encode(&f.ticket(&c, &i, DataAccess::StageWrite)).unwrap(),
            encode(&recovery).unwrap(),
            encode(&fence).unwrap(),
            encode(&signed.message).unwrap(),
            control_signing_bytes(&signed.message).unwrap(),
            encode(&signed).unwrap(),
            encode(&f.provider_policy).unwrap(),
            encode(&f.barrier(&i)).unwrap(),
            encode(&barrier).unwrap(),
            encode(&SignedResultCommit {
                body: f.result_commit(&i),
                signature: sig(),
            })
            .unwrap(),
            encode(&f.task.requirement.policy).unwrap(),
            encode(&f.policy).unwrap(),
            encode(&f.read_phase_ticket(&c, &i, DataPhase::PreBarrierRead)).unwrap(),
            encode(&f.read_phase_ticket(&c, &i, DataPhase::FirstEffectRead)).unwrap(),
            encode(&f.result_commit(&i)).unwrap(),
            encode(&active_recovery).unwrap(),
            encode(&ack).unwrap(),
            encode(&recovered).unwrap(),
            encode(&no_effect).unwrap(),
            encode(&receipt).unwrap(),
        ]);
    }
    assert_eq!(frames.len(), VECTOR_COUNT);
    frames
}
pub fn fixture_hashes() -> Vec<Digest> {
    fixture_vectors()
        .iter()
        .map(|b| Digest(Sha256::digest(b).into()))
        .collect()
}
pub const NEGATIVE_COUNT: usize = 30;
pub fn negative_canon_cases() -> [bool; NEGATIVE_COUNT] {
    let mut passed = [false; NEGATIVE_COUNT];
    for (i, (domain, op)) in [("ai", "chat"), ("compute", "sha256")]
        .into_iter()
        .enumerate()
    {
        let f = fixture(domain, op);
        let task = encode(&f.task).unwrap();
        let base = i * 15;
        let mut wire = task.clone();
        wire[5] = 1;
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
        let mut old = encode(&f.task).unwrap();
        old[5] = 2;
        passed[base + 8] = decode::<TaskRequest>(&old) == Err(Error::Header);
        let policy = encode(&f.provider_policy).unwrap();
        let n = policy.len();
        let mut wire = policy.clone();
        wire[n - 7] = 2;
        passed[base + 9] = decode::<ProviderPolicy>(&wire) == Err(Error::Invalid);
        wire = policy.clone();
        wire[n - 8] = 2;
        passed[base + 10] = decode::<ProviderPolicy>(&wire) == Err(Error::Invalid);
        wire = policy;
        wire[n - 1] = 1;
        passed[base + 11] = decode::<ProviderPolicy>(&wire) == Err(Error::Order);
        let mut execution = encode(&f.task.requirement.policy).unwrap();
        *execution.last_mut().unwrap() = 0;
        passed[base + 12] = decode::<ExecutionPolicy>(&execution) == Err(Error::Invalid);
        let c = f.confirmed();
        let i = f.intent(&c);
        let t = f.ticket(&c, &i, DataAccess::Read);
        let offset = 9
            + (encode(&t.context).unwrap().len() - 9)
            + 16
            + (encode(&t.correlation).unwrap().len() - 9)
            + 64
            + 33;
        let mut wire = encode(&t).unwrap();
        wire[offset] = 0;
        passed[base + 13] = decode::<DataTicket>(&wire) == Err(Error::Invalid);
        wire[offset] = 1;
        passed[base + 14] = decode::<DataTicket>(&wire).is_err();
    }
    passed
}
