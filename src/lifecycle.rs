use crate::canon::{enumeration, record, Result};
use crate::*;

enumeration!(TaskState { Accepted = 1, Held = 2, DispatchIntent = 3, Dispatched = 4, CancelRequested = 5, Unknown = 6, Completed = 7, Partial = 8, Failed = 9, Cancelled = 10 });
enumeration!(SlotState { Available = 1, Held = 2, Quarantined = 3 });
enumeration!(TerminalState { Completed = 1, Partial = 2, Failed = 3, Cancelled = 4 });
enumeration!(EvidenceKind { NeverEnqueued = 1, OriginalProcessStopped = 2, RecoveredStopped = 3 });
enumeration!(IdempotencyDecision { New = 1, Existing = 2, Conflict = 3 });

record!(JournalEntry, 30, {
    key: IdempotencyKey, semantic_digest: Digest, state: TaskState,
    lease: Option<LeaseId>, revision: u64
}, |v: &JournalEntry| {
    if v.revision == 0 { return Err(Error::Invalid); }
    if v.state == TaskState::Accepted && v.lease.is_some() { return Err(Error::Binding); }
    if matches!(v.state, TaskState::Held | TaskState::DispatchIntent | TaskState::Dispatched |
        TaskState::CancelRequested | TaskState::Unknown | TaskState::Completed | TaskState::Partial)
        && v.lease.is_none() { return Err(Error::Binding); }
    Ok(())
});
impl JournalEntry {
    /// Caller must atomically compare/insert by key. Existing never redispatches.
    pub fn compare(&self, request: &TaskRequest) -> Result<IdempotencyDecision> {
        self.validate()?;
        if self.key != request.key {
            return Err(Error::Binding);
        }
        Ok(if self.semantic_digest == request.semantic_digest()? {
            IdempotencyDecision::Existing
        } else {
            IdempotencyDecision::Conflict
        })
    }
}
record!(Hold, 31, {
    key: IdempotencyKey, semantic_digest: Digest, lease: LeaseId,
    admission_digest: Digest, worker: WorkerId, epoch: EpochId, report: ReportId, connection: ConnectionId, grid: ServiceId,
    resources: ResourceClaim, recovery_commitment: Digest, fence: u64,
    slot_state: SlotState
}, |v: &Hold| {
    if v.fence == 0 || v.slot_state == SlotState::Available { return Err(Error::Invalid); }
    Ok(())
});
impl Hold {
    pub fn bind(&self, admission: &Admission) -> Result<()> {
        crate::encode(self)?;
        if self.key != admission.key
            || self.semantic_digest != admission.requirement_digest
            || self.lease != admission.lease
            || self.admission_digest != crate::digest(admission)?
            || self.worker != admission.worker
            || self.epoch != admission.epoch
            || self.report != admission.report
            || self.connection != admission.connection
            || self.grid != admission.context.audience_id
            || self.resources != admission.resources
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
record!(DispatchIntent, 32, {
    key: IdempotencyKey, lease: LeaseId, hold_digest: Digest, fence: u64,
    admission_digest: Digest, dispatch_deadline_ms: u64
}, |v: &DispatchIntent| {
    if v.fence == 0 || v.dispatch_deadline_ms == 0 { return Err(Error::Invalid); }
    Ok(())
});
impl DispatchIntent {
    pub fn bind(&self, hold: &Hold, admission: &Admission, now_ms: u64) -> Result<()> {
        crate::encode(self)?;
        hold.bind(admission)?;
        if self.key != hold.key
            || self.lease != hold.lease
            || self.hold_digest != crate::digest(hold)?
            || self.fence != hold.fence
            || self.admission_digest != hold.admission_digest
            || self.dispatch_deadline_ms != admission.dispatch_deadline_ms
            || self.dispatch_deadline_ms <= now_ms
            || hold.slot_state != SlotState::Held
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
record!(LeaseCorrelation, 33, {
    key: IdempotencyKey, lease: LeaseId, worker: WorkerId, epoch: EpochId,
    report: ReportId, connection: ConnectionId, grid: ServiceId, admission_digest: Digest, resources_digest: Digest, fence: u64
}, |v: &LeaseCorrelation| {
    if v.fence == 0 { return Err(Error::Invalid); }
    Ok(())
});
impl LeaseCorrelation {
    pub fn from_hold(hold: &Hold) -> Result<Self> {
        crate::encode(hold)?;
        Ok(Self {
            key: hold.key.clone(),
            lease: hold.lease,
            worker: hold.worker,
            epoch: hold.epoch,
            report: hold.report,
            connection: hold.connection,
            grid: hold.grid,
            admission_digest: hold.admission_digest,
            resources_digest: crate::digest(&hold.resources)?,
            fence: hold.fence,
        })
    }
}
record!(TerminalAck, 34, {
    correlation: LeaseCorrelation, terminal: TerminalState,
    evidence: EvidenceKind, evidence_digest: Digest, result: Option<Digest>
}, |v: &TerminalAck| {
    if v.evidence != EvidenceKind::OriginalProcessStopped ||
        matches!(v.terminal, TerminalState::Completed | TerminalState::Partial) != v.result.is_some() {
        return Err(Error::Binding);
    }
    Ok(())
});
record!(Reconciliation, 35, {
    correlation: LeaseCorrelation, recovery_binding_digest: Digest,
    recovery_commitment: Digest, evidence: EvidenceKind, evidence_digest: Digest
}, |v: &Reconciliation| {
    if v.evidence != EvidenceKind::RecoveredStopped { return Err(Error::Binding); }
    Ok(())
});
impl Reconciliation {
    pub fn bind(
        &self,
        recovery: &RecoveryBinding,
        hold: &Hold,
        policy: &DomainPolicy,
        now_ms: u64,
    ) -> Result<()> {
        crate::encode(self)?;
        recovery.bind(hold, policy, now_ms)?;
        if self.correlation != LeaseCorrelation::from_hold(hold)?
            || self.recovery_commitment != hold.recovery_commitment
            || self.recovery_binding_digest != crate::digest(recovery)?
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
record!(NoDispatchProof, 36, {
    correlation: LeaseCorrelation, intent_digest: Option<Digest>,
    evidence: EvidenceKind, evidence_digest: Digest
}, |v: &NoDispatchProof| {
    if v.evidence != EvidenceKind::NeverEnqueued { return Err(Error::Binding); }
    Ok(())
});
impl NoDispatchProof {
    /// Match the durable recorded intent (if any). Absence is not evidence:
    /// the verifier must prove that no enqueue could have escaped.
    pub fn bind(&self, hold: &Hold, intent: Option<&DispatchIntent>) -> Result<()> {
        crate::encode(self)?;
        if self.correlation != LeaseCorrelation::from_hold(hold)?
            || self.intent_digest != intent.map(crate::digest).transpose()?
            || intent.is_some_and(|i| {
                i.key != hold.key
                    || i.lease != hold.lease
                    || i.fence != hold.fence
                    || i.admission_digest != hold.admission_digest
            })
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
record!(SettlementReceipt, 37, {
    correlation: LeaseCorrelation, receipt: ReceiptId,
    proof_digest: Digest, evidence_digest: Digest, evidence: EvidenceKind, settled_ms: u64
}, |v: &SettlementReceipt| {
    if v.settled_ms == 0 { return Err(Error::Invalid); }
    Ok(())
});
/// An observation cannot settle a hold. In particular timeout, cancel, disconnect,
/// auth expiry, process restart, and absent ACK are never release evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseProof {
    Ack(TerminalAck),
    Recovery(Reconciliation),
    NeverDispatched(NoDispatchProof),
}
impl ReleaseProof {
    pub fn proof_digest(&self) -> Result<Digest> {
        match self {
            Self::Ack(p) => crate::digest(p),
            Self::Recovery(p) => crate::digest(p),
            Self::NeverDispatched(p) => crate::digest(p),
        }
    }
    pub fn evidence(&self) -> (EvidenceKind, Digest) {
        match self {
            Self::Ack(p) => (p.evidence, p.evidence_digest),
            Self::Recovery(p) => (p.evidence, p.evidence_digest),
            Self::NeverDispatched(p) => (p.evidence, p.evidence_digest),
        }
    }
    pub fn correlation(&self) -> &LeaseCorrelation {
        match self {
            Self::Ack(p) => &p.correlation,
            Self::Recovery(p) => &p.correlation,
            Self::NeverDispatched(p) => &p.correlation,
        }
    }
    pub fn matches_hold(&self, hold: &Hold) -> Result<()> {
        match self {
            Self::Ack(p) => {
                crate::encode(p)?;
            }
            Self::Recovery(p) => {
                crate::encode(p)?;
                if p.recovery_commitment != hold.recovery_commitment {
                    return Err(Error::Binding);
                }
            }
            Self::NeverDispatched(p) => {
                crate::encode(p)?;
            }
        }
        if *self.correlation() != LeaseCorrelation::from_hold(hold)? {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
impl SettlementReceipt {
    pub fn matches_proof(&self, proof: &ReleaseProof) -> Result<()> {
        self.validate()?;
        if &self.correlation != proof.correlation()
            || self.proof_digest != proof.proof_digest()?
            || (self.evidence, self.evidence_digest) != proof.evidence()
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
/// Only a newly committed admission can create a hold. Existing, conflict,
/// replay and denied outcomes convey no authority to dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionOutcome {
    Held(Hold),
    Existing,
    Conflict,
    CredentialReplay,
    Denied,
}

/// Runtime contract, not a storage implementation. All transitions must be
/// durable and atomic across journal, physical resource atoms, fences and receipt.
/// A returned error never authorizes release or dispatch.
pub trait DurableJournal {
    type Error;
    type VerifiedOwner;
    type VerifiedAdmission;
    type VerifiedRelease;
    /// Opaque, single-use, non-reconstructible authority to attempt enqueue.
    /// Never serialize or restore this permit after restart.
    type DispatchPermit;
    /// One linearization point: revalidate current owner/issuer/key/policy,
    /// revocation watermark, membership, report, deadlines and physical capacity;
    /// consume issuer+jti and stable key/digest, lease ID, tombstone and acquire
    /// all physical atoms/fences in one durable transaction. Derive replay key
    /// from the verified OwnerGrant bound to the admission, never caller input.
    /// No separate claim
    /// or hold API. Existing (including a renewed grant) never creates a hold.
    /// Valid but denied fresh admissions retain a non-dispatchable tombstone.
    fn admit(
        &mut self,
        task: &TaskRequest,
        owner: &Self::VerifiedOwner,
        admission: &Self::VerifiedAdmission,
    ) -> core::result::Result<AdmissionOutcome, Self::Error>;
    fn entry(
        &self,
        key: &IdempotencyKey,
        owner: &Self::VerifiedOwner,
    ) -> core::result::Result<Option<JournalEntry>, Self::Error>;
    /// Persist and flush the single dispatch intent before any I/O; revalidate
    /// all current authorization, membership, report, expiry and owned capacity
    /// after persistence. Existing intent/ambiguous result never issues a permit.
    /// The actual enqueue gate must revalidate again at its serialized boundary.
    fn record_intent(
        &mut self,
        hold: &Hold,
        intent: &DispatchIntent,
        admission: &Self::VerifiedAdmission,
    ) -> core::result::Result<Self::DispatchPermit, Self::Error>;
    /// Durable correlation; no second enqueue allowed after ambiguous result.
    fn mark_dispatched(
        &mut self,
        correlation: &LeaseCorrelation,
    ) -> core::result::Result<(), Self::Error>;
    /// Cancellation signals intent only; never release.
    fn cancel(&mut self, correlation: &LeaseCorrelation) -> core::result::Result<(), Self::Error>;
    fn quarantine(
        &mut self,
        correlation: &LeaseCorrelation,
    ) -> core::result::Result<(), Self::Error>;
    /// CAS against the live fence; persist receipt before freeing. Duplicate
    /// proof returns only the same receipt, never releases a newer fence.
    fn settle(
        &mut self,
        proof: &Self::VerifiedRelease,
    ) -> core::result::Result<SettlementReceipt, Self::Error>;
    fn receipt(
        &self,
        correlation: &LeaseCorrelation,
        proof: &Self::VerifiedRelease,
    ) -> core::result::Result<Option<SettlementReceipt>, Self::Error>;
}

/// Transport boundary for the one permit produced by the durable journal.
/// Implementors consume it once, revalidate the complete live binding (including
/// revocation) serialized with enqueue, and never retry or release on ambiguity.
/// A known no-enqueue needs positive proof; no implicit rollback.
pub trait DispatchGate {
    type Permit;
    type Error;
    fn enqueue_once(&mut self, permit: Self::Permit) -> core::result::Result<(), Self::Error>;
}

/// Local durable worker dedup record (not a new wire type). Its key/lease/digests
/// are derived from the verified assignment and existing Hold/LeaseCorrelation.
/// Index by stable task key and separately unique lease, never by process epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerInvocationKey {
    pub key: IdempotencyKey,
    pub lease: LeaseId,
    pub semantic_digest: Digest,
    pub admission_digest: Digest,
}
impl WorkerInvocationKey {
    pub fn from_hold(hold: &Hold) -> Result<Self> {
        hold.validate()?;
        Ok(Self {
            key: hold.key.clone(),
            lease: hold.lease,
            semantic_digest: hold.semantic_digest,
            admission_digest: hold.admission_digest,
        })
    }
}
pub enum InvocationOutcome<P> {
    New(P),
    Existing,
    Conflict,
}
/// Runtime contract only. Before any adapter invocation, persist and flush
/// the dedup claim across process restart. An existing key or lease never
/// produces another permit; a changed lease/digest/binding is a conflict.
/// Ambiguous execution remains unknown and fenced, not automatically replayed.
/// The adapter consumes the opaque permit once after live authorization/fence
/// revalidation at the invocation boundary; never reconstruct it after restart.
pub trait WorkerInvocationJournal {
    type VerifiedAssignment;
    type InvocationPermit;
    type Error;
    fn claim_invocation(
        &mut self,
        key: &WorkerInvocationKey,
        assignment: &Self::VerifiedAssignment,
    ) -> core::result::Result<InvocationOutcome<Self::InvocationPermit>, Self::Error>;
}

/// Verify authenticated original process/socket or positive durable recovery/no-enqueue evidence.
/// Correlation alone does not prove physical execution stopped.
pub trait ReleaseVerifier {
    type Verified;
    type Error;
    fn verify(
        &self,
        hold: &Hold,
        proof: &ReleaseProof,
    ) -> core::result::Result<Self::Verified, Self::Error>;
}
