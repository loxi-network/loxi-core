use crate::canon::{check, enumeration, nested, positive, record, Field, Reader, Result, Writer};
use crate::*;

enumeration!(TaskState{Accepted=1,Pending=2,Confirmed=3,DispatchIntent=4,Dispatched=5,CancelRequested=6,Unknown=7,Completed=8,Partial=9,Failed=10,Cancelled=11});
enumeration!(TerminalState{Completed=1,Partial=2,Failed=3,Cancelled=4});
enumeration!(EvidenceKind{NeverEnqueued=1,OriginalProcessStopped=2,RecoveredStopped=3,NeverEffected=4});
enumeration!(IdempotencyDecision{New=1,Existing=2,Conflict=3});
nested!(LeaseKey,{grid:ServiceId,authority_epoch:u64,lease:LeaseId},|v:&LeaseKey|positive(v.authority_epoch));
record!(JournalEntry,30,{key:IdempotencyKey,semantic_digest:Digest,state:TaskState,lease:Option<LeaseKey>,revision:u64},|v:&JournalEntry|{
    positive(v.revision)?;
    check(match v.state{
        TaskState::Accepted=>v.lease.is_none(),
        TaskState::Failed|TaskState::Cancelled=>true,
        _=>v.lease.is_some()
    })
});
impl JournalEntry {
    pub fn compare(&self, request: &TaskRequest) -> Result<IdempotencyDecision> {
        self.validate()?;
        check(self.key == request.key)?;
        Ok(if self.semantic_digest == request.semantic_digest()? {
            IdempotencyDecision::Existing
        } else {
            IdempotencyDecision::Conflict
        })
    }
}
record!(Hold,31,{key:IdempotencyKey,semantic_digest:Digest,grant:GrantId,profile:ProfileRef,lease:LeaseId,invocation:InvocationId,fence:u64,admission_digest:Digest,
    placement:Placement,resources:ResourceClaim,recovery_commitment:Digest},|v:&Hold|{
    positive(v.fence)?;
    check(v.profile.schema.domain==v.key.domain && v.recovery_commitment.0!=[0;32] && v.resources.host==v.placement.host &&
        v.resources.topology_digest==v.placement.topology_digest && digest(&v.resources)?==v.placement.claim_digest)
});
impl Hold {
    pub fn bind(&self, a: &Admission) -> Result<()> {
        self.validate()?;
        a.validate()?;
        check(
            self.key == a.key
                && self.semantic_digest == a.requirement_digest
                && self.grant == a.grant
                && self.profile == a.profile
                && self.lease == a.lease
                && self.invocation == a.invocation
                && self.fence == a.fence
                && self.admission_digest == digest(a)?
                && self.placement == a.placement
                && self.resources == a.resources,
        )
    }
}
record!(LeaseCorrelation,33,{key:IdempotencyKey,semantic_digest:Digest,grant:GrantId,profile:ProfileRef,lease:LeaseId,invocation:InvocationId,fence:u64,admission_digest:Digest,
    hold_digest:Digest,placement:Placement,resources_digest:Digest,recovery_commitment:Digest},|v:&LeaseCorrelation|{
    positive(v.fence)?;
    check(v.profile.schema.domain==v.key.domain && v.resources_digest==v.placement.claim_digest && v.recovery_commitment.0!=[0;32])
});
impl LeaseCorrelation {
    pub fn from_hold(h: &Hold) -> Result<Self> {
        h.validate()?;
        Ok(Self {
            key: h.key.clone(),
            semantic_digest: h.semantic_digest,
            grant: h.grant,
            profile: h.profile.clone(),
            lease: h.lease,
            invocation: h.invocation,
            fence: h.fence,
            admission_digest: h.admission_digest,
            hold_digest: digest(h)?,
            placement: h.placement.clone(),
            resources_digest: digest(&h.resources)?,
            recovery_commitment: h.recovery_commitment,
        })
    }
    pub fn lease_key(&self) -> LeaseKey {
        LeaseKey {
            grid: self.placement.grid,
            authority_epoch: self.placement.authority_epoch,
            lease: self.lease,
        }
    }
}
record!(ConfirmRequest,61,{correlation:LeaseCorrelation,expected_custody_rev:u64,deadline_ms:u64},|v:&ConfirmRequest|{
    positive(v.deadline_ms)?;positive(v.expected_custody_rev)?;
    check(v.expected_custody_rev==v.correlation.placement.expected_custody_rev)
});
impl ConfirmRequest {
    pub fn bind(&self, h: &Hold, a: &Admission) -> Result<()> {
        self.validate()?;
        h.bind(a)?;
        check(
            self.correlation == LeaseCorrelation::from_hold(h)?
                && self.expected_custody_rev == a.placement.expected_custody_rev
                && self.deadline_ms == a.dispatch_deadline_ms,
        )
    }
    pub fn live(&self, now: u64) -> Result<()> {
        self.validate()?;
        if now >= self.deadline_ms {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
enumeration!(ConfirmationOutcomeKind{Confirmed=1,NeverConfirmed=2});
record!(NodeConfirmation,62,{correlation:LeaseCorrelation,request_digest:Digest,previous_custody_rev:u64,committed_custody_rev:u64,outcome:ConfirmationOutcomeKind,
    committed_ms:u64,evidence_digest:Digest,recovery_fence_digest:Option<Digest>},|v:&NodeConfirmation|{
    positive(v.previous_custody_rev)?;positive(v.committed_ms)?;
    check(v.committed_custody_rev==v.previous_custody_rev.checked_add(1).ok_or(Error::Overflow)?
        && (v.outcome!=ConfirmationOutcomeKind::Confirmed || (v.recovery_fence_digest.is_none() && v.previous_custody_rev==v.correlation.placement.expected_custody_rev)))
});
/// Exact historical signed recovery request; authentication and the durable
/// no-effect barrier are mandatory outside Core. This is not a fresh confirmation.
pub struct RecoveryFenceEvidence<'a> {
    pub fence: &'a SignedControl,
    pub recovery: &'a SignedRecoveryBinding,
}
impl NodeConfirmation {
    pub fn bind(
        &self,
        request: &ConfirmRequest,
        h: &Hold,
        a: &Admission,
        recovery: Option<&RecoveryFenceEvidence<'_>>,
    ) -> Result<()> {
        self.validate()?;
        request.bind(h, a)?;
        check(
            self.correlation == request.correlation
                && self.request_digest == digest(request)?
                && self.committed_ms >= a.context.validity.issued_ms,
        )?;
        match (self.outcome, self.recovery_fence_digest, recovery) {
            (ConfirmationOutcomeKind::Confirmed, None, None) => check(
                self.previous_custody_rev == request.expected_custody_rev
                    && self.committed_ms < request.deadline_ms,
            ),
            (ConfirmationOutcomeKind::NeverConfirmed, None, None) => {
                check(self.committed_ms < request.deadline_ms)
            }
            (ConfirmationOutcomeKind::NeverConfirmed, Some(d), Some(e)) => {
                e.fence.validate()?;
                e.recovery.validate()?;
                let ControlBody::RecoveryFenceRequest(f) = &e.fence.message.body else {
                    return Err(Error::Binding);
                };
                f.bind_original(h, request, e.recovery)?;
                check(d == digest(f)?)?;
                e.fence
                    .message
                    .context
                    .validity
                    .live(self.committed_ms, 0)?;
                e.recovery.body.context.validity.live(self.committed_ms, 0)
            }
            _ => Err(Error::Binding),
        }
    }
}
/// Conservative agreed cap begins at the durable Node barrier, not intent.
pub fn execution_deadline(barrier_ms: u64, cap: Option<u64>) -> Result<Option<u64>> {
    positive(barrier_ms)?;
    cap.map(|m| {
        positive(m)?;
        barrier_ms.checked_add(m).ok_or(Error::Overflow)
    })
    .transpose()
}
record!(DispatchIntent,32,{correlation:LeaseCorrelation,confirmation_digest:Digest,confirmed_custody_rev:u64,dispatch_deadline_ms:u64,intent_ms:u64,max_execution_ms:Option<u64>},|v:&DispatchIntent|{
    positive(v.confirmed_custody_rev)?;positive(v.intent_ms)?;
    check(v.intent_ms<v.dispatch_deadline_ms&&v.max_execution_ms!=Some(0))
});
impl DispatchIntent {
    pub fn bind(
        &self,
        h: &Hold,
        a: &Admission,
        task: &TaskRequest,
        request: &ConfirmRequest,
        confirmation: &NodeConfirmation,
    ) -> Result<()> {
        self.validate()?;
        task.validate()?;
        confirmation.bind(request, h, a, None)?;
        task.requirement.start_window.live(self.intent_ms, 0)?;
        a.context.validity.live(self.intent_ms, 0)?;
        check(
            confirmation.outcome == ConfirmationOutcomeKind::Confirmed
                && self.correlation == request.correlation
                && self.confirmation_digest == digest(confirmation)?
                && self.confirmed_custody_rev == confirmation.committed_custody_rev
                && self.dispatch_deadline_ms == a.dispatch_deadline_ms
                && self.intent_ms >= confirmation.committed_ms
                && task.key == a.key
                && task.semantic_digest()? == a.requirement_digest
                && task.requirement.profile == a.profile
                && task.requirement.operation == a.operation
                && task.requirement.policy.duration == a.duration
                && task.requirement.policy.continuation == a.continuation
                && self.max_execution_ms == a.duration.max_execution_ms,
        )
    }
    /// Check the original owner credential at the original intent, not at a
    /// later recovery/data verification instant. No signature authentication.
    pub fn bind_grant(&self, admission: &Admission, grant: &SignedOwnerGrant) -> Result<()> {
        self.validate()?;
        admission.validate()?;
        grant.validate()?;
        let g = &grant.body;
        check(
            self.correlation.key == admission.key
                && self.correlation.admission_digest == digest(admission)?
                && self.correlation.grant == admission.grant
                && g.key == admission.key
                && g.grant == admission.grant
                && digest(g)? == admission.grant_digest
                && g.requirement_digest == admission.requirement_digest
                && g.context.issuer == admission.context.issuer
                && g.context.audience_id == admission.context.audience_id
                && self.dispatch_deadline_ms == admission.dispatch_deadline_ms
                && self.dispatch_deadline_ms <= g.context.validity.expires_ms,
        )?;
        g.context.validity.live(self.intent_ms, 0)
    }
    pub fn live_start(&self, now: u64) -> Result<()> {
        self.validate()?;
        check(now >= self.intent_ms && now < self.dispatch_deadline_ms)
    }
}
record!(StartCommand,63,{correlation:LeaseCorrelation,confirmation_digest:Digest,intent_digest:Digest,dispatch_deadline_ms:u64,max_execution_ms:Option<u64>},|v:&StartCommand|{positive(v.dispatch_deadline_ms)?;check(v.max_execution_ms!=Some(0))});
impl StartCommand {
    pub fn bind(
        &self,
        h: &Hold,
        a: &Admission,
        task: &TaskRequest,
        request: &ConfirmRequest,
        c: &NodeConfirmation,
        i: &DispatchIntent,
    ) -> Result<()> {
        self.validate()?;
        i.bind(h, a, task, request, c)?;
        check(
            self.correlation == i.correlation
                && self.confirmation_digest == i.confirmation_digest
                && self.intent_digest == digest(i)?
                && self.dispatch_deadline_ms == i.dispatch_deadline_ms
                && self.max_execution_ms == i.max_execution_ms,
        )
    }
    pub fn live_start(&self, now: u64) -> Result<()> {
        self.validate()?;
        check(now < self.dispatch_deadline_ms)
    }
}
/// Exact original signed messages; this checks history, not current authority.
pub struct StartRecords<'a> {
    pub hold: &'a Hold,
    pub admission: &'a Admission,
    pub task: &'a TaskRequest,
    pub confirm_request: &'a SignedControl,
    pub confirmation: &'a SignedControl,
    pub intent: &'a DispatchIntent,
    pub start_command: &'a SignedControl,
}
impl StartRecords<'_> {
    pub fn bind(&self) -> Result<()> {
        self.confirm_request.validate()?;
        self.confirmation.validate()?;
        self.start_command.validate()?;
        let ControlBody::ConfirmRequest(r) = &self.confirm_request.message.body else {
            return Err(Error::Binding);
        };
        let ControlBody::NodeConfirmation(c) = &self.confirmation.message.body else {
            return Err(Error::Binding);
        };
        let ControlBody::StartCommand(s) = &self.start_command.message.body else {
            return Err(Error::Binding);
        };
        s.bind(self.hold, self.admission, self.task, r, c, self.intent)?;
        self.confirm_request
            .message
            .context
            .validity
            .live(c.committed_ms, 0)?;
        let v = &self.start_command.message.context.validity;
        check(
            v.issued_ms >= self.intent.intent_ms
                && v.expires_ms <= self.intent.dispatch_deadline_ms
                && self.confirmation.message.context.validity.issued_ms <= self.intent.intent_ms,
        )
    }
}
record!(ExecutionBarrier,76,{correlation:LeaseCorrelation,confirmation_digest:Digest,intent_digest:Digest,start_command_digest:Digest,execution_policy_digest:Digest,barrier_ms:u64,runtime_deadline_ms:Option<u64>,barrier_custody_rev:u64,evidence_digest:Digest},|v:&ExecutionBarrier|{
    positive(v.barrier_ms)?;positive(v.barrier_custody_rev)?;check(v.evidence_digest.0!=[0;32]&&v.runtime_deadline_ms.is_none_or(|d|d>v.barrier_ms))
});
impl ExecutionBarrier {
    pub fn bind(&self, original: &StartRecords<'_>, now: u64) -> Result<()> {
        self.validate()?;
        original.bind()?;
        let i = original.intent;
        i.live_start(self.barrier_ms)?;
        original
            .start_command
            .message
            .context
            .validity
            .live(self.barrier_ms, 0)?;
        original
            .task
            .requirement
            .start_window
            .live(self.barrier_ms, 0)?;
        original
            .admission
            .context
            .validity
            .live(self.barrier_ms, 0)?;
        check(
            self.correlation == i.correlation
                && self.confirmation_digest == i.confirmation_digest
                && self.intent_digest == digest(i)?
                && self.start_command_digest == digest(original.start_command)?
                && self.execution_policy_digest == digest(&original.task.requirement.policy)?
                && self.barrier_ms <= now
                && self.barrier_custody_rev > i.confirmed_custody_rev
                && self.runtime_deadline_ms
                    == execution_deadline(self.barrier_ms, i.max_execution_ms)?,
        )
    }
    pub fn bind_signed<'a>(
        signed: &'a SignedControl,
        original: &StartRecords<'_>,
        now: u64,
    ) -> Result<&'a Self> {
        signed.validate()?;
        let ControlBody::ExecutionBarrier(b) = &signed.message.body else {
            return Err(Error::Binding);
        };
        check(signed.message.context.validity.issued_ms <= now)?;
        b.bind(original, now)?;
        Ok(b)
    }
}
record!(CancelCommand,64,{correlation:LeaseCorrelation,confirmation_digest:Option<Digest>,intent_digest:Option<Digest>,request:RequestId},|v:&CancelCommand|{
    check(v.intent_digest.is_none() || v.confirmation_digest.is_some())
});
impl CancelCommand {
    pub fn bind(
        &self,
        h: &Hold,
        c: Option<&NodeConfirmation>,
        i: Option<&DispatchIntent>,
    ) -> Result<()> {
        self.validate()?;
        let corr = LeaseCorrelation::from_hold(h)?;
        if let Some(c) = c {
            c.validate()?;
            check(c.correlation == corr && c.outcome == ConfirmationOutcomeKind::Confirmed)?
        }
        if let Some(i) = i {
            i.validate()?;
            check(
                i.correlation == corr
                    && Some(i.confirmation_digest) == c.map(digest).transpose()?,
            )?
        }
        check(
            self.correlation == corr
                && self.confirmation_digest == c.map(digest).transpose()?
                && self.intent_digest == i.map(digest).transpose()?,
        )
    }
}
record!(RecoveryFenceRequest,73,{correlation:LeaseCorrelation,confirm_request_digest:Digest,recovery_binding_digest:Digest},|_:&RecoveryFenceRequest|Ok(()));
impl RecoveryFenceRequest {
    fn bind_original(
        &self,
        h: &Hold,
        request: &ConfirmRequest,
        r: &SignedRecoveryBinding,
    ) -> Result<()> {
        self.validate()?;
        request.validate()?;
        r.validate()?;
        let corr = LeaseCorrelation::from_hold(h)?;
        check(
            self.correlation == corr
                && request.correlation == corr
                && self.confirm_request_digest == digest(request)?
                && self.recovery_binding_digest == digest(r)?
                && r.body.correlation == corr
                && r.body.confirmation_digest.is_none()
                && r.body.intent_digest.is_none()
                && r.body.start_evidence_digest.is_none()
                && r.body.proof_digest == h.recovery_commitment,
        )
    }
    pub fn bind(
        &self,
        h: &Hold,
        a: &Admission,
        request: &ConfirmRequest,
        r: &SignedRecoveryBinding,
        policy: &DomainPolicy,
        now: u64,
    ) -> Result<()> {
        request.bind(h, a)?;
        self.bind_original(h, request, r)?;
        r.body.bind(h, None, None, None, None, policy, now)
    }
}
record!(TerminalAck,34,{correlation:LeaseCorrelation,confirmation_digest:Digest,intent_digest:Digest,start_evidence_digest:Option<Digest>,terminal:TerminalState,evidence:EvidenceKind,
    evidence_digest:Digest,result:Option<Digest>,stopped_custody_rev:u64,stopped_ms:u64},|v:&TerminalAck|{
    positive(v.stopped_custody_rev)?;positive(v.stopped_ms)?;
    check(v.start_evidence_digest.is_some() && v.evidence==EvidenceKind::OriginalProcessStopped && matches!(v.terminal,TerminalState::Completed|TerminalState::Partial)==v.result.is_some())
});
record!(Reconciliation,35,{correlation:LeaseCorrelation,confirmation_digest:Digest,intent_digest:Option<Digest>,start_evidence_digest:Option<Digest>,recovery_binding_digest:Digest,recovery_commitment:Digest,
    evidence:EvidenceKind,evidence_digest:Digest,stopped_custody_rev:u64,stopped_ms:u64},|v:&Reconciliation|{
    positive(v.stopped_custody_rev)?;positive(v.stopped_ms)?;
    check(v.start_evidence_digest.is_some()&&v.intent_digest.is_some()&&v.evidence==EvidenceKind::RecoveredStopped && v.recovery_commitment==v.correlation.recovery_commitment)
});
record!(NoDispatchProof,36,{correlation:LeaseCorrelation,confirmation_digest:Option<Digest>,rejection_digest:Option<Digest>,intent_digest:Option<Digest>,start_evidence_digest:Option<Digest>,
    evidence:EvidenceKind,evidence_digest:Digest,stopped_custody_rev:u64,stopped_ms:u64},|v:&NoDispatchProof|{
    positive(v.stopped_custody_rev)?;positive(v.stopped_ms)?;
    check(match v.evidence {
        EvidenceKind::NeverEnqueued=>v.start_evidence_digest.is_none()&&v.confirmation_digest.is_some()!=v.rejection_digest.is_some()&&(v.confirmation_digest.is_some()||v.intent_digest.is_none()),
        EvidenceKind::NeverEffected=>v.start_evidence_digest.is_some()&&v.confirmation_digest.is_some()&&v.intent_digest.is_some()&&v.rejection_digest.is_none(),
        _=>false
    })
});
record!(SettlementReceipt,37,{correlation:LeaseCorrelation,confirmation_digest:Option<Digest>,intent_digest:Option<Digest>,start_evidence_digest:Option<Digest>,receipt:ReceiptId,proof_digest:Digest,
    evidence_digest:Digest,evidence:EvidenceKind,stopped_custody_rev:u64,settled_ms:u64},|v:&SettlementReceipt|{
    positive(v.stopped_custody_rev)?;positive(v.settled_ms)?;
    check(match v.evidence{
        EvidenceKind::OriginalProcessStopped|EvidenceKind::RecoveredStopped|EvidenceKind::NeverEffected=>v.confirmation_digest.is_some()&&v.intent_digest.is_some()&&v.start_evidence_digest.is_some(),
        EvidenceKind::NeverEnqueued=>v.start_evidence_digest.is_none()&&(v.confirmation_digest.is_some()||v.intent_digest.is_none())
    })
});
/// Original records supplied by the actual journal and authenticated by the
/// release verifier. Historical binding does not revive expired credentials.
pub struct ReleaseRecords<'a> {
    pub task: &'a TaskRequest,
    pub admission: &'a Admission,
    pub confirm_request: &'a SignedControl,
    pub confirmation: Option<&'a SignedControl>,
    pub intent: Option<&'a DispatchIntent>,
    pub start_command: Option<&'a SignedControl>,
    pub start_evidence: Option<&'a SignedControl>,
    pub recovery: Option<&'a SignedRecoveryBinding>,
    pub recovery_fence: Option<&'a SignedControl>,
}
/// A signed envelope of the exact expected role. No unsigned proof type or
/// absence of a record is authority to release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseProof {
    Ack(SignedControl),
    Recovery(SignedControl),
    NeverDispatched(SignedControl),
}
struct ProofFields<'a> {
    correlation: &'a LeaseCorrelation,
    confirmation: Option<Digest>,
    intent: Option<Digest>,
    start_evidence: Option<Digest>,
    evidence: EvidenceKind,
    evidence_digest: Digest,
    rev: u64,
    ms: u64,
}
impl ReleaseProof {
    pub fn signed(&self) -> &SignedControl {
        match self {
            Self::Ack(p) | Self::Recovery(p) | Self::NeverDispatched(p) => p,
        }
    }
    fn fields(&self) -> Result<ProofFields<'_>> {
        self.signed().validate()?;
        match (self, &self.signed().message.body) {
            (Self::Ack(_), ControlBody::TerminalAck(p)) => Ok(ProofFields {
                correlation: &p.correlation,
                confirmation: Some(p.confirmation_digest),
                intent: Some(p.intent_digest),
                start_evidence: p.start_evidence_digest,
                evidence: p.evidence,
                evidence_digest: p.evidence_digest,
                rev: p.stopped_custody_rev,
                ms: p.stopped_ms,
            }),
            (Self::Recovery(_), ControlBody::Reconciliation(p)) => Ok(ProofFields {
                correlation: &p.correlation,
                confirmation: Some(p.confirmation_digest),
                intent: p.intent_digest,
                start_evidence: p.start_evidence_digest,
                evidence: p.evidence,
                evidence_digest: p.evidence_digest,
                rev: p.stopped_custody_rev,
                ms: p.stopped_ms,
            }),
            (Self::NeverDispatched(_), ControlBody::NoDispatchProof(p)) => Ok(ProofFields {
                correlation: &p.correlation,
                confirmation: p.confirmation_digest,
                intent: p.intent_digest,
                start_evidence: p.start_evidence_digest,
                evidence: p.evidence,
                evidence_digest: p.evidence_digest,
                rev: p.stopped_custody_rev,
                ms: p.stopped_ms,
            }),
            _ => Err(Error::Binding),
        }
    }
    pub fn proof_digest(&self) -> Result<Digest> {
        self.fields()?;
        digest(self.signed())
    }
    pub fn correlation(&self) -> Result<&LeaseCorrelation> {
        Ok(self.fields()?.correlation)
    }
    pub fn evidence(&self) -> Result<(EvidenceKind, Digest)> {
        let f = self.fields()?;
        Ok((f.evidence, f.evidence_digest))
    }
    /// A recovery-assisted release must match the exact fresh signed binding.
    /// Absence of a barrier digest is not a wildcard for a known barrier.
    fn bind_recovery(
        &self,
        h: &Hold,
        f: &ProofFields<'_>,
        recovery: &SignedRecoveryBinding,
    ) -> Result<()> {
        recovery.validate()?;
        recovery
            .body
            .context
            .validity
            .live(self.signed().message.context.validity.issued_ms, 0)?;
        check(
            recovery.body.correlation == *f.correlation
                && recovery.body.confirmation_digest == f.confirmation
                && recovery.body.intent_digest == f.intent
                && recovery.body.start_evidence_digest == f.start_evidence
                && recovery.body.proof_digest == h.recovery_commitment,
        )
    }
    pub fn matches_hold(&self, h: &Hold, r: &ReleaseRecords<'_>) -> Result<()> {
        let f = self.fields()?;
        h.bind(r.admission)?;
        check(
            f.correlation == &LeaseCorrelation::from_hold(h)?
                && r.task.key == h.key
                && r.task.semantic_digest()? == h.semantic_digest,
        )?;
        r.confirm_request.validate()?;
        let ControlBody::ConfirmRequest(request) = &r.confirm_request.message.body else {
            return Err(Error::Binding);
        };
        request.bind(h, r.admission)?;
        let signed_confirmation = r.confirmation.ok_or(Error::Binding)?;
        signed_confirmation.validate()?;
        let ControlBody::NodeConfirmation(c) = &signed_confirmation.message.body else {
            return Err(Error::Binding);
        };
        let fence = match (r.recovery_fence, r.recovery, c.recovery_fence_digest) {
            (Some(f), Some(b), Some(_)) => Some(RecoveryFenceEvidence {
                fence: f,
                recovery: b,
            }),
            (None, _, None) => None,
            _ => return Err(Error::Binding),
        };
        c.bind(request, h, r.admission, fence.as_ref())?;
        check(r.confirm_request.message.context.validity.issued_ms <= c.committed_ms)?;
        if let Some(e) = &fence {
            check(
                e.fence.message.context.validity.issued_ms
                    >= r.confirm_request.message.context.validity.issued_ms,
            )?;
        }
        if c.recovery_fence_digest.is_none() {
            r.confirm_request
                .message
                .context
                .validity
                .live(c.committed_ms, 0)?
        }
        match (r.intent, r.start_command, r.start_evidence) {
            (Some(i), Some(s), b) => {
                let original = StartRecords {
                    hold: h,
                    admission: r.admission,
                    task: r.task,
                    confirm_request: r.confirm_request,
                    confirmation: signed_confirmation,
                    intent: i,
                    start_command: s,
                };
                original.bind()?;
                if let Some(signed) = b {
                    let barrier = ExecutionBarrier::bind_signed(
                        signed,
                        &original,
                        self.signed().message.context.validity.issued_ms,
                    )?;
                    check(f.ms >= barrier.barrier_ms && f.rev > barrier.barrier_custody_rev)?;
                }
            }
            (None, None, None) => {}
            _ => return Err(Error::Binding),
        }
        check(f.start_evidence == r.start_evidence.map(digest).transpose()?)?;
        check(
            f.intent == r.intent.map(digest).transpose()?
                && f.ms >= c.committed_ms
                && r.intent.is_none_or(|i| f.ms >= i.intent_ms),
        )?;
        match (&self.signed().message.body, c.outcome) {
            (ControlBody::TerminalAck(_), ConfirmationOutcomeKind::Confirmed) => check(
                r.intent.is_some()
                    && f.confirmation == Some(digest(c)?)
                    && f.rev > c.committed_custody_rev,
            ),
            (ControlBody::Reconciliation(p), ConfirmationOutcomeKind::Confirmed) => {
                let recovery = r.recovery.ok_or(Error::Binding)?;
                self.bind_recovery(h, &f, recovery)?;
                check(
                    f.confirmation == Some(digest(c)?)
                        && f.rev > c.committed_custody_rev
                        && p.recovery_binding_digest == digest(recovery)?
                        && p.recovery_commitment == h.recovery_commitment,
                )
            }
            (ControlBody::NoDispatchProof(p), ConfirmationOutcomeKind::Confirmed) => {
                if let Some(recovery) = r.recovery {
                    self.bind_recovery(h, &f, recovery)?;
                }
                check(
                    f.confirmation == Some(digest(c)?)
                        && p.rejection_digest.is_none()
                        && f.rev > c.committed_custody_rev,
                )
            }
            (ControlBody::NoDispatchProof(p), ConfirmationOutcomeKind::NeverConfirmed) => check(
                f.confirmation.is_none()
                    && p.rejection_digest == Some(digest(c)?)
                    && r.intent.is_none()
                    && f.rev >= c.committed_custody_rev,
            ),
            _ => Err(Error::Binding),
        }
    }
}
impl SettlementReceipt {
    pub fn matches_proof(&self, p: &ReleaseProof) -> Result<()> {
        self.validate()?;
        let f = p.fields()?;
        check(
            &self.correlation == f.correlation
                && self.confirmation_digest == f.confirmation
                && self.intent_digest == f.intent
                && self.start_evidence_digest == f.start_evidence
                && self.proof_digest == p.proof_digest()?
                && self.evidence == f.evidence
                && self.evidence_digest == f.evidence_digest
                && self.stopped_custody_rev == f.rev
                && self.settled_ms >= f.ms
                && self.settled_ms >= p.signed().message.context.validity.issued_ms,
        )
    }
}
/// Logical Grid outcomes. Only Pending creates a new logical charge; none
/// authorizes a physical effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionOutcome {
    Pending(Hold),
    Existing,
    Conflict,
    CredentialReplay,
    Denied,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationOutcome {
    Confirmed,
    Existing,
    NeverConfirmed,
    Conflict,
}
/// Actual Grid journal, not a physical store or implementation. Verified values
/// must bind exact bodies and current authority; commit before sending any effect.
pub trait DurableJournal {
    type Error;
    type VerifiedOwner;
    type VerifiedAdmission;
    type AuthenticatedPlacement;
    type VerifiedControl;
    type VerifiedRelease;
    type DispatchPermit;
    fn admit(
        &mut self,
        task: &TaskRequest,
        owner: &Self::VerifiedOwner,
        admission: &Self::VerifiedAdmission,
        placement: &Self::AuthenticatedPlacement,
    ) -> core::result::Result<AdmissionOutcome, Self::Error>;
    fn entry(
        &self,
        key: &IdempotencyKey,
        owner: &Self::VerifiedOwner,
    ) -> core::result::Result<Option<JournalEntry>, Self::Error>;
    /// Original role5 exact signed bytes durable before send; role6 only original pending record.
    fn record_confirmation(
        &mut self,
        hold: &Hold,
        request: &Self::VerifiedControl,
        confirmation: &Self::VerifiedControl,
    ) -> core::result::Result<ConfirmationOutcome, Self::Error>;
    /// Actual Confirmed + exact original start deadline and cap terms. Persist
    /// intent and exact signed role7 before issuing the single-use send permit.
    fn record_intent(
        &mut self,
        hold: &Hold,
        intent: &DispatchIntent,
        admission: &Self::VerifiedAdmission,
        confirmation: &Self::VerifiedControl,
        start: &Self::VerifiedControl,
    ) -> core::result::Result<Self::DispatchPermit, Self::Error>;
    /// Persist exact role14 wrapper under historical scope. This does not mark
    /// Running or prove a first effect, and never renews/reissues role7.
    fn record_barrier(
        &mut self,
        hold: &Hold,
        barrier: &Self::VerifiedControl,
    ) -> core::result::Result<(), Self::Error>;
    fn mark_dispatched(
        &mut self,
        correlation: &LeaseCorrelation,
    ) -> core::result::Result<(), Self::Error>;
    fn cancel(&mut self, correlation: &LeaseCorrelation) -> core::result::Result<(), Self::Error>;
    fn quarantine(
        &mut self,
        correlation: &LeaseCorrelation,
    ) -> core::result::Result<(), Self::Error>;
    /// Persist exact signed receipt with settlement before freeing G; duplicates only exact receipt.
    fn settle(
        &mut self,
        proof: &Self::VerifiedRelease,
    ) -> core::result::Result<SignedControl, Self::Error>;
    fn receipt(
        &self,
        correlation: &LeaseCorrelation,
        proof: &Self::VerifiedRelease,
    ) -> core::result::Result<Option<SignedControl>, Self::Error>;
}
pub trait DispatchGate {
    type Permit;
    type Error;
    /// Consume opaque single-use Grid send permit; live auth checked again.
    /// Send is not physical enqueue and ambiguity is never replay.
    fn send_once(&mut self, permit: Self::Permit) -> core::result::Result<(), Self::Error>;
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerInvocationKey {
    pub key: IdempotencyKey,
    pub lease: LeaseKey,
    pub invocation: InvocationId,
    pub host: HostId,
    pub fence: u64,
    pub semantic_digest: Digest,
    pub admission_digest: Digest,
    pub resources_digest: Digest,
    pub hold_digest: Digest,
}
impl WorkerInvocationKey {
    pub fn from_hold(h: &Hold) -> Result<Self> {
        let c = LeaseCorrelation::from_hold(h)?;
        Ok(Self {
            lease: c.lease_key(),
            key: c.key,
            invocation: c.invocation,
            host: c.placement.host,
            fence: c.fence,
            semantic_digest: c.semantic_digest,
            admission_digest: c.admission_digest,
            resources_digest: c.resources_digest,
            hold_digest: c.hold_digest,
        })
    }
}
pub enum InvocationOutcome<P> {
    /// Exact role14 durable before returning the opaque one-use permit.
    New {
        barrier: SignedControl,
        permit: P,
    },
    Existing,
    Conflict,
}
/// Only the actual Node authority implements this seam. G_original is signed
/// Grid evidence; the Node checks its own live N, not a second Grid journal.
/// No default or serializable permit; durable barrier before prepare/start.
pub trait NodeCustody {
    type Error;
    type VerifiedOwner;
    type VerifiedAdmission;
    type VerifiedControl;
    type VerifiedRecovery;
    type VerifiedRelease;
    type InvocationPermit;
    fn confirm(
        &mut self,
        hold: &Hold,
        request: &Self::VerifiedControl,
        owner: &Self::VerifiedOwner,
        admission: &Self::VerifiedAdmission,
        inputs: &BindingInputs<'_>,
        evidence: &PlacementEvidence<'_>,
    ) -> core::result::Result<SignedControl, Self::Error>;
    /// Fresh recovery role13 plus original role5 historical evidence; barrier
    /// before signing rejection. A lost positive ACK is not NeverConfirmed.
    fn fence_never_confirmed(
        &mut self,
        hold: &Hold,
        original_request: &Self::VerifiedControl,
        recovery: &Self::VerifiedRecovery,
        fence: &Self::VerifiedControl,
    ) -> core::result::Result<SignedControl, Self::Error>;
    fn claim_invocation(
        &mut self,
        key: &WorkerInvocationKey,
        hold: &Hold,
        confirmation: &Self::VerifiedControl,
        intent: &DispatchIntent,
        start: &Self::VerifiedControl,
        owner: &Self::VerifiedOwner,
        admission: &Self::VerifiedAdmission,
    ) -> core::result::Result<InvocationOutcome<Self::InvocationPermit>, Self::Error>;
    /// Status only under fresh recovery; return the original durable signed
    /// wrapper, not a re-sign or a new invocation permit. None is not no-effect proof.
    fn recover_barrier(
        &self,
        hold: &Hold,
        recovery: &Self::VerifiedRecovery,
    ) -> core::result::Result<Option<SignedControl>, Self::Error>;
    fn cancel(&mut self, command: &Self::VerifiedControl) -> core::result::Result<(), Self::Error>;
    fn quarantine(
        &mut self,
        correlation: &LeaseCorrelation,
    ) -> core::result::Result<(), Self::Error>;
    /// Positive stop/no-effect proof durable; retain N until exact settlement receipt.
    fn record_stop(
        &mut self,
        proof: &Self::VerifiedRelease,
    ) -> core::result::Result<(), Self::Error>;
    fn settle(
        &mut self,
        proof: &Self::VerifiedRelease,
        receipt: &Self::VerifiedControl,
    ) -> core::result::Result<(), Self::Error>;
}
pub trait InvocationGate {
    type Permit;
    type Error;
    /// Non-reconstructible Node-local permit consumed once under the live gate.
    /// Recheck start, actual policy/consent, UTC and monotonic cap after all
    /// callbacks/fsync at the edge of the first effect. For FirstEffectRead,
    /// mediate the exact fresh read ticket under this same gate. Persist
    /// acceptance separately from barrier, never reissue after uncertainty.
    fn invoke_once(&mut self, permit: Self::Permit) -> core::result::Result<(), Self::Error>;
}
pub trait ReleaseVerifier {
    type Verified;
    type Error;
    /// Verify actual original identity/cese or irrevocable no-effect barrier,
    /// scope/signatures/current authority and exact trusted journal evidence.
    fn verify(
        &self,
        hold: &Hold,
        proof: &ReleaseProof,
        records: &ReleaseRecords<'_>,
        now_ms: u64,
    ) -> core::result::Result<Self::Verified, Self::Error>;
}
