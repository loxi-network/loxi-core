use crate::canon::{
    check, enumeration, nested, nested_bytes, positive, record, Bounded, Field, Reader, Result,
    Writer,
};
use crate::*;

pub const MAX_PAYLOAD_BYTES: u64 = 1 << 34; // 16 GiB, reference only
pub const MAX_OWNER_GRANT_TTL_MS: u64 = 60_000;
pub const MAX_HEARTBEAT_TTL_MS: u64 = 60_000;

record!(PayloadRef, 14, {
    id: Digest, content: Digest, schema: QualifiedId, schema_digest: Digest, bytes: u64
}, |v: &PayloadRef| {
    if v.bytes > MAX_PAYLOAD_BYTES { return Err(Error::Limit); }
    Ok(())
});
enumeration!(RetryPolicy { Never = 1, ExplicitNewRequest = 2 });
enumeration!(PaymentPolicy { FreeOnly = 1, ExternallyAuthorized = 2 });
record!(FreshnessPolicy, 38, {
    report_ttl_ms: u64, heartbeat_ttl_ms: u64, issuance_skew_ms: u64
}, |v: &FreshnessPolicy| {
    if v.report_ttl_ms == 0 || v.report_ttl_ms > MAX_TTL_MS ||
        v.heartbeat_ttl_ms == 0 || v.heartbeat_ttl_ms > MAX_HEARTBEAT_TTL_MS ||
        v.issuance_skew_ms > MAX_SKEW_MS { return Err(Error::Invalid); }
    Ok(())
});
nested!(DurationTerms,{estimate_ms:Option<u64>,max_execution_ms:Option<u64>},|v:&DurationTerms|check(v.estimate_ms!=Some(0)&&v.max_execution_ms!=Some(0)));
enumeration!(ContinuationMode{OriginalProcessOnly=1,StopOnAuthorityLoss=2});
nested!(DurationAcceptance,{max_execution_ms:Option<u64>,allow_unbounded:bool,max_estimate_ms:Option<u64>,allow_unknown_estimate:bool},|v:&DurationAcceptance|check(v.max_execution_ms!=Some(0)&&v.max_estimate_ms!=Some(0)&&!(v.max_execution_ms.is_some()&&v.allow_unbounded)));
impl DurationAcceptance {
    pub fn permits(&self, terms: &DurationTerms) -> bool {
        nested_bytes(self).is_ok()
            && nested_bytes(terms).is_ok()
            && match terms.max_execution_ms {
                Some(x) => self.max_execution_ms.is_none_or(|m| x <= m),
                None => self.allow_unbounded,
            }
            && match terms.estimate_ms {
                Some(x) => self.max_estimate_ms.is_none_or(|m| x <= m),
                None => self.allow_unknown_estimate,
            }
    }
}
nested!(ExecutionAcceptance,{retry:RetryPolicy,payment:PaymentPolicy,duration:DurationAcceptance,continuation:List<ContinuationMode,2>},|v:&ExecutionAcceptance|v.continuation.ordered());
record!(ExecutionPolicy,15,{retry:RetryPolicy,payment:PaymentPolicy,duration:DurationTerms,continuation:ContinuationMode},|_:&ExecutionPolicy|Ok(()));
impl ExecutionAcceptance {
    pub fn permits(&self, requested: &ExecutionPolicy) -> bool {
        nested_bytes(self).is_ok()
            && requested.validate().is_ok()
            && self.duration.permits(&requested.duration)
            && self.continuation.0.contains(&requested.continuation)
            && (self.retry == RetryPolicy::ExplicitNewRequest
                || requested.retry == RetryPolicy::Never)
            && (self.payment == PaymentPolicy::ExternallyAuthorized
                || requested.payment == PaymentPolicy::FreeOnly)
    }
}
record!(Requirement, 16, {
    operation: QualifiedId, profile: ProfileRef,
    required: Bounded<QualifiedId, 64>,
    resources: ResourceBounds, inputs: Bounded<PayloadRef, 32>,
    parameters: Option<PayloadRef>, result_target: Option<DataTarget>, start_window: Validity, policy: ExecutionPolicy
}, |v: &Requirement| {
    v.required.ordered()?;
    if v.profile.schema.domain != v.operation.domain ||
        v.required.0.iter().any(|c| c.domain != v.operation.domain) ||
        v.inputs.0.iter().chain(v.parameters.iter()).any(|p| p.schema.domain != v.operation.domain) ||
        v.inputs.0.iter().enumerate().any(|(i,p)| v.inputs.0[..i].iter().any(|q| q.id == p.id)) ||
        v.parameters.as_ref().is_some_and(|p| v.inputs.0.iter().any(|q| q.id == p.id)) {
        return Err(Error::Binding);
    }
    check(v.result_target.as_ref().is_none_or(|t|t.access==DataAccess::PublishResult&&t.schema.domain==v.operation.domain))?;
    Ok(())
});
impl Requirement {
    /// Pure subset check; malformed arguments never match.
    pub fn capability_match(&self, capabilities: &List<QualifiedId, 64>) -> bool {
        self.validate().is_ok()
            && nested_bytes(capabilities).is_ok()
            && capabilities.ordered().is_ok()
            && capabilities
                .0
                .iter()
                .all(|c| c.domain == self.operation.domain)
            && self.required.0.iter().all(|c| capabilities.0.contains(c))
    }
}
record!(TaskRequest, 17, { key: IdempotencyKey, requirement: Requirement }, |v: &TaskRequest| {
    if v.key.domain != v.requirement.operation.domain { return Err(Error::Binding); }
    Ok(())
});
impl TaskRequest {
    /// Stable across credential renewal, report updates and new offers.
    /// The key is separate; this hashes only the immutable requirement.
    pub fn semantic_digest(&self) -> Result<Digest> {
        self.validate()?;
        crate::digest(&self.requirement)
    }
}
enumeration!(Audience { Grid = 1, DataPlane = 2, Worker = 3 });
enumeration!(Purpose { OwnerGrant = 1, Admission = 2, DataAccess = 3, Recovery = 4, StageWrite = 5, ResultPublication = 6 });
enumeration!(SignatureAlgorithm { Rs256 = 1, Ed25519 = 2 });
record!(CredentialContext, 21, {
    domain: Name, issuer: AuthorityId, key: KeyId, algorithm: SignatureAlgorithm,
    audience: Audience, audience_id: ServiceId, purpose: Purpose, policy_generation: u64, validity: Validity
}, |v: &CredentialContext| {
    if v.policy_generation == 0 { return Err(Error::Invalid); }
    Ok(())
});
impl CredentialContext {
    fn require(&self, domain: &Name, audience: Audience, purpose: Purpose) -> Result<()> {
        if &self.domain != domain || self.audience != audience || self.purpose != purpose {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
record!(KeyScope, 40, {
    issuer: AuthorityId, key: KeyId, algorithm: SignatureAlgorithm,
    audience: Audience, audience_id: ServiceId, purpose: Purpose
}, |_: &KeyScope| Ok(()));
impl KeyScope {
    fn matches(&self, v: &CredentialContext) -> bool {
        self.issuer == v.issuer
            && self.key == v.key
            && self.algorithm == v.algorithm
            && self.audience == v.audience
            && self.audience_id == v.audience_id
            && self.purpose == v.purpose
    }
    fn order_key(
        &self,
    ) -> (
        AuthorityId,
        KeyId,
        SignatureAlgorithm,
        Audience,
        ServiceId,
        Purpose,
    ) {
        (
            self.issuer,
            self.key,
            self.algorithm,
            self.audience,
            self.audience_id,
            self.purpose,
        )
    }
}
// Trusted operator configuration: never accept this object from a task or worker as authority.
record!(DomainPolicy, 41, {
    domain: Name, authority: AuthorityId, generation: u64,
    operations: Bounded<QualifiedId, 64>, profile_schemas: Bounded<QualifiedId, 64>, profiles: Bounded<Digest, 64>,
    capabilities: Bounded<QualifiedId, 64>, payload_schemas: Bounded<QualifiedId, 64>,
    keys: Bounded<KeyScope, 32>, execution: ExecutionAcceptance, freshness: FreshnessPolicy
}, |v: &DomainPolicy| {
    for ids in [&v.operations, &v.profile_schemas, &v.capabilities, &v.payload_schemas] {
        ids.ordered()?;
        if ids.0.iter().any(|id| id.domain != v.domain) { return Err(Error::Binding); }
    }
    v.profiles.ordered()?;
    if v.generation == 0 || v.operations.0.is_empty() ||
        v.profile_schemas.0.is_empty() || v.profiles.0.is_empty() || v.keys.0.is_empty() ||
        v.keys.0.windows(2).any(|w| w[0].order_key() >= w[1].order_key()) ||
        v.keys.0.iter().any(|key| matches!(key.purpose, Purpose::OwnerGrant | Purpose::Admission | Purpose::StageWrite | Purpose::ResultPublication) && key.issuer != v.authority) {
        return Err(Error::Binding);
    }
    Ok(())
});
impl DomainPolicy {
    pub fn permits_credential(&self, credential: &CredentialContext) -> Result<()> {
        self.validate()?;
        credential.validate()?;
        if self.domain != credential.domain
            || self.generation != credential.policy_generation
            || !self.keys.0.iter().any(|key| key.matches(credential))
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn permits_task(
        &self,
        request: &TaskRequest,
        profile: &ProfileIdentity,
        manifest: &Manifest,
    ) -> Result<()> {
        self.validate()?;
        request.validate()?;
        profile.bind_manifest(manifest)?;
        let req = &request.requirement;
        check(
            self.domain == request.key.domain
                && self.authority == request.key.owner.authority
                && self.execution.permits(&req.policy)
                && self.operations.0.contains(&req.operation)
                && req.operation == profile.operation
                && self.profile_schemas.0.contains(&profile.schema)
                && req.profile == profile.reference()?
                && self.profiles.0.contains(&req.profile.identity)
                && profile
                    .capabilities
                    .0
                    .iter()
                    .all(|c| self.capabilities.0.contains(c))
                && req.capability_match(&profile.capabilities)
                && req.resources.within(&profile.bounds)?
                && self.payload_schemas.0.contains(&manifest.output.schema),
        )?;
        if let Some(t) = &req.result_target {
            check(
                t.access == DataAccess::PublishResult
                    && t.schema == manifest.output.schema
                    && t.schema_digest == manifest.output.definition
                    && self.payload_schemas.0.contains(&t.schema),
            )?;
        }
        for payload in &req.inputs.0 {
            check(self.payload_schemas.0.contains(&payload.schema))?;
            let schema = manifest
                .inputs
                .0
                .iter()
                .find(|s| s.schema == payload.schema)
                .ok_or(Error::Binding)?;
            check(schema.permits(payload)?)?;
        }
        for schema in &manifest.inputs.0 {
            check(req.inputs.0.iter().any(|p| p.schema == schema.schema))?;
        }
        match (&req.parameters, &manifest.parameters) {
            (None, None) => {}
            (Some(p), Some(s)) => {
                check(self.payload_schemas.0.contains(&p.schema) && s.permits(p)?)?
            }
            _ => return Err(Error::Binding),
        }
        Ok(())
    }
}
record!(OwnerGrant, 22, {
    context: CredentialContext, grant: GrantId, key: IdempotencyKey,
    requirement_digest: Digest, session: Digest
}, |v: &OwnerGrant| {
    v.context.require(&v.key.domain, Audience::Grid, Purpose::OwnerGrant)?;
    if v.context.issuer != v.key.owner.authority ||
        v.context.validity.expires_ms.checked_sub(v.context.validity.issued_ms).ok_or(Error::Invalid)? > MAX_OWNER_GRANT_TTL_MS {
        return Err(Error::Binding);
    }
    Ok(())
});
/// Local replay-journal key, not a new wire field. OwnerGrant.grant is its jti.
/// Key rotation, domain, session and audience never reset the issuer's nonce space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GrantReplayKey {
    pub issuer: AuthorityId,
    pub jti: GrantId,
}
impl OwnerGrant {
    pub fn replay_key(&self) -> Result<GrantReplayKey> {
        self.validate()?;
        Ok(GrantReplayKey {
            issuer: self.context.issuer,
            jti: self.grant,
        })
    }
}
/// Detached signature; algorithm and signer context are part of the signed body.
/// No cryptography implementation, key discovery or trust decisions in Core.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(pub List<u8, 1024>);
impl Field for Signature {
    fn write(&self, w: &mut Writer) -> Result<()> {
        if self.0 .0.is_empty() {
            return Err(Error::Invalid);
        }
        self.0.write(w)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let v = Self(List::read(r)?);
        if v.0 .0.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
}
impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Signature([redacted])")
    }
}
impl Signature {
    pub(crate) fn shape(&self, algorithm: SignatureAlgorithm) -> Result<()> {
        let len = self.0 .0.len();
        match algorithm {
            SignatureAlgorithm::Ed25519 if len == 64 => Ok(()),
            SignatureAlgorithm::Rs256 if (256..=1024).contains(&len) => Ok(()),
            _ => Err(Error::Invalid),
        }
    }
}
record!(SignedOwnerGrant, 26, { body: OwnerGrant, signature: Signature }, |v: &SignedOwnerGrant| v.signature.shape(v.body.context.algorithm));
record!(SignedAdmission, 27, { body: Admission, signature: Signature }, |v: &SignedAdmission| v.signature.shape(v.body.context.algorithm));
record!(SignedDataTicket, 28, { body: DataTicket, signature: Signature }, |v: &SignedDataTicket| v.signature.shape(v.body.context.algorithm));
record!(SignedRecoveryBinding, 29, { body: RecoveryBinding, signature: Signature }, |v: &SignedRecoveryBinding| v.signature.shape(v.body.context.algorithm));

/// Local trusted configuration, not a wire extension or caller-supplied policy.
/// Mandatory per deployment; no implicit default or heartbeat substitution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationFreshness {
    pub max_staleness_ms: u64,
}
impl RevocationFreshness {
    /// confirmed_through_ms is the authenticated authority's completeness
    /// watermark for all relevant revocation/membership sources, not fetch time.
    /// This arithmetic cannot authenticate that watermark or prove non-revocation.
    pub fn deadline(&self, confirmed_through_ms: u64, now_ms: u64) -> Result<u64> {
        if self.max_staleness_ms == 0
            || self.max_staleness_ms > MAX_OWNER_GRANT_TTL_MS
            || confirmed_through_ms > now_ms
        {
            return Err(Error::Invalid);
        }
        let deadline = confirmed_through_ms
            .checked_add(self.max_staleness_ms)
            .ok_or(Error::Overflow)?;
        if now_ms >= deadline {
            return Err(Error::Invalid);
        }
        Ok(deadline)
    }
}

/// Implementors must verify exact canonical bytes, configured keys, issuer/domain/purpose,
/// live policy generation, authority scope, revocation and authenticated peer identity.
/// Returning Ok is a trust decision, never implied by decoding or by an announcement.
/// A verified value is only evidence at its verification instant; admission and
/// enqueue must revalidate live sources at their own serialized linearization points.
pub trait AuthorizationVerifier {
    type VerifiedOwner;
    type VerifiedAdmission;
    type VerifiedData;
    type VerifiedResult;
    type VerifiedRecovery;
    type Failure;
    fn owner(
        &self,
        grant: &SignedOwnerGrant,
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedOwner, Self::Failure>;
    fn admission(
        &self,
        admission: &SignedAdmission,
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedAdmission, Self::Failure>;
    fn data(
        &self,
        ticket: &SignedDataTicket,
        inputs: &DataTicketInputs<'_>,
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedData, Self::Failure>;
    fn result(
        &self,
        commit: &SignedResultCommit,
        inputs: &DataTicketInputs<'_>,
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedResult, Self::Failure>;
    fn recovery(
        &self,
        binding: &SignedRecoveryBinding,
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedRecovery, Self::Failure>;
}

nested!(Placement,{grid:ServiceId,authority_epoch:u64,host:HostId,worker:WorkerId,executor:ExecutorId,epoch:EpochId,report:ReportId,connection:ConnectionId,
    seq:u64,registry_rev:u64,inventory_digest:Digest,topology_digest:Digest,snapshot_digest:Digest,expected_custody_rev:u64,node_policy_rev:u64,
    node_policy_digest:Digest,announcement_digest:Digest,node_report_digest:Digest,observation_digest:Digest,descriptor_digest:Digest,manifest_digest:Digest,
    provision_digest:Digest,authorization_digest:Digest,grid_ledger_digest:Digest,claim_digest:Digest},|v:&Placement|{
    for x in [v.authority_epoch,v.seq,v.registry_rev,v.expected_custody_rev,v.node_policy_rev]{positive(x)?} Ok(())
});
record!(Offer,20,{profile:ProfileRef,operation:QualifiedId,duration:DurationTerms,continuation:ContinuationMode,capabilities:List<QualifiedId,64>,resources:ResourceBounds,placement:Placement,validity:Validity,policy_generation:u64},|v:&Offer|{
    v.capabilities.ordered()?;positive(v.policy_generation)?;
    check(v.operation.domain==v.profile.schema.domain && v.capabilities.0.iter().all(|c|c.domain==v.operation.domain) && !v.resources.axes.0.is_empty())
});
record!(Admission,23,{context:CredentialContext,key:IdempotencyKey,grant:GrantId,grant_digest:Digest,requirement_digest:Digest,profile:ProfileRef,operation:QualifiedId,duration:DurationTerms,continuation:ContinuationMode,
    capabilities:List<QualifiedId,64>,placement:Placement,resources:ResourceClaim,offer_digest:Digest,policy_digest:Digest,lease:LeaseId,invocation:InvocationId,
    fence:u64,dispatch_deadline_ms:u64},|v:&Admission|{
    v.context.require(&v.key.domain,Audience::Grid,Purpose::Admission)?;v.capabilities.ordered()?;positive(v.fence)?;
    check(v.context.issuer==v.key.owner.authority && v.profile.schema.domain==v.key.domain && v.operation.domain==v.key.domain
        && v.capabilities.0.iter().all(|c|c.domain==v.key.domain) && v.context.audience_id==v.placement.grid
        && v.dispatch_deadline_ms>v.context.validity.issued_ms && v.dispatch_deadline_ms<=v.context.validity.expires_ms
        && v.resources.host==v.placement.host && v.resources.topology_digest==v.placement.topology_digest && digest(&v.resources)?==v.placement.claim_digest)
});

/// Pure binding inputs; actual sources must be authenticated and checked at the serialized
/// gate. grid_charges is the original pre-admission G, not a remote journal read.
pub struct BindingInputs<'a> {
    pub request: &'a TaskRequest,
    pub grant: &'a OwnerGrant,
    pub profile: &'a ProfileIdentity,
    pub manifest: &'a Manifest,
    pub inventory: &'a ResourceInventory,
    pub challenge: &'a RegistrationChallenge,
    pub report: &'a NodeReport,
    pub announcement: &'a WorkerAnnouncement,
    pub snapshot: &'a NodeSnapshot,
    pub observation: &'a GridObservation,
    pub executor: &'a ExecutorDescriptor,
    pub provision: &'a ProvisionPlan,
    pub authorization: &'a ExecutionAuthorization,
    pub offer: &'a Offer,
    pub policy: &'a DomainPolicy,
    pub provider_policy: &'a ProviderPolicy,
    pub grid_charges: &'a ResourceLedgerView,
    pub owner_session: Digest,
    pub owner_expires_ms: u64,
    pub revocation_freshness: RevocationFreshness,
    pub confirmed_through_ms: Option<u64>,
}
impl BindingInputs<'_> {
    fn validate_shapes(&self) -> Result<()> {
        self.request.validate()?;
        self.grant.validate()?;
        self.profile.validate()?;
        self.manifest.validate()?;
        self.inventory.validate()?;
        self.challenge.validate()?;
        self.report.validate()?;
        self.announcement.validate()?;
        self.snapshot.validate()?;
        self.observation.validate()?;
        self.executor.validate()?;
        self.provision.validate()?;
        self.authorization.validate()?;
        self.offer.validate()?;
        self.policy.validate()?;
        self.provider_policy.validate()?;
        self.grid_charges.validate()
    }
}
/// Selection is also checked by data binding without re-admitting against a new ledger.
struct Selection<'a> {
    request: &'a TaskRequest,
    grant: &'a OwnerGrant,
    profile: &'a ProfileIdentity,
    manifest: &'a Manifest,
    executor: &'a ExecutorDescriptor,
    provision: &'a ProvisionPlan,
    authorization: &'a ExecutionAuthorization,
    offer: &'a Offer,
    policy: &'a DomainPolicy,
    provider_policy: &'a ProviderPolicy,
    owner_session: Digest,
}
impl Admission {
    fn bind_selection(&self, s: &Selection<'_>) -> Result<()> {
        self.validate()?;
        s.grant.validate()?;
        s.offer.validate()?;
        s.executor.validate()?;
        s.provision.validate()?;
        s.authorization.validate()?;
        s.policy.permits_task(s.request, s.profile, s.manifest)?;
        s.policy.permits_credential(&self.context)?;
        s.policy.permits_credential(&s.grant.context)?;
        let req = &s.request.requirement;
        let p = &self.placement;
        let a = s.authorization;
        let profile_ref = s.profile.reference()?;
        check(
            self.key == s.request.key
                && self.key == s.grant.key
                && self.grant == s.grant.grant
                && self.grant_digest == digest(s.grant)?
                && self.requirement_digest == s.request.semantic_digest()?
                && self.requirement_digest == s.grant.requirement_digest
                && self.context.issuer == s.grant.context.issuer
                && self.context.issuer == s.policy.authority
                && self.context.audience_id == s.grant.context.audience_id
                && s.grant.session == s.owner_session
                && self.profile == req.profile
                && self.profile == profile_ref
                && self.profile == s.offer.profile
                && self.profile == a.profile
                && self.profile == s.provision.profile
                && self.operation == req.operation
                && self.operation == s.profile.operation
                && self.operation == s.manifest.operation
                && self.operation == a.operation
                && self.operation == s.offer.operation
                && self.duration == req.policy.duration
                && self.duration == s.offer.duration
                && self.continuation == req.policy.continuation
                && self.continuation == s.offer.continuation
                && self.capabilities == s.profile.capabilities
                && self.capabilities == s.offer.capabilities
                && self.policy_digest == digest(s.policy)?
                && self.policy_digest == a.domain_policy_digest
                && s.offer.policy_generation == self.context.policy_generation
                && s.offer.placement == *p
                && self.offer_digest == digest(s.offer)?,
        )?;
        check(
            p.manifest_digest == digest(s.manifest)?
                && p.manifest_digest == s.profile.manifest_digest
                && p.manifest_digest == a.manifest_digest
                && p.descriptor_digest == digest(s.executor)?
                && p.provision_digest == digest(s.provision)?
                && p.authorization_digest == digest(a)?
                && p.host == s.executor.host
                && p.executor == s.executor.executor
                && p.node_policy_digest == s.executor.policy_digest
                && p.host == a.host
                && p.worker == a.worker
                && p.grid == a.grid
                && p.authority_epoch == a.authority_epoch
                && p.executor == a.executor
                && p.descriptor_digest == a.descriptor_digest
                && p.provision_digest == a.provision_digest
                && p.inventory_digest == a.inventory_digest
                && p.topology_digest == a.topology_digest
                && p.registry_rev == a.registry_rev
                && p.node_policy_rev == a.node_policy_rev
                && p.node_policy_digest == a.node_policy_digest,
        )?;
        s.provision.bind(s.manifest, s.profile, s.executor)?;
        a.binds_claim(&self.resources)?;
        s.executor.bind_profile_shape(s.profile)?;
        let rule = s
            .provider_policy
            .bind(self, s.request, s.profile, s.manifest, s.executor, a)?;
        let guarantees = effective_guarantees(s.profile, rule, a, &req.policy.duration)?;
        s.executor
            .bind_guarantees_shape(&guarantees, self.dispatch_deadline_ms)?;
        check(
            self.dispatch_deadline_ms
                <= [
                    s.grant.context.validity.expires_ms,
                    req.start_window.expires_ms,
                    s.offer.validity.expires_ms,
                    s.executor.validity.expires_ms,
                    s.provision.validity.expires_ms,
                    a.validity.expires_ms,
                ]
                .into_iter()
                .min()
                .ok_or(Error::Binding)?,
        )?;
        check(
            s.offer.resources.within(&req.resources)?
                && a.bounds.within(&s.profile.bounds)?
                && req.resources.satisfied_by(&self.resources)?
                && s.profile.bounds.satisfied_by(&self.resources)?
                && s.offer.resources.satisfied_by(&self.resources)?
                && a.bounds.satisfied_by(&self.resources)?
                && self.resources.amounts().all(|x| {
                    s.executor
                        .limits
                        .axes
                        .0
                        .iter()
                        .any(|b| b.kind == x.kind && x.amount >= b.min && x.amount <= b.max)
                }),
        )
    }
    /// Structural correlation and arithmetic only, never an authority/permit.
    pub fn bind(&self, b: &BindingInputs<'_>, now: u64) -> Result<()> {
        self.validate()?;
        b.validate_shapes()?;
        let s = Selection {
            request: b.request,
            grant: b.grant,
            profile: b.profile,
            manifest: b.manifest,
            executor: b.executor,
            provision: b.provision,
            authorization: b.authorization,
            offer: b.offer,
            policy: b.policy,
            provider_policy: b.provider_policy,
            owner_session: b.owner_session,
        };
        self.bind_selection(&s)?;
        b.observation.bind(
            b.report,
            b.challenge,
            b.announcement,
            b.inventory,
            b.snapshot,
        )?;
        b.grid_charges.bind(&b.inventory.topology)?;
        let p = &self.placement;
        let o = b.observation;
        let n = b.snapshot;
        let e = b.executor;
        check(
            p.host == o.host
                && p.worker == o.worker
                && p.grid == o.grid
                && p.authority_epoch == o.authority_epoch
                && p.epoch == o.epoch
                && p.report == o.report
                && p.connection == o.connection
                && p.seq == o.seq
                && p.registry_rev == o.registry_rev
                && p.inventory_digest == digest(b.inventory)?
                && p.topology_digest == digest(&b.inventory.topology)?
                && p.snapshot_digest == digest(n)?
                && p.expected_custody_rev == n.custody_rev
                && p.node_policy_rev == n.node_policy_rev
                && p.node_policy_digest == n.node_policy_digest
                && p.announcement_digest == digest(b.announcement)?
                && p.node_report_digest == digest(b.report)?
                && p.observation_digest == digest(o)?
                && b.announcement.executors.0.iter().any(|x| {
                    x.executor == e.executor && x.descriptor_digest == p.descriptor_digest
                })
                && p.grid_ledger_digest == digest(b.grid_charges)?,
        )?;
        b.inventory.bind_claim(&self.resources)?;
        let d = self.dispatch_deadline_ms;
        let f = &b.policy.freshness;
        for v in [
            &self.context.validity,
            &b.grant.context.validity,
            &b.offer.validity,
        ] {
            v.live(now, f.issuance_skew_ms)?
        }
        for v in [
            &b.request.requirement.start_window,
            &b.inventory.validity,
            &e.validity,
            &b.provision.validity,
            &b.authorization.validity,
        ] {
            v.live(now, 0)?
        }
        n.live(now)?;
        o.live(now, f.report_ttl_ms, f.heartbeat_ttl_ms)?;
        let rule =
            b.provider_policy
                .bind(self, b.request, b.profile, b.manifest, e, b.authorization)?;
        e.bind_guarantees(
            &effective_guarantees(
                b.profile,
                rule,
                b.authorization,
                &b.request.requirement.policy.duration,
            )?,
            now,
            d,
        )?;
        let rev = b
            .revocation_freshness
            .deadline(b.confirmed_through_ms.ok_or(Error::Binding)?, now)?;
        let rd = o
            .reported_ms
            .checked_add(f.report_ttl_ms)
            .ok_or(Error::Overflow)?;
        let hd = o
            .heartbeat_ms
            .checked_add(f.heartbeat_ttl_ms)
            .ok_or(Error::Overflow)?;
        check(
            d > now
                && d <= [
                    self.context.validity.expires_ms,
                    b.grant.context.validity.expires_ms,
                    b.offer.validity.expires_ms,
                    b.request.requirement.start_window.expires_ms,
                    b.inventory.validity.expires_ms,
                    e.validity.expires_ms,
                    b.provision.validity.expires_ms,
                    b.authorization.validity.expires_ms,
                    n.expires_ms,
                    o.authenticated_until_ms,
                    o.revocation_until_ms,
                    rd,
                    hd,
                    b.owner_expires_ms,
                    rev,
                ]
                .into_iter()
                .min()
                .ok_or(Error::Binding)?
                && o.eligibility == Eligibility::Eligible,
        )?;
        for ledger in [b.grid_charges, &n.charges] {
            check(ledger.charges.0.iter().all(|r| {
                r.grid == p.grid
                    && r.authority_epoch == p.authority_epoch
                    && r.lease != self.lease
                    && r.invocation != self.invocation
                    && r.fence != self.fence
            }))?;
        }
        check(
            n.states
                .0
                .iter()
                .all(|s| !matches!(s.state, ChargeState::Unknown | ChargeState::Quarantined)),
        )?;
        let union = merge_charges(b.grid_charges, &n.charges)?;
        check(
            can_charge(&b.inventory.topology, &n.budget, &union, &self.resources)?
                == ChargeDecision::Fits,
        )
    }
}
enumeration!(DataAccess { Read=1, StageWrite=2, PublishResult=3 });
enumeration!(DataPhase { PreBarrierRead=1, FirstEffectRead=2, Active=3 });
record!(DataTarget,74,{service:ServiceId,access:DataAccess,schema:QualifiedId,schema_digest:Digest,scope_descriptor:Digest},|_:&DataTarget|Ok(()));
record!(DataTicket,24,{context:CredentialContext,ticket:TicketId,correlation:LeaseCorrelation,confirmation_digest:Digest,intent_digest:Digest,
    start_evidence_digest:Option<Digest>,phase:DataPhase,max_execution_ms:Option<u64>,access:DataAccess,target:Digest,limit_bytes:u64,payload:PayloadRef},|v:&DataTicket|{
    let purpose=match v.access{DataAccess::Read=>Purpose::DataAccess,DataAccess::StageWrite=>Purpose::StageWrite,DataAccess::PublishResult=>return Err(Error::Binding)};
    v.context.require(&v.correlation.key.domain,Audience::DataPlane,purpose)?;
    check(v.max_execution_ms!=Some(0)&&match v.phase{
        DataPhase::PreBarrierRead=>v.start_evidence_digest.is_none()&&v.access==DataAccess::Read,
        DataPhase::FirstEffectRead=>v.start_evidence_digest.is_some()&&v.access==DataAccess::Read,
        DataPhase::Active=>v.start_evidence_digest.is_some(),
    })?;
    check(v.payload.schema.domain==v.correlation.key.domain && v.limit_bytes>0 && v.limit_bytes<=MAX_PAYLOAD_BYTES
        && v.payload.bytes<=v.limit_bytes && (v.access!=DataAccess::StageWrite || v.context.issuer==v.correlation.key.owner.authority))
});
/// Original signed preimages and current scope. Temporal inputs are trusted
/// verifier observations, never proof of authority or physical effect by themselves.
pub struct DataTicketInputs<'a> {
    pub admission: &'a SignedAdmission,
    pub request: &'a TaskRequest,
    pub grant: &'a SignedOwnerGrant,
    pub profile: &'a ProfileIdentity,
    pub manifest: &'a Manifest,
    pub hold: &'a Hold,
    pub confirm_request: &'a SignedControl,
    pub confirmation: &'a SignedControl,
    pub intent: &'a DispatchIntent,
    pub start_command: &'a SignedControl,
    pub barrier: Option<&'a SignedControl>,
    pub phase: DataPhase,
    pub first_effect_accepted_ms: Option<u64>,
    pub policy: &'a DomainPolicy,
    pub provider_policy: &'a ProviderPolicy,
    pub current_policy: &'a DomainPolicy,
    pub current_scope_horizon_ms: u64,
    pub expected_data_service: ServiceId,
    pub target_descriptor: &'a DataTarget,
    pub executor: &'a ExecutorDescriptor,
    pub authorization: &'a ExecutionAuthorization,
    pub provision: &'a ProvisionPlan,
    pub offer: &'a Offer,
    pub owner_session: Digest,
    pub owner_expires_ms: u64,
    pub revocation_freshness: RevocationFreshness,
    pub confirmed_through_ms: Option<u64>,
}
impl DataTicketInputs<'_> {
    fn original(&self) -> StartRecords<'_> {
        StartRecords {
            hold: self.hold,
            admission: &self.admission.body,
            task: self.request,
            confirm_request: self.confirm_request,
            confirmation: self.confirmation,
            intent: self.intent,
            start_command: self.start_command,
        }
    }
    fn bind_scope(&self, context: &CredentialContext, now: u64) -> Result<()> {
        self.admission.validate()?;
        self.grant.validate()?;
        let a = &self.admission.body;
        let g = &self.grant.body;
        a.bind_selection(&Selection {
            request: self.request,
            grant: g,
            profile: self.profile,
            manifest: self.manifest,
            executor: self.executor,
            provision: self.provision,
            authorization: self.authorization,
            offer: self.offer,
            policy: self.policy,
            provider_policy: self.provider_policy,
            owner_session: self.owner_session,
        })?;
        let original = self.original();
        original.bind()?;
        self.intent.bind_grant(a, self.grant)?;
        let historical = self.intent.intent_ms;
        for v in [
            &a.context.validity,
            &g.context.validity,
            &self.request.requirement.start_window,
            &self.offer.validity,
            &self.authorization.validity,
            &self.provision.validity,
        ] {
            v.live(historical, 0)?;
        }
        check(a.dispatch_deadline_ms <= self.owner_expires_ms)?;
        let rule = self.provider_policy.bind(
            a,
            self.request,
            self.profile,
            self.manifest,
            self.executor,
            self.authorization,
        )?;
        self.executor.bind_guarantees(
            &effective_guarantees(self.profile, rule, self.authorization, &a.duration)?,
            historical,
            a.dispatch_deadline_ms,
        )?;
        self.current_policy.permits_credential(context)?;
        self.target_descriptor.validate()?;
        check(
            self.current_policy.authority == self.policy.authority
                && self.current_policy.domain == self.policy.domain
                && self
                    .current_policy
                    .payload_schemas
                    .0
                    .contains(&self.target_descriptor.schema)
                && context.audience_id == self.expected_data_service
                && self.target_descriptor.service == self.expected_data_service,
        )?;
        context.validity.live(now, 0)?;
        let rev = self
            .revocation_freshness
            .deadline(self.confirmed_through_ms.ok_or(Error::Binding)?, now)?;
        let mut end = self.current_scope_horizon_ms.min(rev);
        let barrier = self
            .barrier
            .map(|s| ExecutionBarrier::bind_signed(s, &original, now))
            .transpose()?;
        match (self.phase, barrier, self.first_effect_accepted_ms) {
            (DataPhase::PreBarrierRead, None, None) => {
                self.intent.live_start(now)?;
                self.start_command.message.context.validity.live(now, 0)?;
                end = end
                    .min(a.dispatch_deadline_ms)
                    .min(self.start_command.message.context.validity.expires_ms);
                check(context.validity.issued_ms >= historical)?;
            }
            (DataPhase::FirstEffectRead, Some(b), None) => {
                self.intent.live_start(now)?;
                self.start_command.message.context.validity.live(now, 0)?;
                end = end
                    .min(a.dispatch_deadline_ms)
                    .min(self.start_command.message.context.validity.expires_ms);
                if let Some(d) = b.runtime_deadline_ms {
                    end = end.min(d);
                }
                check(context.validity.issued_ms >= b.barrier_ms)?;
            }
            (DataPhase::Active, Some(b), Some(accepted)) => {
                check(
                    accepted >= b.barrier_ms
                        && self
                            .barrier
                            .is_some_and(|s| accepted >= s.message.context.validity.issued_ms)
                        && accepted < a.dispatch_deadline_ms
                        && accepted < self.start_command.message.context.validity.expires_ms
                        && accepted <= context.validity.issued_ms
                        && accepted <= now,
                )?;
                if let Some(d) = b.runtime_deadline_ms {
                    check(accepted < d)?;
                    end = end.min(d);
                }
            }
            _ => return Err(Error::Binding),
        }
        check(now < end && context.validity.expires_ms <= end)
    }
}
impl DataTicket {
    /// Structural checks only. Verifier and serialized Node/data gate must prove
    /// phase, actual consent, exact scope, quota, replay and physical effect.
    pub fn bind(&self, b: &DataTicketInputs<'_>, now: u64) -> Result<()> {
        self.validate()?;
        b.bind_scope(&self.context, now)?;
        let a = &b.admission.body;
        check(
            self.correlation == LeaseCorrelation::from_hold(b.hold)?
                && self.confirmation_digest == b.intent.confirmation_digest
                && self.intent_digest == digest(b.intent)?
                && self.start_evidence_digest == b.barrier.map(digest).transpose()?
                && self.phase == b.phase
                && self.max_execution_ms == a.duration.max_execution_ms
                && self.target == digest(b.target_descriptor)?
                && self.access == b.target_descriptor.access
                && self.payload.schema == b.target_descriptor.schema
                && self.payload.schema_digest == b.target_descriptor.schema_digest
                && b.policy.payload_schemas.0.contains(&self.payload.schema),
        )?;
        let kind = match self.access {
            DataAccess::Read => PermissionKind::DataRead,
            DataAccess::StageWrite => PermissionKind::DataStage,
            DataAccess::PublishResult => return Err(Error::Binding),
        };
        let p = b
            .manifest
            .permissions
            .0
            .iter()
            .find(|p| p.kind == kind && p.target == self.target)
            .ok_or(Error::Binding)?;
        check(
            p.limit == self.limit_bytes
                && b.profile.permissions.0.contains(p)
                && b.executor
                    .permissions
                    .0
                    .iter()
                    .any(|e| e.kind == kind && e.target == self.target && e.limit >= p.limit),
        )?;
        match self.access {
            DataAccess::Read => {
                check(
                    b.request.requirement.inputs.0.contains(&self.payload)
                        || b.request.requirement.parameters.as_ref() == Some(&self.payload),
                )?;
                let schema = b
                    .manifest
                    .inputs
                    .0
                    .iter()
                    .chain(b.manifest.parameters.iter())
                    .find(|s| {
                        s.schema == self.payload.schema
                            && s.definition == self.payload.schema_digest
                    })
                    .ok_or(Error::Binding)?;
                check(schema.permits(&self.payload)?)
            }
            DataAccess::StageWrite => check(
                self.context.issuer == b.current_policy.authority
                    && b.manifest.output.permits(&self.payload)?,
            ),
            DataAccess::PublishResult => Err(Error::Binding),
        }
    }
}
record!(ResultCommit,77,{context:CredentialContext,commit:TicketId,correlation:LeaseCorrelation,confirmation_digest:Digest,intent_digest:Digest,start_evidence_digest:Digest,target:Digest,payload:PayloadRef,staged_digest:Digest},|v:&ResultCommit|{
    v.context.require(&v.correlation.key.domain,Audience::DataPlane,Purpose::ResultPublication)?;
    check(v.context.issuer==v.correlation.key.owner.authority&&v.payload.schema.domain==v.correlation.key.domain&&v.staged_digest.0!=[0;32])
});
record!(SignedResultCommit,78,{body:ResultCommit,signature:Signature},|v:&SignedResultCommit|v.signature.shape(v.body.context.algorithm));
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DataReplayKey {
    pub issuer: AuthorityId,
    pub ticket: TicketId,
}
impl DataTicket {
    pub fn replay_key(&self) -> Result<DataReplayKey> {
        self.validate()?;
        Ok(DataReplayKey {
            issuer: self.context.issuer,
            ticket: self.ticket,
        })
    }
}
impl ResultCommit {
    pub fn replay_key(&self) -> Result<DataReplayKey> {
        self.validate()?;
        Ok(DataReplayKey {
            issuer: self.context.issuer,
            ticket: self.commit,
        })
    }
    pub fn bind(&self, b: &DataTicketInputs<'_>, now: u64) -> Result<()> {
        self.validate()?;
        b.bind_scope(&self.context, now)?;
        let target = b
            .request
            .requirement
            .result_target
            .as_ref()
            .ok_or(Error::Binding)?;
        check(
            b.phase == DataPhase::Active
                && target == b.target_descriptor
                && target.access == DataAccess::PublishResult
                && self.target == digest(target)?
                && self.correlation == LeaseCorrelation::from_hold(b.hold)?
                && self.confirmation_digest == b.intent.confirmation_digest
                && self.intent_digest == digest(b.intent)?
                && Some(self.start_evidence_digest) == b.barrier.map(digest).transpose()?
                && self.payload.schema == target.schema
                && self.payload.schema_digest == target.schema_digest
                && self.context.issuer == b.current_policy.authority
                && b.manifest.output.permits(&self.payload)?,
        )
    }
}
/// Privileged verifier authenticates exact historical/current scopes, revocation
/// sources, phase/custody and delegated consent; returns private evidence only.
/// Never infer non-revocation or first effect from DTOs. Revalidate at each gate.
/// Non-wire exact effect credential. A verifier must bind the entire signed
/// request, not just its context; consumers must not interchange evidence.
pub enum InvocationCredential<'a> {
    Data(&'a SignedDataTicket),
    Result(&'a SignedResultCommit),
}
pub trait CurrentInvocationAuthority {
    type Verified;
    type Failure;
    fn verify(
        &self,
        inputs: &DataTicketInputs<'_>,
        credential: InvocationCredential<'_>,
        now_ms: u64,
    ) -> core::result::Result<Self::Verified, Self::Failure>;
}
record!(RecoveryBinding,25,{context:CredentialContext,correlation:LeaseCorrelation,confirmation_digest:Option<Digest>,intent_digest:Option<Digest>,start_evidence_digest:Option<Digest>,proof_digest:Digest},|v:&RecoveryBinding|{
    v.context.require(&v.correlation.key.domain,Audience::Grid,Purpose::Recovery)?;
    check(v.context.audience_id==v.correlation.placement.grid && (v.intent_digest.is_none()||v.confirmation_digest.is_some())&&(v.start_evidence_digest.is_none()||v.intent_digest.is_some()))
});
impl RecoveryBinding {
    pub fn bind(
        &self,
        hold: &Hold,
        confirmation: Option<&NodeConfirmation>,
        intent: Option<&DispatchIntent>,
        barrier: Option<&SignedControl>,
        original: Option<&StartRecords<'_>>,
        policy: &DomainPolicy,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        hold.validate()?;
        self.context.validity.live(now, 0)?;
        policy.permits_credential(&self.context)?;
        let corr = LeaseCorrelation::from_hold(hold)?;
        if let Some(c) = confirmation {
            c.validate()?;
            check(c.correlation == corr && c.outcome == ConfirmationOutcomeKind::Confirmed)?
        }
        if let Some(i) = intent {
            i.validate()?;
            check(
                i.correlation == corr
                    && Some(i.confirmation_digest) == confirmation.map(digest).transpose()?,
            )?
        }
        match (intent, original) {
            (Some(i), Some(r)) => {
                r.bind()?;
                check(
                    r.hold == hold
                        && r.intent == i
                        && matches!(&r.confirmation.message.body,ControlBody::NodeConfirmation(c) if Some(c)==confirmation),
                )?;
                if let Some(s) = barrier {
                    ExecutionBarrier::bind_signed(s, r, now)?;
                }
            }
            (None, None) => check(barrier.is_none())?,
            _ => return Err(Error::Binding),
        }
        check(
            self.correlation == corr
                && self.start_evidence_digest == barrier.map(digest).transpose()?
                && self.confirmation_digest == confirmation.map(digest).transpose()?
                && self.intent_digest == intent.map(digest).transpose()?
                && self.proof_digest == hold.recovery_commitment,
        )
    }
}
/// Evidence must contain the exact signed messages corresponding to BindingInputs.
pub struct PlacementEvidence<'a> {
    pub challenge: &'a SignedControl,
    pub report: &'a SignedControl,
    pub authorization: &'a SignedControl,
    pub observation: &'a SignedControl,
}
impl PlacementEvidence<'_> {
    pub fn bind(&self, b: &BindingInputs<'_>) -> Result<()> {
        self.challenge.validate()?;
        self.report.validate()?;
        self.authorization.validate()?;
        self.observation.validate()?;
        check(
            matches!(&self.challenge.message.body,ControlBody::RegistrationChallenge(x) if x==b.challenge)
                && matches!(&self.report.message.body,ControlBody::NodeReport(x) if x==b.report)
                && matches!(&self.authorization.message.body,ControlBody::ExecutionAuthorization(x) if x==b.authorization)
                && matches!(&self.observation.message.body,ControlBody::GridObservation(x) if x==b.observation),
        )?;
        // The original report was signed within the challenge, not renewed by a
        // later verification. Its historical challenge need not still be live.
        b.challenge
            .validity
            .live(self.report.message.context.validity.issued_ms, 0)
    }
}
/// Trusted policy, inventory, exact registry evidence and real Grid G gate.
pub trait RegistryVerifier {
    type TrustedPolicy;
    type TrustedInventory;
    type TrustedProviderPolicy;
    type AuthenticatedPlacement;
    type Failure;
    fn policy(
        &self,
        policy: &DomainPolicy,
    ) -> core::result::Result<Self::TrustedPolicy, Self::Failure>;
    fn provider_policy(
        &self,
        policy: &ProviderPolicy,
    ) -> core::result::Result<Self::TrustedProviderPolicy, Self::Failure>;
    fn inventory(
        &self,
        inventory: &ResourceInventory,
        now_ms: u64,
    ) -> core::result::Result<Self::TrustedInventory, Self::Failure>;
    fn placement(
        &self,
        inputs: &BindingInputs<'_>,
        trusted_policy: &Self::TrustedPolicy,
        trusted_inventory: &Self::TrustedInventory,
        trusted_provider_policy: &Self::TrustedProviderPolicy,
        evidence: &PlacementEvidence<'_>,
        now_ms: u64,
    ) -> core::result::Result<Self::AuthenticatedPlacement, Self::Failure>;
}
