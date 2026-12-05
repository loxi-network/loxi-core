use crate::canon::{enumeration, record, Bounded, Field, Reader, Result, Writer};
use crate::*;

pub const MAX_PAYLOAD_BYTES: u64 = 1 << 34; // 16 GiB, reference only
pub const MAX_MEMORY_BYTES: u64 = 1 << 50;
pub const MAX_CPU_MILLICORES: u32 = 1_024_000;
pub const MAX_DEVICES: u16 = 256;
pub const MAX_OWNER_GRANT_TTL_MS: u64 = 60_000;
pub const MAX_HEARTBEAT_TTL_MS: u64 = 60_000;

enumeration!(ResourceKind { Cpu = 1, Ram = 2, Accelerator = 3, AcceleratorMemory = 4, Storage = 5, Network = 6 });
enumeration!(Unit { Millicores = 1, Bytes = 2, Devices = 3, BitsPerSecond = 4 });
impl ResourceKind {
    fn unit(self) -> Unit {
        match self {
            Self::Cpu => Unit::Millicores,
            Self::Ram | Self::AcceleratorMemory | Self::Storage => Unit::Bytes,
            Self::Accelerator => Unit::Devices,
            Self::Network => Unit::BitsPerSecond,
        }
    }
    fn max(self) -> u64 {
        match self {
            Self::Cpu => MAX_CPU_MILLICORES.into(),
            Self::Accelerator => MAX_DEVICES.into(),
            Self::Network => 1_000_000_000_000_000,
            _ => MAX_MEMORY_BYTES,
        }
    }
}
record!(ResourceAmount, 10, { kind: ResourceKind, unit: Unit, amount: u64 }, |v: &ResourceAmount| {
    if v.kind.unit() != v.unit || v.amount == 0 || v.amount > v.kind.max() { return Err(Error::Invalid); }
    Ok(())
});

// Persistent host/resource IDs and exclusive physical atoms assigned by trusted inventory.
// Worker process epoch is intentionally not part of physical identity.
record!(ResourceSlice, 11, {
    host: HostId, resource: ResourceId, quantity: ResourceAmount,
    atoms: Bounded<ResourceId, 64>
}, |v: &ResourceSlice| {
    v.atoms.ordered()?;
    if v.atoms.0.is_empty() { return Err(Error::Invalid); }
    Ok(())
});
impl ResourceSlice {
    /// Aliases of the same physical resource must share its ID or at least one atom.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.host == other.host
            && (self.resource == other.resource
                || self.atoms.0.iter().any(|id| other.atoms.0.contains(id)))
    }
}
record!(ResourceClaim, 12, { slices: Bounded<ResourceSlice, 16> }, |v: &ResourceClaim| {
    let slices = &v.slices.0;
    if slices.is_empty() { return Err(Error::Invalid); }
    for (i, s) in slices.iter().enumerate() {
        if i > 0 && (slices[i-1].host, slices[i-1].resource) >= (s.host, s.resource) {
            return Err(Error::Order);
        }
        if s.host != slices[0].host || slices[..i].iter().any(|x| x.overlaps(s)) {
            return Err(Error::Binding);
        }
    }
    Ok(())
});
impl ResourceClaim {
    pub fn overlaps(&self, other: &Self) -> bool {
        self.slices
            .0
            .iter()
            .any(|s| other.slices.0.iter().any(|o| s.overlaps(o)))
    }
}
// Created from the trusted inventory, not from an announcement.
record!(ResourceInventory, 39, {
    issuer: AuthorityId, worker: WorkerId, host: HostId, generation: u64,
    validity: Validity, slices: Bounded<ResourceSlice, 32>
}, |v: &ResourceInventory| {
    if v.generation == 0 || v.slices.0.is_empty() ||
        v.slices.0.iter().any(|s| s.host != v.host) ||
        v.slices.0.windows(2).any(|w| w[0].resource >= w[1].resource) {
        return Err(Error::Binding);
    }
    Ok(())
});
impl ResourceInventory {
    pub fn permits(&self, claim: &ResourceClaim) -> Result<bool> {
        crate::encode(self)?;
        crate::encode(claim)?;
        Ok(claim.slices.0.iter().all(|s| self.slices.0.contains(s)))
    }
}
record!(ResourceBounds, 13, { minimum: Bounded<ResourceAmount, 6> }, |v: &ResourceBounds| {
    if v.minimum.0.windows(2).any(|w| w[0].kind >= w[1].kind) { return Err(Error::Order); }
    Ok(())
});
impl ResourceBounds {
    /// Structural quantity check, not authorization, inventory validation or reservation.
    pub fn satisfied_by(&self, claim: &ResourceClaim) -> Result<bool> {
        crate::encode(self)?;
        crate::encode(claim)?;
        for needed in &self.minimum.0 {
            let mut sum = 0u64;
            for slice in &claim.slices.0 {
                if slice.quantity.kind == needed.kind {
                    sum = sum
                        .checked_add(slice.quantity.amount)
                        .ok_or(Error::Overflow)?;
                }
            }
            if sum < needed.amount {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
record!(PayloadRef, 14, {
    id: Digest, content: Digest, schema: QualifiedId, bytes: u64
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
record!(ExecutionPolicy, 15, {
    retry: RetryPolicy, payment: PaymentPolicy, max_runtime_ms: u64
}, |v: &ExecutionPolicy| {
    if v.max_runtime_ms == 0 || v.max_runtime_ms > MAX_TTL_MS {
        return Err(Error::Invalid);
    }
    Ok(())
});
impl ExecutionPolicy {
    fn permits(&self, requested: &Self) -> bool {
        requested.max_runtime_ms <= self.max_runtime_ms
            && (self.retry == RetryPolicy::ExplicitNewRequest
                || requested.retry == RetryPolicy::Never)
            && (self.payment == PaymentPolicy::ExternallyAuthorized
                || requested.payment == PaymentPolicy::FreeOnly)
    }
}
record!(Requirement, 16, {
    operation: QualifiedId, profile: ProfileRef,
    required: Bounded<QualifiedId, 64>, affinities: Bounded<Digest, 64>,
    resources: ResourceBounds, inputs: Bounded<PayloadRef, 32>,
    parameters: Option<PayloadRef>, window: Validity, policy: ExecutionPolicy
}, |v: &Requirement| {
    v.required.ordered()?;
    v.affinities.ordered()?;
    if v.profile.schema.domain != v.operation.domain ||
        v.required.0.iter().any(|c| c.domain != v.operation.domain) ||
        v.inputs.0.iter().enumerate().any(|(i,p)| v.inputs.0[..i].iter().any(|q| q.id == p.id)) ||
        v.parameters.as_ref().is_some_and(|p| v.inputs.0.iter().any(|q| q.id == p.id)) {
        return Err(Error::Binding);
    }
    if v.policy.max_runtime_ms > v.window.expires_ms.checked_sub(v.window.issued_ms).ok_or(Error::Invalid)? {
        return Err(Error::Invalid);
    }
    Ok(())
});
impl Requirement {
    /// Affinity never participates in hard eligibility.
    pub fn capability_match(&self, capabilities: &List<QualifiedId, 64>) -> bool {
        self.required.0.iter().all(|c| capabilities.0.contains(c))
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

record!(WorkerAnnouncement, 18, {
    worker: WorkerId, epoch: EpochId, report: ReportId,
    declared_capabilities: Bounded<QualifiedId, 64>,
    declared_profiles: Bounded<Digest, 64>,
    declared_affinities: Bounded<Digest, 64>,
    declared_resources: Bounded<ResourceSlice, 32>,
}, |v: &WorkerAnnouncement| {
    v.declared_capabilities.ordered()?;
    v.declared_profiles.ordered()?;
    v.declared_affinities.ordered()?;
    if v.declared_resources.0.windows(2).any(|w| (w[0].host,w[0].resource) >= (w[1].host,w[1].resource)) {
        return Err(Error::Order);
    }
    Ok(())
});
enumeration!(Availability { Unknown = 1, Idle = 2, Held = 3, Quarantined = 4, Offline = 5 });
record!(GridObservation, 19, {
    worker: WorkerId, epoch: EpochId, report: ReportId, connection: ConnectionId, grid: ServiceId,
    announcement_digest: Digest, inventory_digest: Digest,
    authenticated_until_ms: u64, reported_ms: u64, heartbeat_ms: u64,
    observed_ms: u64, availability: Availability
}, |v: &GridObservation| {
    if v.reported_ms > v.heartbeat_ms || v.heartbeat_ms > v.observed_ms ||
        (v.availability == Availability::Idle && v.authenticated_until_ms <= v.observed_ms) { return Err(Error::Invalid); }
    Ok(())
});
impl GridObservation {
    pub fn live(&self, now_ms: u64, report_ttl_ms: u64, heartbeat_ttl_ms: u64) -> Result<()> {
        self.validate()?;
        if report_ttl_ms == 0
            || report_ttl_ms > MAX_TTL_MS
            || heartbeat_ttl_ms == 0
            || heartbeat_ttl_ms > MAX_HEARTBEAT_TTL_MS
            || now_ms < self.observed_ms
            || now_ms >= self.authenticated_until_ms
            || now_ms - self.reported_ms >= report_ttl_ms
            || now_ms - self.heartbeat_ms >= heartbeat_ttl_ms
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
record!(Offer, 20, {
    profile: ProfileRef, capabilities: Bounded<QualifiedId, 64>,
    resources: ResourceBounds, validity: Validity, policy_generation: u64
}, |v: &Offer| {
    v.capabilities.ordered()?;
    if v.policy_generation == 0 || v.capabilities.0.iter().any(|c| c.domain != v.profile.schema.domain) {
        return Err(Error::Binding);
    }
    Ok(())
});
enumeration!(Audience { Grid = 1, DataPlane = 2, Worker = 3 });
enumeration!(Purpose { OwnerGrant = 1, Admission = 2, DataAccess = 3, Recovery = 4 });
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
    operations: Bounded<QualifiedId, 64>, profile_schemas: Bounded<QualifiedId, 64>,
    capabilities: Bounded<QualifiedId, 64>, payload_schemas: Bounded<QualifiedId, 64>,
    keys: Bounded<KeyScope, 32>, execution: ExecutionPolicy, freshness: FreshnessPolicy
}, |v: &DomainPolicy| {
    for ids in [&v.operations, &v.profile_schemas, &v.capabilities, &v.payload_schemas] {
        ids.ordered()?;
        if ids.0.iter().any(|id| id.domain != v.domain) { return Err(Error::Binding); }
    }
    if v.generation == 0 || v.operations.0.is_empty() ||
        v.profile_schemas.0.is_empty() || v.keys.0.is_empty() ||
        v.keys.0.windows(2).any(|w| w[0].order_key() >= w[1].order_key()) ||
        v.keys.0.iter().any(|key| matches!(key.purpose, Purpose::OwnerGrant | Purpose::Admission) && key.issuer != v.authority) {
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
    pub fn permits_task(&self, request: &TaskRequest, profile: &ProfileIdentity) -> Result<()> {
        self.validate()?;
        request.validate()?;
        profile.validate()?;
        let req = &request.requirement;
        if self.domain != request.key.domain
            || self.authority != request.key.owner.authority
            || !self.execution.permits(&req.policy)
            || !self.operations.0.contains(&req.operation)
            || !self.profile_schemas.0.contains(&profile.schema)
            || req.profile != profile.reference()?
            || !profile
                .capabilities
                .0
                .iter()
                .all(|c| self.capabilities.0.contains(c))
            || !req.capability_match(&profile.capabilities)
            || !req
                .inputs
                .0
                .iter()
                .chain(req.parameters.iter())
                .all(|p| self.payload_schemas.0.contains(&p.schema))
        {
            return Err(Error::Binding);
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
record!(Admission, 23, {
    context: CredentialContext, key: IdempotencyKey, grant: GrantId,
    grant_digest: Digest, requirement_digest: Digest,
    profile: ProfileRef, capabilities: Bounded<QualifiedId, 64>,
    worker: WorkerId, epoch: EpochId, report: ReportId, connection: ConnectionId, observation_digest: Digest,
    resources: ResourceClaim, offer_digest: Digest, policy_digest: Digest, lease: LeaseId,
    dispatch_deadline_ms: u64
}, |v: &Admission| {
    v.context.require(&v.key.domain, Audience::Grid, Purpose::Admission)?;
    v.capabilities.ordered()?;
    if v.context.issuer != v.key.owner.authority || v.profile.schema.domain != v.key.domain ||
        v.capabilities.0.iter().any(|c| c.domain != v.key.domain) ||
        v.dispatch_deadline_ms <= v.context.validity.issued_ms ||
        v.dispatch_deadline_ms > v.context.validity.expires_ms {
        return Err(Error::Binding);
    }
    Ok(())
});
impl Admission {
    /// Structural correlation only. The verifier must authenticate both signed objects,
    /// validate registry/authority policy and physical inventory, and perform atomic fencing.
    pub fn bind(
        &self,
        request: &TaskRequest,
        grant: &OwnerGrant,
        profile: &ProfileIdentity,
        announcement: &WorkerAnnouncement,
        observation: &GridObservation,
        inventory: &ResourceInventory,
        offer: &Offer,
        policy: &DomainPolicy,
        now_ms: u64,
    ) -> Result<()> {
        crate::encode(self)?;
        crate::encode(grant)?;
        crate::encode(observation)?;
        crate::encode(offer)?;
        policy.permits_task(request, profile)?;
        policy.permits_credential(&self.context)?;
        policy.permits_credential(&grant.context)?;
        let freshness = &policy.freshness;
        freshness.validate()?;
        self.context
            .validity
            .live(now_ms, freshness.issuance_skew_ms)?;
        grant
            .context
            .validity
            .live(now_ms, freshness.issuance_skew_ms)?;
        offer.validity.live(now_ms, freshness.issuance_skew_ms)?;
        request.requirement.window.live(now_ms, 0)?;
        observation.live(now_ms, freshness.report_ttl_ms, freshness.heartbeat_ttl_ms)?;
        inventory.validity.live(now_ms, 0)?;
        let report_deadline = observation
            .reported_ms
            .checked_add(freshness.report_ttl_ms)
            .ok_or(Error::Overflow)?;
        let heartbeat_deadline = observation
            .heartbeat_ms
            .checked_add(freshness.heartbeat_ttl_ms)
            .ok_or(Error::Overflow)?;
        if self.key != request.key
            || self.key != grant.key
            || self.context.audience_id != grant.context.audience_id
            || self.context.audience_id != observation.grid
            || self.grant != grant.grant
            || self.grant_digest != crate::digest(grant)?
            || self.requirement_digest != request.semantic_digest()?
            || self.requirement_digest != grant.requirement_digest
            || self.profile != request.requirement.profile
            || self.profile != profile.reference()?
            || self.profile != offer.profile
            || self.capabilities != profile.capabilities
            || self.capabilities != offer.capabilities
            || !request.requirement.capability_match(&self.capabilities)
            || self.worker != observation.worker
            || self.epoch != observation.epoch
            || self.report != observation.report
            || self.connection != observation.connection
            || self.observation_digest != crate::digest(observation)?
            || inventory.worker != self.worker
            || observation.inventory_digest != crate::digest(inventory)?
            || !inventory.permits(&self.resources)?
            || self.worker != announcement.worker
            || self.epoch != announcement.epoch
            || self.report != announcement.report
            || observation.announcement_digest != crate::digest(announcement)?
            || !self
                .resources
                .slices
                .0
                .iter()
                .all(|slice| announcement.declared_resources.0.contains(slice))
            || !announcement
                .declared_profiles
                .0
                .contains(&self.profile.identity)
            || !self
                .capabilities
                .0
                .iter()
                .all(|c| announcement.declared_capabilities.0.contains(c))
            || observation.availability != Availability::Idle
            || self.offer_digest != crate::digest(offer)?
            || self.policy_digest != crate::digest(policy)?
            || self.context.policy_generation != policy.generation
            || self.context.policy_generation != grant.context.policy_generation
            || self.context.policy_generation != offer.policy_generation
            || self.dispatch_deadline_ms > grant.context.validity.expires_ms
            || self.dispatch_deadline_ms > offer.validity.expires_ms
            || self.dispatch_deadline_ms > request.requirement.window.expires_ms
            || self.dispatch_deadline_ms > observation.authenticated_until_ms
            || self.dispatch_deadline_ms > inventory.validity.expires_ms
            || self.dispatch_deadline_ms > report_deadline
            || self.dispatch_deadline_ms > heartbeat_deadline
            || self.dispatch_deadline_ms <= now_ms
            || !request
                .requirement
                .resources
                .satisfied_by(&self.resources)?
            || !offer.resources.satisfied_by(&self.resources)?
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
enumeration!(DataAccess { Read = 1, StageWrite = 2 });
record!(DataTicket, 24, {
    context: CredentialContext, ticket: TicketId, key: IdempotencyKey,
    grant: GrantId, admission_digest: Digest, lease: LeaseId, worker: WorkerId,
    epoch: EpochId, report: ReportId, connection: ConnectionId, profile: ProfileRef, resources_digest: Digest,
    fence: u64, access: DataAccess, payload: PayloadRef
}, |v: &DataTicket| {
    v.context.require(&v.key.domain, Audience::DataPlane, Purpose::DataAccess)?;
    if v.profile.schema.domain != v.key.domain || v.fence == 0 { return Err(Error::Binding); }
    Ok(())
});
impl DataTicket {
    /// Correlation only. StageWrite additionally requires a domain-authorized output descriptor
    /// and quota; a staged result cannot be published by this ticket.
    pub fn bind(
        &self,
        admission: &Admission,
        request: &TaskRequest,
        grant: &OwnerGrant,
        hold: &Hold,
        policy: &DomainPolicy,
        now_ms: u64,
    ) -> Result<()> {
        crate::encode(self)?;
        hold.bind(admission)?;
        self.context.validity.live(now_ms, 0)?;
        admission.context.validity.live(now_ms, 0)?;
        grant.context.validity.live(now_ms, 0)?;
        request.requirement.window.live(now_ms, 0)?;
        policy.permits_credential(&self.context)?;
        policy.permits_credential(&grant.context)?;
        policy.permits_credential(&admission.context)?;
        if self.key != admission.key
            || self.key != request.key
            || self.key != grant.key
            || self.grant != grant.grant
            || admission.grant_digest != crate::digest(grant)?
            || request.semantic_digest()? != admission.requirement_digest
            || grant.requirement_digest != admission.requirement_digest
            || grant.context.audience_id != admission.context.audience_id
            || request.requirement.profile != admission.profile
            || self.grant != admission.grant
            || self.admission_digest != crate::digest(admission)?
            || self.lease != admission.lease
            || self.worker != admission.worker
            || self.epoch != admission.epoch
            || self.report != admission.report
            || self.connection != admission.connection
            || self.profile != admission.profile
            || self.resources_digest != crate::digest(&hold.resources)?
            || self.fence != hold.fence
            || self.context.policy_generation != admission.context.policy_generation
            || admission.policy_digest != crate::digest(policy)?
            || !policy.payload_schemas.0.contains(&self.payload.schema)
            || self.context.validity.expires_ms > admission.context.validity.expires_ms
            || self.context.validity.expires_ms > grant.context.validity.expires_ms
            || self.context.validity.expires_ms > request.requirement.window.expires_ms
            || hold.slot_state != SlotState::Held
            || (self.access == DataAccess::Read
                && !request.requirement.inputs.0.contains(&self.payload)
                && request.requirement.parameters.as_ref() != Some(&self.payload))
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
record!(RecoveryBinding, 25, {
    context: CredentialContext, key: IdempotencyKey, lease: LeaseId, worker: WorkerId,
    epoch: EpochId, report: ReportId, connection: ConnectionId, admission_digest: Digest, resources_digest: Digest,
    fence: u64, proof_digest: Digest
}, |v: &RecoveryBinding| {
    v.context.require(&v.key.domain, Audience::Grid, Purpose::Recovery)?;
    if v.fence == 0 { return Err(Error::Invalid); }
    Ok(())
});
impl RecoveryBinding {
    pub fn bind(&self, hold: &Hold, policy: &DomainPolicy, now_ms: u64) -> Result<()> {
        crate::encode(self)?;
        crate::encode(hold)?;
        self.context.validity.live(now_ms, 0)?;
        policy.permits_credential(&self.context)?;
        if self.key != hold.key
            || self.context.audience_id != hold.grid
            || self.lease != hold.lease
            || self.worker != hold.worker
            || self.epoch != hold.epoch
            || self.report != hold.report
            || self.connection != hold.connection
            || self.admission_digest != hold.admission_digest
            || self.resources_digest != crate::digest(&hold.resources)?
            || self.fence != hold.fence
            || self.proof_digest != hold.recovery_commitment
        {
            return Err(Error::Binding);
        }
        Ok(())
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
    fn shape(&self, algorithm: SignatureAlgorithm) -> Result<()> {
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
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedData, Self::Failure>;
    fn recovery(
        &self,
        binding: &SignedRecoveryBinding,
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedRecovery, Self::Failure>;
}

/// Registry boundary. Implementations must source policy/inventory from operator
/// configuration and observation from the authenticated Grid session, never
/// from a worker/request. A declared profile or hardware report is not proof.
pub trait RegistryVerifier {
    type TrustedPolicy;
    type TrustedInventory;
    type AuthenticatedObservation;
    type Failure;
    fn policy(
        &self,
        policy: &DomainPolicy,
    ) -> core::result::Result<Self::TrustedPolicy, Self::Failure>;
    fn inventory(
        &self,
        inventory: &ResourceInventory,
        now_ms: u64,
    ) -> core::result::Result<Self::TrustedInventory, Self::Failure>;
    fn observation(
        &self,
        announcement: &WorkerAnnouncement,
        observation: &GridObservation,
        inventory: &Self::TrustedInventory,
        now_ms: u64,
    ) -> core::result::Result<Self::AuthenticatedObservation, Self::Failure>;
}
