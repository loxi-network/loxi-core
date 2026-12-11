use crate::canon::{
    check, enumeration, nested, nested_bytes, ordered_by, positive, record, Field, Reader, Result,
    Writer,
};
use crate::*;

nested!(SchemaSpec,{schema:QualifiedId,definition:Digest,max_bytes:u64},|v:&SchemaSpec|{
    if v.max_bytes>MAX_PAYLOAD_BYTES{return Err(Error::Limit)} Ok(())
});
impl SchemaSpec {
    pub fn permits(&self, p: &PayloadRef) -> Result<bool> {
        nested_bytes(self)?;
        p.validate()?;
        Ok(self.schema == p.schema
            && self.definition == p.schema_digest
            && p.bytes <= self.max_bytes)
    }
}
nested!(RuntimeSpec,{runtime:QualifiedId,binary:Digest,descriptor:Digest,platform:Name,arch:Name,abi:QualifiedId,format:Name},|_:&RuntimeSpec|Ok(()));
enumeration!(ArtifactKind{Module=1,Library=2,Model=3,Tokenizer=4,Template=5,Data=6,Runtime=7});
nested!(ArtifactSpec,{kind:ArtifactKind,content:Digest,bytes:u64,descriptor:Digest,identity:QualifiedId,provenance:Digest},|v:&ArtifactSpec|{
    if v.bytes==0 || v.bytes>MAX_PAYLOAD_BYTES{return Err(Error::Invalid)} Ok(())
});
nested!(Dependency,{artifact:ArtifactSpec,children:List<u16,32>},|v:&Dependency|v.children.ordered());
enumeration!(PermissionKind{FsRead=1,FsWrite=2,NetConnect=3,ClockRead=4,DataRead=5,DataStage=6,SensorRead=7});
nested!(Permission,{kind:PermissionKind,target:Digest,limit:u64},|v:&Permission|positive(v.limit));
enumeration!(GuaranteeKind{CpuLimit=1,MemoryLimit=2,FsBoundary=3,NetworkBoundary=4,TimeLimit=5,DescendantBoundary=6,OriginalStop=7,AcceleratorLimit=8,UnifiedMemoryLimit=9,StorageLimit=10,NetworkRate=11});
nested!(GuaranteeRef,{kind:GuaranteeKind,scheme:Digest},|_:&GuaranteeRef|Ok(()));
nested!(GuaranteeEvidence,{kind:GuaranteeKind,scheme:Digest,evidence:Digest,validity:Validity},|_:&GuaranteeEvidence|Ok(()));
nested!(RequiredAxis,{kind:ResourceKind,pool:PoolId},|_:&RequiredAxis|Ok(()));
enumeration!(SourceKind{Cached=1,LocalPackage=2,AuthorizedPeer=3});
nested!(ProvisionItem,{artifact:Digest,source_kind:SourceKind,source_descriptor:Digest,consent:GrantId},|_:&ProvisionItem|Ok(()));
pub(crate) fn permissions_shape(permissions: &List<Permission, 32>) -> Result<()> {
    ordered_by(&permissions.0, |p| (p.kind, p.target))
}
fn executable_bounds(bounds: &ResourceBounds, guarantees: &List<GuaranteeRef, 11>) -> Result<()> {
    ordered_by(&guarantees.0, |g| g.kind)?;
    let has = |k| bounds.axes.0.iter().any(|a| a.kind == k);
    let guarantee = |k| guarantees.0.iter().any(|g| g.kind == k);
    check(has(ResourceKind::Cpu) && (has(ResourceKind::Ram) || has(ResourceKind::UnifiedMemory)))?;
    for k in [
        GuaranteeKind::CpuLimit,
        GuaranteeKind::MemoryLimit,
        GuaranteeKind::FsBoundary,
        GuaranteeKind::NetworkBoundary,
        GuaranteeKind::DescendantBoundary,
        GuaranteeKind::OriginalStop,
    ] {
        check(guarantee(k))?;
    }
    for (r, g) in [
        (ResourceKind::Accelerator, GuaranteeKind::AcceleratorLimit),
        (
            ResourceKind::AcceleratorMemory,
            GuaranteeKind::AcceleratorLimit,
        ),
        (
            ResourceKind::UnifiedMemory,
            GuaranteeKind::UnifiedMemoryLimit,
        ),
        (ResourceKind::Storage, GuaranteeKind::StorageLimit),
        (ResourceKind::Network, GuaranteeKind::NetworkRate),
    ] {
        if has(r) {
            check(guarantee(g))?
        }
    }
    Ok(())
}
record!(Manifest,54,{module:QualifiedId,operation:QualifiedId,schema:QualifiedId,main:ArtifactSpec,entrypoint:Name,
    dependencies:List<Dependency,32>,root_children:List<u16,32>,runtime:RuntimeSpec,inputs:List<SchemaSpec,32>,parameters:Option<SchemaSpec>,
    output:SchemaSpec,bounds:ResourceBounds,permissions:List<Permission,32>,guarantees:List<GuaranteeRef,11>,verification_method:QualifiedId,verification_descriptor:Digest},|v:&Manifest|{
    let domain=&v.operation.domain;
    check(&v.module.domain==domain && &v.schema.domain==domain && &v.verification_method.domain==domain && &v.output.schema.domain==domain
        && v.inputs.0.iter().chain(v.parameters.iter()).all(|s|&s.schema.domain==domain) && v.main.kind==ArtifactKind::Module)?;
    ordered_by(&v.inputs.0,|s|s.schema.clone())?;
    ordered_by(&v.dependencies.0,|d|d.artifact.content)?;
    v.root_children.ordered()?;permissions_shape(&v.permissions)?;executable_bounds(&v.bounds,&v.guarantees)?;
    let mut total=v.main.bytes;
    for d in &v.dependencies.0 {
        check(d.artifact.content!=v.main.content)?;
        total=total.checked_add(d.artifact.bytes).ok_or(Error::Overflow)?;
        if total>MAX_PAYLOAD_BYTES{return Err(Error::Limit)}
    }
    // Bounded DFS with memoized longest depth, rejects cycles, out-of-range and unreachable entries.
    fn visit(index:u16, deps:&[Dependency],marks:&mut [u8;32],depths:&mut [u8;32],path_depth:u8)->Result<u8>{
        if path_depth>8{return Err(Error::Limit)}
        let i=usize::from(index);let d=deps.get(i).ok_or(Error::Binding)?;
        match marks[i]{1=>return Err(Error::Binding),2=>return Ok(depths[i]),_=>{}}
        marks[i]=1;let mut depth=1u8;
        for child in &d.children.0{depth=depth.max(visit(*child,deps,marks,depths,path_depth+1)?.checked_add(1).ok_or(Error::Overflow)?);}
        if depth>8{return Err(Error::Limit)}
        marks[i]=2;depths[i]=depth;Ok(depth)
    }
    let mut marks=[0;32];let mut depths=[0;32];
    for index in &v.root_children.0 {visit(*index,&v.dependencies.0,&mut marks,&mut depths,1)?;}
    check(marks[..v.dependencies.0.len()].iter().all(|m|*m==2))
});
record!(ProfileIdentity,4,{schema:QualifiedId,artifact:Digest,descriptor:Digest,capabilities:List<QualifiedId,64>,operation:QualifiedId,
    manifest_digest:Digest,runtime:RuntimeSpec,bounds:ResourceBounds,permissions:List<Permission,32>,guarantees:List<GuaranteeRef,11>},|v:&ProfileIdentity|{
    v.capabilities.ordered()?;permissions_shape(&v.permissions)?;executable_bounds(&v.bounds,&v.guarantees)?;
    check(v.schema.domain==v.operation.domain && !v.capabilities.0.is_empty() && v.capabilities.0.iter().all(|c|c.domain==v.schema.domain))
});
impl ProfileIdentity {
    pub fn reference(&self) -> Result<ProfileRef> {
        Ok(ProfileRef {
            schema: self.schema.clone(),
            identity: digest(self)?,
        })
    }
    pub fn bind_manifest(&self, m: &Manifest) -> Result<()> {
        self.validate()?;
        m.validate()?;
        check(
            self.schema == m.schema
                && self.operation == m.operation
                && self.artifact == m.main.content
                && self.descriptor == m.main.descriptor
                && self.manifest_digest == digest(m)?
                && self.runtime == m.runtime
                && self.bounds == m.bounds
                && self.permissions == m.permissions
                && self.guarantees == m.guarantees,
        )
    }
}
record!(ExecutorDescriptor,55,{host:HostId,executor:ExecutorId,registration_rev:u64,runtime:RuntimeSpec,limits:ResourceBounds,permissions:List<Permission,32>,
    guarantees:List<GuaranteeEvidence,11>,source_kinds:List<SourceKind,3>,policy_digest:Digest,validity:Validity},|v:&ExecutorDescriptor|{
    positive(v.registration_rev)?;permissions_shape(&v.permissions)?;ordered_by(&v.guarantees.0,|g|g.kind)?;v.source_kinds.ordered()?;
    check(!v.limits.axes.0.is_empty() && !v.source_kinds.0.is_empty())
});
impl ExecutorDescriptor {
    pub(crate) fn bind_profile_shape(&self, profile: &ProfileIdentity) -> Result<()> {
        self.validate()?;
        profile.validate()?;
        check(self.runtime == profile.runtime && profile.bounds.supported_by(&self.limits)?)?;
        for p in &profile.permissions.0 {
            check(
                self.permissions
                    .0
                    .iter()
                    .any(|q| q.kind == p.kind && q.target == p.target && q.limit >= p.limit),
            )?;
        }
        for g in &profile.guarantees.0 {
            check(
                self.guarantees
                    .0
                    .iter()
                    .any(|e| e.kind == g.kind && e.scheme == g.scheme),
            )?;
        }
        Ok(())
    }
    pub fn bind_profile(&self, profile: &ProfileIdentity, now: u64, deadline: u64) -> Result<()> {
        self.bind_profile_shape(profile)?;
        self.bind_guarantees(&profile.guarantees, now, deadline)
    }
}
record!(ProvisionPlan,56,{host:HostId,executor:ExecutorId,descriptor_digest:Digest,profile:ProfileRef,manifest_digest:Digest,items:List<ProvisionItem,33>,validity:Validity},|v:&ProvisionPlan|{
    ordered_by(&v.items.0,|i|i.artifact)?;check(!v.items.0.is_empty())
});
impl ProvisionPlan {
    pub fn bind(&self, m: &Manifest, p: &ProfileIdentity, e: &ExecutorDescriptor) -> Result<()> {
        self.validate()?;
        p.bind_manifest(m)?;
        e.validate()?;
        check(
            self.host == e.host
                && self.executor == e.executor
                && self.descriptor_digest == digest(e)?
                && self.profile == p.reference()?
                && self.manifest_digest == digest(m)?
                && self.items.0.len() == m.dependencies.0.len() + 1,
        )?;
        for art in core::iter::once(&m.main).chain(m.dependencies.0.iter().map(|d| &d.artifact)) {
            let i = self
                .items
                .0
                .iter()
                .find(|i| i.artifact == art.content)
                .ok_or(Error::Binding)?;
            check(e.source_kinds.0.contains(&i.source_kind))?;
        }
        Ok(())
    }
}
record!(ExecutionAuthorization,57,{issuer:AuthorityId,grid:ServiceId,authority_epoch:u64,host:HostId,worker:WorkerId,executor:ExecutorId,
    profile:ProfileRef,operation:QualifiedId,manifest_digest:Digest,descriptor_digest:Digest,provision_digest:Digest,inventory_digest:Digest,topology_digest:Digest,
    registry_rev:u64,node_policy_rev:u64,node_policy_digest:Digest,domain_policy_digest:Digest,required_axes:List<RequiredAxis,7>,bounds:ResourceBounds,time_limit:Option<GuaranteeRef>,validity:Validity},|v:&ExecutionAuthorization|{
    positive(v.authority_epoch)?;positive(v.registry_rev)?;positive(v.node_policy_rev)?;
    ordered_by(&v.required_axes.0,|a|a.kind)?;
    check(v.time_limit.as_ref().is_none_or(|g|g.kind==GuaranteeKind::TimeLimit) && v.operation.domain==v.profile.schema.domain && !v.required_axes.0.is_empty() && v.required_axes.0.iter().map(|a|a.kind).eq(v.bounds.axes.0.iter().map(|a|a.kind)))
});
impl ExecutionAuthorization {
    pub fn binds_claim(&self, c: &ResourceClaim) -> Result<()> {
        self.validate()?;
        c.validate()?;
        check(
            self.host == c.host
                && self.topology_digest == c.topology_digest
                && self.bounds.satisfied_by(c)?
                && self.required_axes.0.len() == c.amounts().count(),
        )?;
        for a in &self.required_axes.0 {
            check(
                c.pools
                    .0
                    .iter()
                    .any(|p| p.pool == a.pool && p.axes.0.iter().any(|x| x.kind == a.kind)),
            )?;
        }
        Ok(())
    }
}

// Structural compatibility only. Actual policy provenance, guarantee evidence and
// concrete TimeLimit range are authenticated by the privileged registry/Node.
nested!(ProviderRule,{operation:QualifiedId,module:QualifiedId,profile:ProfileRef,executor:ExecutorId,bounds:ResourceBounds,permissions:List<Permission,32>,required_guarantees:List<GuaranteeRef,11>,duration:DurationAcceptance,continuation:List<ContinuationMode,2>},|v:&ProviderRule|{
    permissions_shape(&v.permissions)?;
    ordered_by(&v.required_guarantees.0,|g|g.kind)?;
    v.continuation.ordered()?;
    check(v.operation.domain==v.module.domain&&v.operation.domain==v.profile.schema.domain)
});
record!(ProviderPolicy,75,{host:HostId,provider_authority:AuthorityId,generation:u64,base_policy_digest:Digest,rules:List<ProviderRule,64>},|v:&ProviderPolicy|{
    positive(v.generation)?;
    ordered_by(&v.rules.0,|r|(r.operation.clone(),r.module.clone(),r.profile.schema.clone(),r.profile.identity,r.executor))?;
    check(v.base_policy_digest.0!=[0;32])
});
impl ProviderPolicy {
    pub fn bind(
        &self,
        admission: &Admission,
        request: &TaskRequest,
        profile: &ProfileIdentity,
        manifest: &Manifest,
        executor: &ExecutorDescriptor,
        auth: &ExecutionAuthorization,
    ) -> Result<&ProviderRule> {
        self.validate()?;
        admission.validate()?;
        request.validate()?;
        profile.bind_manifest(manifest)?;
        executor.validate()?;
        auth.validate()?;
        let p = &admission.placement;
        let req = &request.requirement;
        let d = digest(self)?;
        check(
            self.host == p.host
                && self.host == executor.host
                && self.host == auth.host
                && p.node_policy_rev == self.generation
                && auth.node_policy_rev == self.generation
                && p.node_policy_digest == d
                && executor.policy_digest == d
                && auth.node_policy_digest == d,
        )?;
        let profile_ref = profile.reference()?;
        let rule = self
            .rules
            .0
            .iter()
            .find(|r| {
                r.operation == req.operation
                    && r.module == manifest.module
                    && r.profile == req.profile
                    && r.profile == profile_ref
                    && r.executor == executor.executor
            })
            .ok_or(Error::Binding)?;
        check(
            admission.key == request.key
                && admission.requirement_digest == request.semantic_digest()?
                && admission.profile == req.profile
                && admission.operation == req.operation
                && admission.duration == req.policy.duration
                && admission.continuation == req.policy.continuation
                && auth.operation == req.operation
                && auth.profile == req.profile
                && auth.executor == executor.executor
                && p.executor == executor.executor
                && auth.bounds.within(&rule.bounds)?
                && rule.bounds.satisfied_by(&admission.resources)?
                && rule.duration.permits(&req.policy.duration)
                && rule.continuation.0.contains(&req.policy.continuation)
                && profile.permissions.0.iter().all(|p| {
                    rule.permissions
                        .0
                        .iter()
                        .any(|r| r.kind == p.kind && r.target == p.target && r.limit >= p.limit)
                }),
        )?;
        effective_guarantees(profile, rule, auth, &req.policy.duration)?;
        Ok(rule)
    }
}
pub fn effective_guarantees(
    profile: &ProfileIdentity,
    rule: &ProviderRule,
    auth: &ExecutionAuthorization,
    terms: &DurationTerms,
) -> Result<List<GuaranteeRef, 11>> {
    profile.validate()?;
    nested_bytes(rule)?;
    auth.validate()?;
    nested_bytes(terms)?;
    check(auth.time_limit.is_some() == terms.max_execution_ms.is_some())?;
    let mut v = alloc::vec::Vec::<GuaranteeRef>::new();
    for g in profile
        .guarantees
        .0
        .iter()
        .chain(&rule.required_guarantees.0)
        .chain(auth.time_limit.iter())
    {
        if let Some(old) = v.iter().find(|old| old.kind == g.kind) {
            check(old.scheme == g.scheme)?;
        } else {
            v.push(g.clone());
        }
    }
    check(
        terms.max_execution_ms.is_some() || !v.iter().any(|g| g.kind == GuaranteeKind::TimeLimit),
    )?;
    v.sort_by_key(|g| g.kind);
    Ok(List(v))
}
impl ExecutorDescriptor {
    pub(crate) fn bind_guarantees_shape(
        &self,
        guarantees: &List<GuaranteeRef, 11>,
        deadline: u64,
    ) -> Result<()> {
        self.validate()?;
        nested_bytes(guarantees)?;
        ordered_by(&guarantees.0, |g| g.kind)?;
        check(deadline <= self.validity.expires_ms)?;
        for g in &guarantees.0 {
            let e = self
                .guarantees
                .0
                .iter()
                .find(|e| e.kind == g.kind && e.scheme == g.scheme)
                .ok_or(Error::Binding)?;
            check(deadline <= e.validity.expires_ms)?;
        }
        Ok(())
    }
    pub fn bind_guarantees(
        &self,
        guarantees: &List<GuaranteeRef, 11>,
        now: u64,
        deadline: u64,
    ) -> Result<()> {
        self.bind_guarantees_shape(guarantees, deadline)?;
        self.validity.live(now, 0)?;
        check(now < deadline && deadline <= self.validity.expires_ms)?;
        for g in &guarantees.0 {
            let e = self
                .guarantees
                .0
                .iter()
                .find(|e| e.kind == g.kind && e.scheme == g.scheme)
                .ok_or(Error::Binding)?;
            e.validity.live(now, 0)?;
            check(deadline <= e.validity.expires_ms)?;
        }
        Ok(())
    }
}
