use crate::canon::{
    check, enumeration, nested, nested_bytes, ordered_by, positive, record, Field, Reader, Result,
    Writer,
};
use crate::*;
use alloc::vec::Vec;
use sha2::{Digest as _, Sha256};

pub const MAX_MEMORY_BYTES: u64 = 1 << 50;
pub const MAX_CPU_MILLICORES: u32 = 1_024_000;
pub const MAX_DEVICES: u16 = 256;
pub const MAX_NETWORK_BITS_PER_SECOND: u64 = 1_000_000_000_000_000;
enumeration!(ResourceKind { Cpu=1, Ram=2, Accelerator=3, AcceleratorMemory=4, Storage=5, Network=6, UnifiedMemory=7 });
enumeration!(Unit { Millicores=1, Bytes=2, Devices=3, BitsPerSecond=4 });
impl ResourceKind {
    pub fn unit(self) -> Unit {
        match self {
            Self::Cpu => Unit::Millicores,
            Self::Accelerator => Unit::Devices,
            Self::Network => Unit::BitsPerSecond,
            _ => Unit::Bytes,
        }
    }
    pub fn max(self) -> u64 {
        match self {
            Self::Cpu => MAX_CPU_MILLICORES.into(),
            Self::Accelerator => MAX_DEVICES.into(),
            Self::Network => MAX_NETWORK_BITS_PER_SECOND,
            _ => MAX_MEMORY_BYTES,
        }
    }
}
record!(ResourceAmount,10,{kind:ResourceKind,unit:Unit,amount:u64},|v:&ResourceAmount|{
    if v.unit!=v.kind.unit() || v.amount==0 || v.amount>v.kind.max(){return Err(Error::Invalid)} Ok(())
});
enumeration!(PoolMode { Exclusive=1, Quota=2 });
nested!(PoolDescriptor,{pool:PoolId,mode:PoolMode,axes:List<ResourceKind,7>},|v:&PoolDescriptor|{
    v.axes.ordered()?; if v.axes.0.is_empty(){return Err(Error::Invalid)} Ok(())
});
nested!(AliasDescriptor,{alias:ResourceId,logical_kind:ResourceKind,pool:PoolId,physical_kind:ResourceKind},|v:&AliasDescriptor|{
    check(v.logical_kind==v.physical_kind)
});
record!(ResourceTopology,50,{host:HostId,generation:u64,pools:List<PoolDescriptor,16>,aliases:List<AliasDescriptor,64>},|v:&ResourceTopology|{
    positive(v.generation)?; if v.pools.0.is_empty(){return Err(Error::Invalid)}
    ordered_by(&v.pools.0,|p|p.pool)?;
    ordered_by(&v.aliases.0,|a|(a.alias,a.logical_kind))?;
    for a in &v.aliases.0 {
        check(v.pools.0.iter().any(|p|p.pool==a.pool && p.axes.0.contains(&a.physical_kind)))?;
    } Ok(())
});
impl ResourceTopology {
    /// Stable descriptor identity excludes generation and budgets.
    pub fn pool_digest(&self, pool: PoolId) -> Result<Digest> {
        self.validate()?;
        let p = self
            .pools
            .0
            .iter()
            .find(|p| p.pool == pool)
            .ok_or(Error::Binding)?;
        let aliases = List::<AliasDescriptor, 64>(
            self.aliases
                .0
                .iter()
                .filter(|a| a.pool == pool)
                .cloned()
                .collect(),
        );
        let mut h = Sha256::new();
        h.update(b"LOXI-POOL-DESC\0\x02");
        h.update(self.host.0);
        h.update(nested_bytes(p)?);
        h.update(nested_bytes(&aliases)?);
        Ok(Digest(h.finalize().into()))
    }
    /// Resolve aliases before forming a plan. Repeated physical destination is a conflict,
    /// not a deduplicated demand or an additional capacity.
    pub fn resolve_aliases(
        &self,
        aliases: &[(ResourceId, ResourceKind)],
    ) -> Result<Vec<(PoolId, ResourceKind)>> {
        self.validate()?;
        if aliases.len() > 7 {
            return Err(Error::Limit);
        }
        let mut out = Vec::new();
        for pair in aliases {
            let a = self
                .aliases
                .0
                .iter()
                .find(|a| (a.alias, a.logical_kind) == *pair)
                .ok_or(Error::Binding)?;
            let dest = (a.pool, a.physical_kind);
            check(!out.contains(&dest) && !out.iter().any(|(_, k)| *k == dest.1))?;
            out.push(dest);
        }
        Ok(out)
    }
}
enumeration!(BudgetState { Known=1, Unknown=2 });
enumeration!(BudgetUnknownReason { Known=0, NotMeasured=1, Unauthorized=2, Unenforceable=3, Stale=4, Inconsistent=5, Unsupported=6 });
nested!(AxisBudget,{kind:ResourceKind,state:BudgetState,reason:BudgetUnknownReason,value:u64},|v:&AxisBudget|{
    if v.value>v.kind.max() || (v.state==BudgetState::Known)!=(v.reason==BudgetUnknownReason::Known)
        || (v.state==BudgetState::Unknown && v.value!=0){return Err(Error::Invalid)} Ok(())
});
nested!(BudgetRow,{pool:PoolId,axes:List<AxisBudget,7>},|v:&BudgetRow|{
    ordered_by(&v.axes.0,|a|a.kind)?; if v.axes.0.is_empty(){return Err(Error::Invalid)} Ok(())
});
record!(ResourceBudget,51,{host:HostId,topology_digest:Digest,rows:List<BudgetRow,16>},|v:&ResourceBudget|{
    ordered_by(&v.rows.0,|r|r.pool)?; if v.rows.0.is_empty(){return Err(Error::Invalid)} Ok(())
});
impl ResourceBudget {
    pub fn bind(&self, t: &ResourceTopology) -> Result<()> {
        self.validate()?;
        t.validate()?;
        check(
            self.host == t.host
                && self.topology_digest == digest(t)?
                && self.rows.0.len() == t.pools.0.len(),
        )?;
        for (r, p) in self.rows.0.iter().zip(&t.pools.0) {
            check(
                r.pool == p.pool && r.axes.0.iter().map(|a| a.kind).eq(p.axes.0.iter().copied()),
            )?;
        }
        Ok(())
    }
}
nested!(PoolCharge,{pool:PoolId,axes:List<ResourceAmount,7>},|v:&PoolCharge|{
    ordered_by(&v.axes.0,|a|a.kind)?; if v.axes.0.is_empty(){return Err(Error::Invalid)} Ok(())
});
record!(ResourceClaim,12,{host:HostId,topology_digest:Digest,pools:List<PoolCharge,16>},|v:&ResourceClaim|{
    ordered_by(&v.pools.0,|p|p.pool)?; if v.pools.0.is_empty(){return Err(Error::Invalid)}
    let mut kinds=Vec::new();
    for p in &v.pools.0 {for a in &p.axes.0 {check(!kinds.contains(&a.kind))?; kinds.push(a.kind)}}
    Ok(())
});
impl ResourceClaim {
    pub fn amounts(&self) -> impl Iterator<Item = &ResourceAmount> {
        self.pools.0.iter().flat_map(|p| p.axes.0.iter())
    }
}
pub fn validate_plan(t: &ResourceTopology, c: &ResourceClaim) -> Result<()> {
    t.validate()?;
    c.validate()?;
    check(t.host == c.host && digest(t)? == c.topology_digest)?;
    for p in &c.pools.0 {
        let descriptor = t
            .pools
            .0
            .iter()
            .find(|d| d.pool == p.pool)
            .ok_or(Error::Binding)?;
        check(p.axes.0.iter().all(|a| descriptor.axes.0.contains(&a.kind)))?;
    }
    Ok(())
}
nested!(AxisBounds,{kind:ResourceKind,unit:Unit,min:u64,max:u64},|v:&AxisBounds|{
    if v.unit!=v.kind.unit() || v.min==0 || v.min>v.max || v.max>v.kind.max(){return Err(Error::Invalid)} Ok(())
});
record!(ResourceBounds,13,{axes:List<AxisBounds,7>},|v:&ResourceBounds|ordered_by(&v.axes.0,|a|a.kind));
impl ResourceBounds {
    pub fn satisfied_by(&self, c: &ResourceClaim) -> Result<bool> {
        self.validate()?;
        c.validate()?;
        Ok(self.axes.0.len() == c.amounts().count()
            && self.axes.0.iter().all(|b| {
                c.amounts()
                    .any(|a| a.kind == b.kind && a.amount >= b.min && a.amount <= b.max)
            }))
    }
    /// Bounds are an exact kind-set; each narrower range lies inside the outer range.
    pub fn within(&self, outer: &Self) -> Result<bool> {
        self.validate()?;
        outer.validate()?;
        Ok(self.axes.0.len() == outer.axes.0.len()
            && self
                .axes
                .0
                .iter()
                .zip(&outer.axes.0)
                .all(|(a, b)| a.kind == b.kind && a.min >= b.min && a.max <= b.max))
    }
    pub fn supported_by(&self, outer: &Self) -> Result<bool> {
        self.validate()?;
        outer.validate()?;
        Ok(self.axes.0.iter().all(|a| {
            outer
                .axes
                .0
                .iter()
                .any(|b| a.kind == b.kind && a.min >= b.min && a.max <= b.max)
        }))
    }
}
record!(ResourceInventory,39,{issuer:AuthorityId,worker:WorkerId,host:HostId,generation:u64,validity:Validity,topology:ResourceTopology},|v:&ResourceInventory|{
    positive(v.generation)?; check(v.host==v.topology.host)
});
impl ResourceInventory {
    pub fn bind_claim(&self, c: &ResourceClaim) -> Result<()> {
        self.validate()?;
        validate_plan(&self.topology, c)
    }
}
nested!(ChargeRow,{grid:ServiceId,authority_epoch:u64,lease:LeaseId,invocation:InvocationId,fence:u64,claim:ResourceClaim},|v:&ChargeRow|{
    positive(v.authority_epoch)?; positive(v.fence)
});
impl ChargeRow {
    pub fn key(&self) -> (ServiceId, u64, LeaseId) {
        (self.grid, self.authority_epoch, self.lease)
    }
}
record!(ResourceLedgerView,53,{host:HostId,topology_digest:Digest,charges:List<ChargeRow,32>},|v:&ResourceLedgerView|{
    ordered_by(&v.charges.0,ChargeRow::key)?;
    for (i,c) in v.charges.0.iter().enumerate(){
        check(c.claim.host==v.host && c.claim.topology_digest==v.topology_digest)?;
        check(v.charges.0[..i].iter().all(|p|p.grid==c.grid && p.authority_epoch==c.authority_epoch && p.invocation!=c.invocation && p.fence!=c.fence))?;
    } Ok(())
});
impl ResourceLedgerView {
    pub fn bind(&self, t: &ResourceTopology) -> Result<()> {
        self.validate()?;
        t.validate()?;
        check(self.host == t.host && self.topology_digest == digest(t)?)?;
        for c in &self.charges.0 {
            validate_plan(t, &c.claim)?
        }
        Ok(())
    }
}
enumeration!(Occupancy { ExclusiveVacant=1, ExclusiveOccupied=2, Quota=3 });
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemainingStatus {
    Known { remaining: u64 },
    Unknown { reason: BudgetUnknownReason },
    Overcommitted { budget: u64 },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AxisRemaining {
    pub kind: ResourceKind,
    pub used: u64,
    pub status: RemainingStatus,
}
impl Field for AxisRemaining {
    fn write(&self, w: &mut Writer) -> Result<()> {
        check(self.used <= self.kind.max().checked_mul(32).ok_or(Error::Overflow)?)?;
        self.kind.write(w)?;
        self.used.write(w)?;
        match self.status {
            RemainingStatus::Known { remaining } => {
                check(
                    remaining <= self.kind.max()
                        && self.used.checked_add(remaining).ok_or(Error::Overflow)?
                            <= self.kind.max(),
                )?;
                1u8.write(w)?;
                0u8.write(w)?;
                remaining.write(w)
            }
            RemainingStatus::Unknown { reason } => {
                check(reason != BudgetUnknownReason::Known)?;
                2u8.write(w)?;
                reason.write(w)?;
                0u64.write(w)
            }
            RemainingStatus::Overcommitted { budget } => {
                check(budget <= self.kind.max() && self.used > budget)?;
                3u8.write(w)?;
                0u8.write(w)?;
                budget.write(w)
            }
        }
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let kind = ResourceKind::read(r)?;
        let used = u64::read(r)?;
        let tag = u8::read(r)?;
        let reason = BudgetUnknownReason::read(r)?;
        let value = u64::read(r)?;
        let status = match tag {
            1 if reason == BudgetUnknownReason::Known => {
                RemainingStatus::Known { remaining: value }
            }
            2 if reason != BudgetUnknownReason::Known && value == 0 => {
                RemainingStatus::Unknown { reason }
            }
            3 if reason == BudgetUnknownReason::Known => {
                RemainingStatus::Overcommitted { budget: value }
            }
            _ => return Err(Error::Invalid),
        };
        let out = Self { kind, used, status };
        nested_bytes(&out)?;
        Ok(out)
    }
}
nested!(PoolRemaining,{pool:PoolId,mode:PoolMode,active_count:u16,occupancy:Occupancy,axes:List<AxisRemaining,7>},|v:&PoolRemaining|{
    ordered_by(&v.axes.0,|a|a.kind)?; check(!v.axes.0.is_empty() && v.active_count<=32)?;
    check(match v.mode{
        PoolMode::Exclusive=>matches!((v.active_count,v.occupancy),(0,Occupancy::ExclusiveVacant)|(1,Occupancy::ExclusiveOccupied)),
        PoolMode::Quota=>v.occupancy==Occupancy::Quota
    })
});
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remaining {
    pub pools: List<PoolRemaining, 16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChargeDenial {
    LedgerFull,
    HostOvercommitted {
        pool: PoolId,
        kind: ResourceKind,
    },
    ExclusiveOccupied {
        pool: PoolId,
    },
    UnknownBudget {
        pool: PoolId,
        kind: ResourceKind,
        reason: BudgetUnknownReason,
    },
    Insufficient {
        pool: PoolId,
        kind: ResourceKind,
        requested: u64,
        remaining: u64,
    },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChargeDecision {
    Fits,
    Denied(ChargeDenial),
}
pub fn remaining(
    t: &ResourceTopology,
    b: &ResourceBudget,
    l: &ResourceLedgerView,
) -> Result<Remaining> {
    b.bind(t)?;
    l.bind(t)?;
    let mut pools = Vec::new();
    for (p, br) in t.pools.0.iter().zip(&b.rows.0) {
        let mut axes = Vec::new();
        let count = l
            .charges
            .0
            .iter()
            .filter(|r| r.claim.pools.0.iter().any(|c| c.pool == p.pool))
            .count();
        if p.mode == PoolMode::Exclusive && count > 1 {
            return Err(Error::Binding);
        }
        for a in &br.axes.0 {
            let mut used = 0u64;
            for c in &l.charges.0 {
                for pc in &c.claim.pools.0 {
                    if pc.pool == p.pool {
                        for x in &pc.axes.0 {
                            if x.kind == a.kind {
                                used = used.checked_add(x.amount).ok_or(Error::Overflow)?
                            }
                        }
                    }
                }
            }
            let status = if a.state == BudgetState::Unknown {
                RemainingStatus::Unknown { reason: a.reason }
            } else if used > a.value {
                RemainingStatus::Overcommitted { budget: a.value }
            } else {
                RemainingStatus::Known {
                    remaining: a.value - used,
                }
            };
            axes.push(AxisRemaining {
                kind: a.kind,
                used,
                status,
            });
        }
        pools.push(PoolRemaining {
            pool: p.pool,
            mode: p.mode,
            active_count: u16::try_from(count).map_err(|_| Error::Overflow)?,
            occupancy: match (p.mode, count) {
                (PoolMode::Exclusive, 0) => Occupancy::ExclusiveVacant,
                (PoolMode::Exclusive, _) => Occupancy::ExclusiveOccupied,
                _ => Occupancy::Quota,
            },
            axes: List(axes),
        });
    }
    Ok(Remaining { pools: List(pools) })
}
pub fn can_charge(
    t: &ResourceTopology,
    b: &ResourceBudget,
    l: &ResourceLedgerView,
    c: &ResourceClaim,
) -> Result<ChargeDecision> {
    validate_plan(t, c)?;
    let rem = remaining(t, b, l)?;
    for p in &c.pools.0 {
        let r = rem
            .pools
            .0
            .iter()
            .find(|r| r.pool == p.pool)
            .ok_or(Error::Binding)?;
        for a in &p.axes.0 {
            let x = r
                .axes
                .0
                .iter()
                .find(|x| x.kind == a.kind)
                .ok_or(Error::Binding)?;
            x.used.checked_add(a.amount).ok_or(Error::Overflow)?;
        }
    }
    for p in &rem.pools.0 {
        for a in &p.axes.0 {
            if matches!(a.status, RemainingStatus::Overcommitted { .. }) {
                return Ok(ChargeDecision::Denied(ChargeDenial::HostOvercommitted {
                    pool: p.pool,
                    kind: a.kind,
                }));
            }
        }
    }
    if l.charges.0.len() == 32 {
        return Ok(ChargeDecision::Denied(ChargeDenial::LedgerFull));
    }
    for p in &c.pools.0 {
        let r = rem
            .pools
            .0
            .iter()
            .find(|r| r.pool == p.pool)
            .ok_or(Error::Binding)?;
        if r.occupancy == Occupancy::ExclusiveOccupied {
            return Ok(ChargeDecision::Denied(ChargeDenial::ExclusiveOccupied {
                pool: p.pool,
            }));
        }
    }
    for p in &c.pools.0 {
        let r = rem
            .pools
            .0
            .iter()
            .find(|r| r.pool == p.pool)
            .ok_or(Error::Binding)?;
        for a in &p.axes.0 {
            let x = r
                .axes
                .0
                .iter()
                .find(|x| x.kind == a.kind)
                .ok_or(Error::Binding)?;
            match x.status {
                RemainingStatus::Unknown { reason } => {
                    return Ok(ChargeDecision::Denied(ChargeDenial::UnknownBudget {
                        pool: p.pool,
                        kind: a.kind,
                        reason,
                    }))
                }
                RemainingStatus::Known { remaining } if a.amount > remaining => {
                    return Ok(ChargeDecision::Denied(ChargeDenial::Insufficient {
                        pool: p.pool,
                        kind: a.kind,
                        requested: a.amount,
                        remaining,
                    }))
                }
                _ => {}
            }
        }
    }
    Ok(ChargeDecision::Fits)
}
pub fn merge_charges(g: &ResourceLedgerView, n: &ResourceLedgerView) -> Result<ResourceLedgerView> {
    g.validate()?;
    n.validate()?;
    check(g.host == n.host && g.topology_digest == n.topology_digest)?;
    let mut out = Vec::<ChargeRow>::new();
    let (mut i, mut j) = (0, 0);
    while i < g.charges.0.len() || j < n.charges.0.len() {
        let r = match (g.charges.0.get(i), n.charges.0.get(j)) {
            (Some(a), Some(b)) => match a.key().cmp(&b.key()) {
                core::cmp::Ordering::Less => {
                    i += 1;
                    a
                }
                core::cmp::Ordering::Greater => {
                    j += 1;
                    b
                }
                core::cmp::Ordering::Equal => {
                    check(a == b)?;
                    i += 1;
                    j += 1;
                    a
                }
            },
            (Some(a), None) => {
                i += 1;
                a
            }
            (None, Some(b)) => {
                j += 1;
                b
            }
            _ => break,
        };
        if out.len() == 32 {
            return Err(Error::Limit);
        }
        check(out.iter().all(|a| {
            a.grid == r.grid
                && a.authority_epoch == r.authority_epoch
                && a.invocation != r.invocation
                && a.fence != r.fence
        }))?;
        out.push(r.clone());
    }
    let merged = ResourceLedgerView {
        host: g.host,
        topology_digest: g.topology_digest,
        charges: List(out),
    };
    merged.validate()?;
    Ok(merged)
}
