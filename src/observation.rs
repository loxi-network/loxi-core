use crate::canon::{
    check, enumeration, nested, ordered_by, positive, record, Field, Reader, Result, Writer,
};
use crate::*;

nested!(ObservationValue,{state:BudgetState,reason:BudgetUnknownReason,quantity:u64,provenance:Option<Digest>},|v:&ObservationValue|{
    check(match v.state{
        BudgetState::Known=>v.reason==BudgetUnknownReason::Known && v.provenance.is_some(),
        BudgetState::Unknown=>v.reason!=BudgetUnknownReason::Known && v.quantity==0
    })
});
nested!(AxisEvidence,{kind:ResourceKind,physical:ObservationValue,observed:ObservationValue,authorized:ObservationValue,enforceable:ObservationValue,safe_envelope:ObservationValue},|v:&AxisEvidence|{
    for x in [&v.physical,&v.observed,&v.authorized,&v.enforceable,&v.safe_envelope]{
        if x.quantity>v.kind.max(){return Err(Error::Invalid)}
    }Ok(())
});
nested!(PoolEvidence,{pool:PoolId,axes:List<AxisEvidence,7>},|v:&PoolEvidence|{
    ordered_by(&v.axes.0,|a|a.kind)?;check(!v.axes.0.is_empty())
});
enumeration!(ChargeState{Confirmed=1,Intent=2,Running=3,CancelRequested=4,Unknown=5,Quarantined=6,StoppedAwaitReceipt=7});
nested!(ChargeStatus,{grid:ServiceId,authority_epoch:u64,lease:LeaseId,state:ChargeState},|v:&ChargeStatus|positive(v.authority_epoch));
impl ChargeStatus {
    pub fn key(&self) -> (ServiceId, u64, LeaseId) {
        (self.grid, self.authority_epoch, self.lease)
    }
}
record!(NodeSnapshot,58,{host:HostId,worker:WorkerId,grid:ServiceId,authority_epoch:u64,epoch:EpochId,report:ReportId,connection:ConnectionId,seq:u64,
    custody_rev:u64,topology_digest:Digest,node_policy_rev:u64,node_policy_digest:Digest,started_ms:u64,finished_ms:u64,expires_ms:u64,remaining_local_ttl_ms:u32,
    budget:ResourceBudget,evidence:List<PoolEvidence,16>,charges:ResourceLedgerView,charges_digest:Digest,states:List<ChargeStatus,32>,remaining:List<PoolRemaining,16>},|v:&NodeSnapshot|{
    for x in [v.authority_epoch,v.seq,v.custody_rev,v.node_policy_rev,v.started_ms,v.finished_ms,v.expires_ms]{positive(x)?}
    check(v.started_ms<=v.finished_ms && v.expires_ms==v.started_ms.checked_add(5000).ok_or(Error::Overflow)? && v.finished_ms<v.expires_ms
        && v.remaining_local_ttl_ms>0 && u64::from(v.remaining_local_ttl_ms)<=v.expires_ms-v.finished_ms)?;
    ordered_by(&v.evidence.0,|p|p.pool)?;ordered_by(&v.remaining.0,|p|p.pool)?;ordered_by(&v.states.0,ChargeStatus::key)?;
    check(v.budget.host==v.host && v.budget.topology_digest==v.topology_digest && v.charges.host==v.host && v.charges.topology_digest==v.topology_digest
        && v.charges_digest==digest(&v.charges)? && v.states.0.len()==v.charges.charges.0.len())?;
    for (s,c) in v.states.0.iter().zip(&v.charges.charges.0){check(s.key()==c.key() && s.grid==v.grid && s.authority_epoch==v.authority_epoch)?}
    Ok(())
});
impl NodeSnapshot {
    pub fn live(&self, now: u64) -> Result<()> {
        self.validate()?;
        if now < self.finished_ms || now >= self.expires_ms {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn bind(&self, i: &ResourceInventory) -> Result<()> {
        self.validate()?;
        i.validate()?;
        check(
            self.host == i.host
                && self.worker == i.worker
                && self.topology_digest == digest(&i.topology)?,
        )?;
        self.budget.bind(&i.topology)?;
        self.charges.bind(&i.topology)?;
        check(self.evidence.0.len() == self.budget.rows.0.len())?;
        for (p, b) in self.evidence.0.iter().zip(&self.budget.rows.0) {
            check(p.pool == b.pool && p.axes.0.len() == b.axes.0.len())?;
            for (a, r) in p.axes.0.iter().zip(&b.axes.0) {
                check(a.kind == r.kind)?;
                let sources = [&a.physical, &a.authorized, &a.enforceable, &a.safe_envelope];
                if let Some(x) = sources.iter().find(|x| x.state == BudgetState::Unknown) {
                    check(r.state == BudgetState::Unknown && r.reason == x.reason && r.value == 0)?;
                } else {
                    check(
                        r.state == BudgetState::Known
                            && r.value
                                == sources
                                    .iter()
                                    .map(|x| x.quantity)
                                    .min()
                                    .ok_or(Error::Binding)?,
                    )?;
                }
            }
        }
        check(self.remaining == remaining(&i.topology, &self.budget, &self.charges)?.pools)
    }
}
nested!(ExecutorRef,{executor:ExecutorId,descriptor_digest:Digest},|_:&ExecutorRef|Ok(()));
record!(WorkerAnnouncement,18,{host:HostId,worker:WorkerId,grid:ServiceId,authority_epoch:u64,epoch:EpochId,report:ReportId,connection:ConnectionId,seq:u64,
    inventory_digest:Digest,topology_digest:Digest,node_policy_rev:u64,node_policy_digest:Digest,executors:List<ExecutorRef,16>,snapshot_digest:Digest},|v:&WorkerAnnouncement|{
    positive(v.authority_epoch)?;positive(v.seq)?;positive(v.node_policy_rev)?;
    ordered_by(&v.executors.0,|e|e.executor)
});
impl WorkerAnnouncement {
    pub fn bind(&self, i: &ResourceInventory, s: &NodeSnapshot) -> Result<()> {
        self.validate()?;
        s.bind(i)?;
        check(
            self.host == s.host
                && self.worker == s.worker
                && self.grid == s.grid
                && self.authority_epoch == s.authority_epoch
                && self.epoch == s.epoch
                && self.report == s.report
                && self.connection == s.connection
                && self.seq == s.seq
                && self.inventory_digest == digest(i)?
                && self.topology_digest == s.topology_digest
                && self.node_policy_rev == s.node_policy_rev
                && self.node_policy_digest == s.node_policy_digest
                && self.snapshot_digest == digest(s)?,
        )
    }
}
record!(RegistrationChallenge,59,{grid:ServiceId,authority_epoch:u64,host:HostId,worker:WorkerId,connection:ConnectionId,nonce:Digest,registry_rev:u64,validity:Validity},|v:&RegistrationChallenge|{
    positive(v.authority_epoch)?;positive(v.registry_rev)?;
    check(v.nonce.0!=[0;32] && v.validity.expires_ms.checked_sub(v.validity.issued_ms).ok_or(Error::Invalid)?<=MAX_OWNER_GRANT_TTL_MS)
});
record!(NodeReport,60,{challenge_digest:Digest,host:HostId,worker:WorkerId,grid:ServiceId,authority_epoch:u64,epoch:EpochId,report:ReportId,connection:ConnectionId,seq:u64,
    registry_rev:u64,announcement_digest:Digest,snapshot_digest:Digest,issued_ms:u64},|v:&NodeReport|{
    for x in [v.authority_epoch,v.seq,v.registry_rev,v.issued_ms]{positive(x)?} Ok(())
});
impl NodeReport {
    pub fn bind(
        &self,
        c: &RegistrationChallenge,
        a: &WorkerAnnouncement,
        i: &ResourceInventory,
        s: &NodeSnapshot,
    ) -> Result<()> {
        self.validate()?;
        c.validate()?;
        a.bind(i, s)?;
        c.validity.live(self.issued_ms, 0)?;
        check(
            self.challenge_digest == digest(c)?
                && self.host == c.host
                && self.worker == c.worker
                && self.grid == c.grid
                && self.authority_epoch == c.authority_epoch
                && self.connection == c.connection
                && self.registry_rev == c.registry_rev
                && self.host == a.host
                && self.worker == a.worker
                && self.grid == a.grid
                && self.authority_epoch == a.authority_epoch
                && self.epoch == a.epoch
                && self.report == a.report
                && self.connection == a.connection
                && self.seq == a.seq
                && self.announcement_digest == digest(a)?
                && self.snapshot_digest == digest(s)?
                && s.finished_ms <= self.issued_ms
                && self.issued_ms < s.expires_ms,
        )
    }
}
enumeration!(Eligibility{Unknown=1,Eligible=2,Quarantined=3,Offline=4});
record!(GridObservation,19,{host:HostId,worker:WorkerId,grid:ServiceId,authority_epoch:u64,epoch:EpochId,report:ReportId,connection:ConnectionId,seq:u64,registry_rev:u64,
    node_report_digest:Digest,announcement_digest:Digest,inventory_digest:Digest,snapshot_digest:Digest,authenticated_until_ms:u64,revocation_until_ms:u64,
    reported_ms:u64,heartbeat_ms:u64,observed_ms:u64,eligibility:Eligibility},|v:&GridObservation|{
    for x in [v.authority_epoch,v.seq,v.registry_rev,v.authenticated_until_ms,v.revocation_until_ms,v.reported_ms,v.heartbeat_ms,v.observed_ms]{positive(x)?}
    check(v.reported_ms<=v.heartbeat_ms && v.heartbeat_ms<=v.observed_ms)?;
    if v.eligibility==Eligibility::Eligible {check(v.authenticated_until_ms>v.observed_ms && v.revocation_until_ms>v.observed_ms)?} Ok(())
});
impl GridObservation {
    pub fn live(&self, now: u64, report_ttl: u64, heartbeat_ttl: u64) -> Result<()> {
        self.validate()?;
        if report_ttl == 0
            || report_ttl > MAX_TTL_MS
            || heartbeat_ttl == 0
            || heartbeat_ttl > MAX_HEARTBEAT_TTL_MS
            || now < self.observed_ms
            || now >= self.authenticated_until_ms
            || now >= self.revocation_until_ms
            || now
                >= self
                    .reported_ms
                    .checked_add(report_ttl)
                    .ok_or(Error::Overflow)?
            || now
                >= self
                    .heartbeat_ms
                    .checked_add(heartbeat_ttl)
                    .ok_or(Error::Overflow)?
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn bind(
        &self,
        r: &NodeReport,
        c: &RegistrationChallenge,
        a: &WorkerAnnouncement,
        i: &ResourceInventory,
        s: &NodeSnapshot,
    ) -> Result<()> {
        self.validate()?;
        r.bind(c, a, i, s)?;
        check(
            self.host == r.host
                && self.worker == r.worker
                && self.grid == r.grid
                && self.authority_epoch == r.authority_epoch
                && self.epoch == r.epoch
                && self.report == r.report
                && self.connection == r.connection
                && self.seq == r.seq
                && self.registry_rev == r.registry_rev
                && self.node_report_digest == digest(r)?
                && self.announcement_digest == digest(a)?
                && self.inventory_digest == digest(i)?
                && self.snapshot_digest == digest(s)?
                && self.reported_ms == r.issued_ms,
        )
    }
}
