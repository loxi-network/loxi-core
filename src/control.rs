use crate::canon::{
    check, enumeration, nested, nested_bytes, ordered_by, positive, record, Field, Reader, Result,
    Writer,
};
use crate::*;
use alloc::vec::Vec;

enumeration!(ControlRole{
    RegistrationChallenge=1,NodeReport=2,ExecutionAuthorization=3,GridObservation=4,ConfirmRequest=5,NodeConfirmation=6,
    StartCommand=7,CancelCommand=8,StopAck=9,Reconcile=10,NoDispatch=11,SettlementReceipt=12,RecoveryFenceRequest=13,ExecutionBarrier=14
});
nested!(ControlContext,{role:ControlRole,issuer:AuthorityId,key:KeyId,algorithm:SignatureAlgorithm,grid:ServiceId,authority_epoch:u64,
    host:HostId,sender:ServiceId,recipient:ServiceId,nonce:Digest,validity:Validity},|v:&ControlContext|{
    positive(v.authority_epoch)?;check(v.nonce.0!=[0;32])
});
/// The body is selected by role; no nested dynamic type or alternate codec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlBody {
    RegistrationChallenge(RegistrationChallenge),
    NodeReport(NodeReport),
    ExecutionAuthorization(ExecutionAuthorization),
    GridObservation(GridObservation),
    ConfirmRequest(ConfirmRequest),
    NodeConfirmation(NodeConfirmation),
    StartCommand(StartCommand),
    CancelCommand(CancelCommand),
    TerminalAck(TerminalAck),
    Reconciliation(Reconciliation),
    NoDispatchProof(NoDispatchProof),
    SettlementReceipt(SettlementReceipt),
    RecoveryFenceRequest(RecoveryFenceRequest),
    ExecutionBarrier(ExecutionBarrier),
}
macro_rules! control_bodies {
    ($($variant:ident:$role:ident:$ty:ty),+ $(,)?) => {
        impl ControlBody{
            pub fn role(&self)->ControlRole{match self{$(Self::$variant(_)=>ControlRole::$role),+}}
            fn write(&self,w:&mut Writer)->Result<()>{match self{$(Self::$variant(v)=>v.write(w)),+}}
            fn read(role:ControlRole,r:&mut Reader<'_>)->Result<Self>{
                match role{$(ControlRole::$role=>Ok(Self::$variant(<$ty>::read(r)?))),+}
            }
        }
    }
}
control_bodies!(
    RegistrationChallenge:RegistrationChallenge:RegistrationChallenge,NodeReport:NodeReport:NodeReport,
    ExecutionAuthorization:ExecutionAuthorization:ExecutionAuthorization,GridObservation:GridObservation:GridObservation,
    ConfirmRequest:ConfirmRequest:ConfirmRequest,NodeConfirmation:NodeConfirmation:NodeConfirmation,StartCommand:StartCommand:StartCommand,
    CancelCommand:CancelCommand:CancelCommand,TerminalAck:StopAck:TerminalAck,Reconciliation:Reconcile:Reconciliation,
    NoDispatchProof:NoDispatch:NoDispatchProof,SettlementReceipt:SettlementReceipt:SettlementReceipt,RecoveryFenceRequest:RecoveryFenceRequest:RecoveryFenceRequest,ExecutionBarrier:ExecutionBarrier:ExecutionBarrier
);
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlMessage {
    pub context: ControlContext,
    pub body: ControlBody,
}
impl ControlMessage {
    fn validate_shape(&self) -> Result<()> {
        let c = &self.context;
        check(c.role == self.body.role())?;
        let binding = |grid, epoch, host| {
            check(c.grid == grid && c.authority_epoch == epoch && c.host == host)
        };
        let correlation = |r: &LeaseCorrelation| {
            binding(
                r.placement.grid,
                r.placement.authority_epoch,
                r.placement.host,
            )
        };
        match &self.body {
            ControlBody::RegistrationChallenge(v) => {
                binding(v.grid, v.authority_epoch, v.host)?;
                check(c.nonce == v.nonce && c.validity == v.validity)
            }
            ControlBody::NodeReport(v) => {
                binding(v.grid, v.authority_epoch, v.host)?;
                check(v.issued_ms <= c.validity.issued_ms)
            }
            ControlBody::ExecutionAuthorization(v) => {
                binding(v.grid, v.authority_epoch, v.host)?;
                check(c.issuer == v.issuer)
            }
            ControlBody::GridObservation(v) => {
                binding(v.grid, v.authority_epoch, v.host)?;
                check(v.observed_ms <= c.validity.issued_ms)
            }
            ControlBody::ConfirmRequest(v) => {
                correlation(&v.correlation)?;
                check(c.validity.expires_ms <= v.deadline_ms)
            }
            ControlBody::NodeConfirmation(v) => {
                correlation(&v.correlation)?;
                check(v.committed_ms <= c.validity.issued_ms)
            }
            ControlBody::StartCommand(v) => {
                correlation(&v.correlation)?;
                check(c.validity.expires_ms <= v.dispatch_deadline_ms)
            }
            ControlBody::CancelCommand(v) => correlation(&v.correlation),
            ControlBody::TerminalAck(v) => {
                correlation(&v.correlation)?;
                check(v.stopped_ms <= c.validity.issued_ms)
            }
            ControlBody::Reconciliation(v) => {
                correlation(&v.correlation)?;
                check(v.stopped_ms <= c.validity.issued_ms)
            }
            ControlBody::NoDispatchProof(v) => {
                correlation(&v.correlation)?;
                check(v.stopped_ms <= c.validity.issued_ms)
            }
            ControlBody::SettlementReceipt(v) => {
                correlation(&v.correlation)?;
                check(v.settled_ms <= c.validity.issued_ms)
            }
            ControlBody::RecoveryFenceRequest(v) => correlation(&v.correlation),
            ControlBody::ExecutionBarrier(v) => {
                correlation(&v.correlation)?;
                check(v.barrier_ms <= c.validity.issued_ms)
            }
        }
    }
    pub fn validate(&self) -> Result<()> {
        encode(self).map(|_| ())
    }
}
impl Field for ControlMessage {
    fn write(&self, w: &mut Writer) -> Result<()> {
        self.context.write(w)?;
        self.body.write(w)?;
        self.validate_shape()
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let context = ControlContext::read(r)?;
        let body = ControlBody::read(context.role, r)?;
        let v = Self { context, body };
        v.validate_shape()?;
        Ok(v)
    }
}
impl Canonical for ControlMessage {
    const TAG: u16 = 70;
}
record!(SignedControl,71,{message:ControlMessage,signature:Signature},|v:&SignedControl|v.signature.shape(v.message.context.algorithm));
/// Domain signatures use encode(body). Control signatures have an independent
/// prefix and typed role/scope; no cryptography or trust decision is made here.
pub fn control_signing_bytes(m: &ControlMessage) -> Result<Vec<u8>> {
    let bytes = encode(m)?;
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Limit)?;
    let prefix = b"LOXI-GRID-CONTROL\0\x03";
    let total = prefix
        .len()
        .checked_add(1 + 16 + 8 + 4)
        .and_then(|n| n.checked_add(bytes.len()))
        .ok_or(Error::Overflow)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(prefix);
    out.extend_from_slice(&nested_bytes(&m.context.role)?);
    out.extend_from_slice(&m.context.grid.0);
    out.extend_from_slice(&m.context.authority_epoch.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(out)
}
record!(ControlScope,72,{issuer:AuthorityId,key:KeyId,algorithm:SignatureAlgorithm,role:ControlRole,grid:ServiceId,authority_epoch:u64,
    host:HostId,sender:ServiceId,recipient:ServiceId},|v:&ControlScope|positive(v.authority_epoch));
impl ControlScope {
    pub fn matches(&self, c: &ControlContext) -> Result<bool> {
        self.validate()?;
        nested_bytes(c)?;
        Ok(self.issuer == c.issuer
            && self.key == c.key
            && self.algorithm == c.algorithm
            && self.role == c.role
            && self.grid == c.grid
            && self.authority_epoch == c.authority_epoch
            && self.host == c.host
            && self.sender == c.sender
            && self.recipient == c.recipient)
    }
}
/// Trusted configuration list for one physical host. No wildcard or duplicate scope.
/// Storage, enrollment and actual key authorization belong to the verifier.
pub fn validate_control_scopes(host: HostId, scopes: &List<ControlScope, 64>) -> Result<()> {
    nested_bytes(&host)?;
    nested_bytes(scopes)?;
    ordered_by(&scopes.0, |s| {
        (
            s.issuer,
            s.key,
            s.algorithm,
            s.role,
            s.grid,
            s.authority_epoch,
            s.host,
            s.sender,
            s.recipient,
        )
    })?;
    check(scopes.0.iter().all(|s| s.host == host))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ControlReplayKey {
    pub issuer: AuthorityId,
    pub nonce: Digest,
}
impl ControlMessage {
    pub fn replay_key(&self) -> Result<ControlReplayKey> {
        self.validate()?;
        Ok(ControlReplayKey {
            issuer: self.context.issuer,
            nonce: self.context.nonce,
        })
    }
}
/// First processing verifies the exact signed bytes, registered scope and live
/// authority, including exclusive context validity and actual scope. Historical
/// evidence is authenticated under a separately authorized current status/recovery
/// gate and original scope, not by accepting an expired command as fresh.
pub trait ControlVerifier {
    type VerifiedControl;
    type Failure;
    fn verify(
        &self,
        message: &SignedControl,
        now_ms: u64,
    ) -> core::result::Result<Self::VerifiedControl, Self::Failure>;
}
