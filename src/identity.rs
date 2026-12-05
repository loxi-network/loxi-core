use crate::canon::{enumeration, record, Bounded, Field, Reader, Result, Text, Writer};
use crate::Error;

pub use crate::canon::{Bounded as List, Text as Utf8};
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
impl Field for Digest {
    fn write(&self, w: &mut Writer) -> Result<()> {
        self.0.write(w)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(<[u8; 32]>::read(r)?))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name(pub Text<64>);
impl Name {
    pub fn new(s: &str) -> Result<Self> {
        Self::validate_bytes(s.as_bytes())?;
        Ok(Self(Text(s.into())))
    }
    fn validate(&self) -> Result<()> {
        Self::validate_bytes(self.0 .0.as_bytes())
    }
    fn validate_bytes(s: &[u8]) -> Result<()> {
        if s.is_empty()
            || s.len() > 64
            || !s[0].is_ascii_lowercase()
            || !s
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
impl Field for Name {
    fn write(&self, w: &mut Writer) -> Result<()> {
        self.validate()?;
        self.0.write(w)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let v = Self(Text::read(r)?);
        v.validate()?;
        Ok(v)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct QualifiedId {
    pub domain: Name,
    pub name: Name,
    pub version: u16,
}
impl Field for QualifiedId {
    fn write(&self, w: &mut Writer) -> Result<()> {
        if self.version == 0 {
            return Err(Error::Invalid);
        }
        self.domain.write(w)?;
        self.name.write(w)?;
        self.version.write(w)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let v = Self {
            domain: Name::read(r)?,
            name: Name::read(r)?,
            version: u16::read(r)?,
        };
        if v.version == 0 {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
}
macro_rules! opaque {
    ($($name:ident),+) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub [u8; 16]);
        impl Field for $name {
            fn write(&self, w: &mut Writer) -> Result<()> {
                if self.0 == [0;16] { return Err(Error::Invalid); }
                self.0.write(w)
            }
            fn read(r: &mut Reader<'_>) -> Result<Self> {
                let v = Self(<[u8;16]>::read(r)?);
                if v.0 == [0;16] { return Err(Error::Invalid); }
                Ok(v)
            }
        }
    )+};
}
opaque!(
    RequestId,
    LeaseId,
    WorkerId,
    HostId,
    ResourceId,
    EpochId,
    ReportId,
    GrantId,
    KeyId,
    AuthorityId,
    OwnerId,
    TicketId,
    ReceiptId,
    ConnectionId,
    ServiceId
);
enumeration!(OwnerKind { Service = 1, Client = 2 });
record!(Owner, 1, { authority: AuthorityId, kind: OwnerKind, subject: OwnerId }, |_: &Owner| Ok(()));
record!(IdempotencyKey, 2, { domain: Name, owner: Owner, request: RequestId }, |_: &IdempotencyKey| Ok(()));

/// UTC milliseconds. No wall clock is read by Core.
pub const MAX_TTL_MS: u64 = 300_000;
pub const MAX_SKEW_MS: u64 = 5_000;
record!(Validity, 3, { issued_ms: u64, expires_ms: u64 }, |v: &Validity| {
    let ttl = v.expires_ms.checked_sub(v.issued_ms).ok_or(Error::Invalid)?;
    if ttl == 0 || ttl > MAX_TTL_MS { return Err(Error::Invalid); }
    Ok(())
});
impl Validity {
    /// Expiry is exclusive, without grace. Skew only bounds future issuance.
    pub fn live(&self, now_ms: u64, skew_ms: u64) -> Result<()> {
        self.validate()?;
        if skew_ms > MAX_SKEW_MS
            || self.issued_ms > now_ms.checked_add(skew_ms).ok_or(Error::Overflow)?
            || now_ms >= self.expires_ms
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
record!(ProfileIdentity, 4, {
    schema: QualifiedId, artifact: Digest, descriptor: Digest,
    capabilities: Bounded<QualifiedId, 64>
}, |v: &ProfileIdentity| {
    v.capabilities.ordered()?;
    if v.capabilities.0.is_empty() || v.capabilities.0.iter().any(|c| c.domain != v.schema.domain) {
        return Err(Error::Binding);
    }
    Ok(())
});
record!(ProfileRef, 5, { schema: QualifiedId, identity: Digest }, |_: &ProfileRef| Ok(()));
impl ProfileIdentity {
    pub fn reference(&self) -> Result<ProfileRef> {
        Ok(ProfileRef {
            schema: self.schema.clone(),
            identity: crate::digest(self)?,
        })
    }
}
