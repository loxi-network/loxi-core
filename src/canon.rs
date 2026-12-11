//! Fixed-layout canonical binary contract. No dynamic schema or untyped values.
use alloc::{string::String, vec::Vec};
use sha2::{Digest as _, Sha256};

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
const HEADER: &[u8; 7] = b"LOXI\0\x03\x01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    Truncated,
    Trailing,
    Header,
    Type,
    Invalid,
    Order,
    Overflow,
    Binding,
}
pub(crate) type Result<T> = core::result::Result<T, Error>;

pub(crate) struct Writer(Vec<u8>);
impl Writer {
    pub(crate) fn put(&mut self, bytes: &[u8]) -> Result<()> {
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .ok_or(Error::Overflow)?
            > MAX_FRAME_BYTES
        {
            return Err(Error::Limit);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}
pub(crate) struct Reader<'a> {
    remaining: &'a [u8],
}
impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        if size > self.remaining.len() {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.remaining.split_at(size);
        self.remaining = tail;
        Ok(head)
    }
}
pub(crate) trait Field: Sized {
    fn write(&self, w: &mut Writer) -> Result<()>;
    fn read(r: &mut Reader<'_>) -> Result<Self>;
}
// Sealed: only protocol-owned types can claim a wire tag.
#[allow(private_bounds)]
pub trait Canonical: Field {
    const TAG: u16;
}
pub fn encode<T: Canonical>(value: &T) -> Result<Vec<u8>> {
    let mut w = Writer(Vec::new());
    w.put(HEADER)?;
    T::TAG.write(&mut w)?;
    value.write(&mut w)?;
    Ok(w.0)
}
pub fn decode<T: Canonical>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::Limit);
    }
    let mut r = Reader { remaining: bytes };
    if r.take(HEADER.len())? != HEADER {
        return Err(Error::Header);
    }
    if u16::read(&mut r)? != T::TAG {
        return Err(Error::Type);
    }
    let value = T::read(&mut r)?;
    if !r.remaining.is_empty() {
        return Err(Error::Trailing);
    }
    Ok(value)
}
pub fn digest<T: Canonical>(value: &T) -> Result<crate::Digest> {
    Ok(crate::Digest(Sha256::digest(encode(value)?).into()))
}
macro_rules! integer {
    ($($t:ty),+) => {$(
        impl Field for $t {
            fn write(&self, w: &mut Writer) -> Result<()> { w.put(&self.to_be_bytes()) }
            fn read(r: &mut Reader<'_>) -> Result<Self> {
                let bytes = r.take(core::mem::size_of::<Self>())?;
                Ok(Self::from_be_bytes(bytes.try_into().map_err(|_| Error::Truncated)?))
            }
        }
    )+};
}
integer!(u8, u16, u32, u64);
impl Field for bool {
    fn write(&self, w: &mut Writer) -> Result<()> {
        u8::from(*self).write(w)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        match u8::read(r)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Invalid),
        }
    }
}
impl<const N: usize> Field for [u8; N] {
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.put(self)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        r.take(N)?.try_into().map_err(|_| Error::Truncated)
    }
}
impl<T: Field> Field for Option<T> {
    fn write(&self, w: &mut Writer) -> Result<()> {
        match self {
            None => 0u8.write(w),
            Some(v) => {
                1u8.write(w)?;
                v.write(w)
            }
        }
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        match u8::read(r)? {
            0 => Ok(None),
            1 => Ok(Some(T::read(r)?)),
            _ => Err(Error::Invalid),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bounded<T, const N: usize>(pub Vec<T>);
impl<T: Field, const N: usize> Field for Bounded<T, N> {
    fn write(&self, w: &mut Writer) -> Result<()> {
        if self.0.len() > N {
            return Err(Error::Limit);
        }
        u16::try_from(self.0.len())
            .map_err(|_| Error::Limit)?
            .write(w)?;
        for v in &self.0 {
            v.write(w)?;
        }
        Ok(())
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let len = u16::read(r)? as usize;
        if len > N || len > r.remaining.len() {
            return Err(Error::Limit);
        }
        // Never reserve from an untrusted declared length.
        let mut values = Vec::new();
        for _ in 0..len {
            values.push(T::read(r)?);
        }
        Ok(Self(values))
    }
}
impl<T: Ord, const N: usize> Bounded<T, N> {
    pub(crate) fn ordered(&self) -> Result<()> {
        if self.0.windows(2).any(|w| w[0] >= w[1]) {
            Err(Error::Order)
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Text<const N: usize>(pub String);
impl<const N: usize> Field for Text<N> {
    fn write(&self, w: &mut Writer) -> Result<()> {
        if self.0.len() > N {
            return Err(Error::Limit);
        }
        u16::try_from(self.0.len())
            .map_err(|_| Error::Limit)?
            .write(w)?;
        w.put(self.0.as_bytes())
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let len = u16::read(r)? as usize;
        if len > N {
            return Err(Error::Limit);
        }
        let s = core::str::from_utf8(r.take(len)?).map_err(|_| Error::Invalid)?;
        Ok(Self(String::from(s)))
    }
}
macro_rules! record {
    ($name:ident, $tag:expr, {$($field:ident: $ty:ty),+ $(,)?}, $check:expr) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty),+ }
        impl $name {
            fn validate_shape(&self) -> $crate::canon::Result<()> { ($check)(self) }
            /// Checks the full nested value, including its canonical encoding bounds.
            pub fn validate(&self) -> $crate::canon::Result<()> {
                $crate::canon::encode(self).map(|_| ())
            }
        }
        impl $crate::canon::Field for $name {
            fn write(&self, w: &mut $crate::canon::Writer) -> $crate::canon::Result<()> {
                $(self.$field.write(w)?;)+
                self.validate_shape()
            }
            fn read(r: &mut $crate::canon::Reader<'_>) -> $crate::canon::Result<Self> {
                let v = Self { $($field: <$ty>::read(r)?),+ };
                v.validate_shape()?;
                Ok(v)
            }
        }
        impl $crate::canon::Canonical for $name { const TAG: u16 = $tag; }
    };
}
macro_rules! enumeration {
    ($name:ident {$($variant:ident = $n:literal),+ $(,)?}) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }
        impl $crate::canon::Field for $name {
            fn write(&self, w: &mut $crate::canon::Writer) -> $crate::canon::Result<()> {
                let code: u8 = match self { $(Self::$variant => $n),+ };
                code.write(w)
            }
            fn read(r: &mut $crate::canon::Reader<'_>) -> $crate::canon::Result<Self> {
                match u8::read(r)? { $($n => Ok(Self::$variant)),+, _ => Err($crate::Error::Invalid) }
            }
        }
    };
}
// Nested fields share the exact read/write validator, without a wire tag.
macro_rules! nested {
    ($name:ident, {$($field:ident: $ty:ty),+ $(,)?}, $check:expr) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty),+ }
        impl Field for $name {
            fn write(&self, w: &mut Writer) -> Result<()> {
                $(self.$field.write(w)?;)+
                ($check)(self)
            }
            fn read(r: &mut Reader<'_>) -> Result<Self> {
                let v = Self { $($field: <$ty>::read(r)?),+ };
                ($check)(&v)?;
                Ok(v)
            }
        }
    };
}
pub(crate) fn nested_bytes<T: Field>(value: &T) -> Result<Vec<u8>> {
    let mut w = Writer(Vec::new());
    value.write(&mut w)?;
    Ok(w.0)
}
pub(crate) fn check(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Binding)
    }
}
pub(crate) fn positive(value: u64) -> Result<()> {
    if value > 0 {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}
pub(crate) fn ordered_by<T, K: Ord>(values: &[T], key: impl Fn(&T) -> K) -> Result<()> {
    if values.windows(2).any(|w| key(&w[0]) >= key(&w[1])) {
        Err(Error::Order)
    } else {
        Ok(())
    }
}
pub(crate) use {enumeration, nested, record};
