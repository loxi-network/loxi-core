#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

mod canon;
mod contract;
mod identity;
mod lifecycle;

pub use canon::{decode, digest, encode, Canonical, Error, MAX_FRAME_BYTES};
pub use contract::*;
pub use identity::*;
pub use lifecycle::*;
