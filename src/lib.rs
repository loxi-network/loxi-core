#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

mod canon;
mod contract;
mod control;
mod identity;
mod lifecycle;
mod manifest;
mod observation;
mod resource;

pub use canon::{decode, digest, encode, Canonical, Error, MAX_FRAME_BYTES};
pub use contract::*;
pub use control::*;
pub use identity::*;
pub use lifecycle::*;
pub use manifest::*;
pub use observation::*;
pub use resource::*;
