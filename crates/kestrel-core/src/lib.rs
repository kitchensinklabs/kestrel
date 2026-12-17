// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel clean-slate core protocol library.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation on
//! packet paths, and fallible (`Result`) error handling throughout.

#![no_std]
#![forbid(unsafe_code)]

pub mod cbor;
pub mod companion;
pub mod crypto;
pub mod gateway;
pub mod group;
pub mod noise;
pub mod ota;
pub mod piconet;
pub mod recovery;
pub mod replay;
pub mod routing;
pub mod storage;
pub mod wire;
