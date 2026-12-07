// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel clean-slate core protocol library.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation on
//! packet paths, and fallible (`Result`) error handling throughout.

#![no_std]
#![forbid(unsafe_code)]

pub mod cbor;
pub mod crypto;
pub mod group;
pub mod noise;
pub mod replay;
pub mod routing;
pub mod wire;
