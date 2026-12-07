// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2026 Boli and contributors.
//! A clean-room solver for the P2WSH introspection-signature lock described in the published PQSB paper. See NOTICE.

#[cfg(feature = "gpu")]
pub mod gpu;
pub mod keys;
pub mod params;
pub mod predicate;
pub mod search;
pub mod script;
pub mod sighash;
pub mod u256;
pub mod witness;
