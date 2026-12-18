// SPDX-License-Identifier: LGPL-3.0-only

//! Checked arithmetic for Plico. Use public inputs only: operations can take
//! different amounts of work and temporary values are left in memory.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

/// Modular arithmetic and polynomial coefficient addition for public inputs.
/// The `alloc` feature lets a polynomial take ownership of a caller's vector.
pub mod rns;
