// SPDX-License-Identifier: LGPL-3.0-only

//! Checked arithmetic for Plico. Use public inputs only: operations can take
//! different amounts of work and temporary values are left in memory.

#![no_std]

/// Modular arithmetic, coefficient addition and negacyclic transforms for public inputs.
pub mod rns;
