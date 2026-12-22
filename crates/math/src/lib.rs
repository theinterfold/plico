// SPDX-License-Identifier: LGPL-3.0-only

//! Checked arithmetic for Plico. Use public inputs only. Fixed arithmetic schedules
//! and [scoped cleanup](rns::with_temporary_residues) do not guarantee constant
//! execution time or erasure of every copy.

#![no_std]

/// Modular arithmetic, coefficient addition and negacyclic transforms for public inputs.
pub mod rns;
