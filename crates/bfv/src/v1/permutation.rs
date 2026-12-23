// SPDX-License-Identifier: MIT
// Adapted from TACEO Poseidon2 0.2.1, src/perm.rs. See LICENSE-MIT.

use super::constants::{EXTERNAL_RC, INTERNAL_RC, MAT_DIAG_M_1};
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, Field};

fn mix(x: &mut [Fr; 4]) {
    let a = x[0] + x[1];
    let b = x[2] + x[3];
    let c = x[1].double() + b;
    let d = x[3].double() + a;
    x[1] = a.double().double() + c;
    x[3] = b.double().double() + d;
    x[0] = d + x[1];
    x[2] = c + x[3];
}

fn external(state: &mut [Fr; 4], constants: &[[Fr; 4]]) {
    for row in constants {
        for (x, k) in state.iter_mut().zip(row) {
            *x += k;
            *x *= x.square().square();
        }
        mix(state);
    }
}

pub(super) fn permute(state: &mut [Fr; 4]) {
    mix(state);
    external(state, &EXTERNAL_RC[..4]);
    for k in &INTERNAL_RC {
        state[0] += k;
        state[0] *= state[0].square().square();
        let sum: Fr = state.iter().sum();
        for (x, diagonal) in state.iter_mut().zip(&MAT_DIAG_M_1) {
            *x = *x * diagonal + sum;
        }
    }
    external(state, &EXTERNAL_RC[4..]);
}
