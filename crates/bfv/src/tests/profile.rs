// SPDX-License-Identifier: LGPL-3.0-only

pub const N: usize = 16384;
pub const ROSTER: [u8; 14] = [0, 1, 3, 4, 5, 7, 8, 9, 11, 12, 13, 15, 16, 18];
pub const SELECT: [u8; 10] = [0, 1, 3, 5, 7, 8, 11, 13, 16, 18];

// decode.midpoint: b=(Q−1)/2 reduces to (q−1)/2 in every odd limb.
// Include the zero tail so the full input is identical in every driver.
pub fn midpoint(input: &mut [u64]) {
    assert_eq!(input.len(), N * Q.len());
    for (row, q) in input.chunks_exact_mut(N).zip(Q) {
        row[..5].copy_from_slice(&[0, q / 2 - 1, q / 2, q / 2 + 1, q - 1]);
        row[5..].fill(0);
    }
}
pub const MIDPOINT_EXACT: [u64; 5] = [0, 32768, 32768, 32769, 0];

pub const Q: [u64; 6] = [
    4503599637200897,
    4503599635628033,
    4503599634644993,
    4503599634579457,
    4503599633989633,
    4503599632613377,
];

pub const ROOTS: [u64; 6] = [
    3026062590873944,
    2970766075829508,
    2756347022816665,
    4426111538498088,
    2868419873825081,
    48836000708790,
];
pub const P: [u64; 6] = [
    1152921504606748673,
    1152921504606683137,
    1152921504606584833,
    1152921504605962241,
    1152921504604979201,
    1152921504600260609,
];
pub const AUX_ROOTS: [u64; 6] = [
    678811270598863908,
    707348609015414710,
    729819501508738048,
    867843224812317591,
    1093853472590820492,
    947855293421402106,
];

pub fn check_extreme_tensor(out: &[u64], sign: i128) {
    assert_eq!(out.len(), 18 * N);
    for (i, limb) in out.chunks_exact(N).enumerate() {
        // X=kM², so tX/Q = kt(Q−2)/4 + kt/(4Q). The tiny signed
        // term decides half ties. Reducing the numerator mod 4q
        // before division keeps exactly the quotient mod q.
        let m = i128::from(Q[i % 6]);
        let product = Q.iter().fold(1_i128, |x, &v| x * i128::from(v) % (4 * m));
        for (j, &x) in limb.iter().enumerate() {
            let k = sign * (2 * j as i128 + 2 - N as i128) * if i / 6 == 1 { 2 } else { 1 };
            let numerator = k * 65537 * (product - 2);
            let rounded = (numerator + 2 - i128::from(k < 0)).div_euclid(4);
            assert_eq!(i128::from(x), rounded.rem_euclid(m), "limb {i}, j={j}");
        }
    }
}
