// SPDX-License-Identifier: LGPL-3.0-only

use super::{Committee, Decryption, Modulus, Plan};
use plico_math::rns::{NegacyclicNtt, Ring};

#[test]
fn plan_follows_the_product_and_scalar_windows() {
    let m = |q| Modulus::new(q).unwrap();
    // Three 50-bit primes with 256th roots g^((p−1)/256), g = 5, 11, 3.
    let primes = [1125899906840833, 1125899906826241, 1125899906824961].map(m);
    let roots = [519714843716310, 240623462320751, 659524819489429];
    let plan = |q, count| {
        let fields = [m(q)];
        let ring = Ring::new(128, &fields).unwrap();
        let group = Committee::new(ring, &[1, 2], 2, 2).unwrap();
        let mut table = [0; 3 * 128];
        let aux = NegacyclicNtt::new(
            Ring::new(128, &primes[..count]).unwrap(),
            &roots[..count],
            &mut table[..128 * count],
        )
        .unwrap();
        Decryption::new(group, &aux, 1).unwrap().plan
    };
    // 128·(2⁶⁰−1)² leaves room for c₀, e and d in i128; 128·(2⁶⁰+7)²
    // exceeds it. Both fit three primes. Two cover only the digit products.
    // Identical final quotients would hide an unnecessary second product.
    assert!(matches!(plan((1 << 61) - 1, 3), Plan::Direct));
    assert!(matches!(plan((1 << 61) + 15, 3), Plan::Wide));
    assert!(matches!(plan((1 << 61) + 15, 2), Plan::Split));
}
