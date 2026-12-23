// SPDX-License-Identifier: LGPL-3.0-only

use plico_bfv::{
    Error,
    opening::{Opening, Slot},
    sharing::Committee,
};
use plico_math::rns::{Modulus, Ring};

#[test]
fn authenticate_restored_bytes_then_consume_even_on_failure() {
    let basis = [Modulus::new(17).unwrap()];
    let group = Committee::new(Ring::new(2, &basis).unwrap(), &[1, 2, 3], 3, 2).unwrap();
    let slot = Slot {
        member: 2,
        key: [5; 32],
        index: 6,
    };
    let target = [7; 32];
    let mut noise = [1, 2];
    // Bad dimensions must never consume a persistent reservation.
    let invalid = Slot { member: 3, ..slot };
    assert!(Opening::reserve(group, invalid, target, &mut noise, |_, _, _| panic!()).is_err());
    assert!(Opening::reserve(group, slot, target, &mut noise[1..], |_, _, _| panic!()).is_err());
    let mut held = None;
    let mut reserve = |s, t, bytes: &[u64]| {
        if (s, t) != (slot, target) || bytes != [1, 2] || held.is_some() {
            return false;
        }
        held = Some((s, t));
        true
    };
    // A stale but canonical value must still fail authentication.
    assert!(Opening::reserve(group, slot, target, &mut [0, 0], &mut reserve).is_err());
    assert!(Opening::reserve(group, slot, [8; 32], &mut noise, &mut reserve).is_err());
    let owner = Opening::reserve(group, slot, target, &mut noise, &mut reserve).unwrap();
    let failed = owner.consume(|s, t, v| {
        assert_eq!((s, t, v.residues()), (slot, target, &[1, 2][..]));
        Err::<(), _>(Error::Unavailable)
    });
    assert!(failed.is_err());
    assert_eq!(noise, [0; 2]);
    noise = [1, 2];
    assert!(Opening::reserve(group, slot, target, &mut noise, reserve).is_err());
    assert_eq!(noise, [1, 2]);
    // A different member can contribute to the same target. The result
    // remains available after the borrowed noise is cleared.
    let next = Slot { member: 1, ..slot };
    let owner = Opening::reserve(group, next, target, &mut noise, |s, t, v| {
        (s, t) == (next, target) && v == [1, 2]
    })
    .unwrap();
    assert_eq!(owner.consume(|_, _, p| Ok(p.residues()[1])), Ok(2));
    assert_eq!(noise, [0; 2]);
    noise[1] = 17;
    assert!(Opening::reserve(group, slot, target, &mut noise, |_, _, _| true).is_err());
    assert_eq!(noise, [0; 2]);
}
