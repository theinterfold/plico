// SPDX-License-Identifier: LGPL-3.0-only

#![no_std]
#![forbid(unsafe_code)]
use plico_bfv::{Error, Tensor, decode, encryption::Row};
use plico_math::rns::{BoundedProduct, Coeff, Modulus, Ntt, Poly, PolyError, Projection, Ring};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[cfg(control)]
extern crate alloc;

#[inline(never)]
pub fn both(
    p: &Projection<'_>,
    a: &Poly<'_, Coeff, &[u64]>,
    out: &mut [u64],
    scratch: &mut [u64],
) -> Result<(), PolyError> {
    p.canonical(a, out, scratch)?;
    core::hint::black_box(&out);
    p.centered(a, out, scratch)
}

#[inline(never)]
pub fn product(
    ctx: &BoundedProduct<'_>,
    q: &Modulus,
    a: &[i64],
    b: &[i64],
    x: &mut [u64],
    y: &mut [u64],
) -> Result<(), PolyError> {
    ctx.with_factor(b, y, |factor| {
        factor.multiply(a, x, |z| {
            #[cfg(control)]
            core::hint::black_box(alloc::vec![0; a.len()]);
            core::hint::black_box(q.centered_quotient(z)?);
            Ok(())
        })
    })
}

#[inline(never)]
pub fn encrypt(
    row: Row<'_>,
    ring: Ring<'_>,
    aux: Ntt<'_>,
    work: &mut [u64],
    authenticate: fn(&Row<'_>) -> bool,
) -> Result<(), Error> {
    row.encrypt(ring, aux, work, authenticate, |_, w| {
        core::hint::black_box(w);
        Ok(())
    })
}

#[inline(never)]
pub fn scaled(
    ctx: &Tensor<'_>,
    a: &Poly<'_, Coeff, &[u64]>,
    out: &mut [u64],
    work: &mut [u64],
    t: &Modulus,
) -> Result<(), PolyError> {
    ctx.multiply([a, a], [a, a], out, work)?;
    core::hint::black_box(&out);
    decode(a, t, &mut out[..a.ring().degree()], work)
}
