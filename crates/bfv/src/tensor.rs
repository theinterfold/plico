// SPDX-License-Identifier: LGPL-3.0-only

use crate::inverse_product;
use plico_math::rns::{
    Coeff, Modulus, Ntt, Poly, PolyError, Projection, Ring, with_temporary_residues,
};

/// Exact two-by-two BFV multiplication before relinearization. This fixture
/// supports at most six primes per basis. Only Q appears in inputs and outputs.
pub struct Tensor<'a> {
    q: Ntt<'a>,
    p: Ntt<'a>,
    t: u64,
    inverse: [u64; 6],
    scratch: usize,
}

// Public setup only. Six factors <2^62, t<2^62 and n<2^64 fit in 498 bits.
// Most significant word first for the comparison.
fn capacity(ring: Ring<'_>, factors: &[u64]) -> [u64; 8] {
    let mut value = [0_u64; 8];
    value[7] = 1;
    for f in ring
        .moduli()
        .iter()
        .map(Modulus::value)
        .chain(factors.iter().copied())
    {
        let mut carry = 0;
        for word in value.iter_mut().rev() {
            (*word, carry) = word.carrying_mul(f, carry);
        }
        debug_assert_eq!(carry, 0);
    }
    value
}

// Four forwards, four slot products, one sum and three inverses. The first
// three buffers hold the result. Copy a₀ once to keep its second use live.
fn tensor_in(
    ntt: Ntt<'_>,
    work: &mut [u64],
    mut fill: impl FnMut(usize, &mut [u64]) -> Result<(), PolyError>,
) -> Result<(), PolyError> {
    let ring = ntt.ring();
    let len = ring.residue_count();
    let (copy, inputs) = work.split_at_mut(len);
    let mut inputs = inputs.chunks_exact_mut(len);
    let mut forward = |i| {
        let dst = inputs.next().ok_or(PolyError::WrongLength)?;
        fill(i, dst)?;
        ring.import_coeffs_mut(dst)?.into_ntt(ntt)
    };
    let mut a = forward(0)?;
    let mut b = forward(1)?;
    let mut c = forward(2)?;
    let d = forward(3)?;
    let mut low = a.copy_to(copy)?;
    low.try_mul_assign(&c)?;
    c.try_mul_assign(&b)?;
    b.try_mul_assign(&d)?;
    a.try_mul_assign(&d)?;
    a.try_add_evaluations(&c)?;
    for component in [low, a, b] {
        let _ = component.into_coeffs();
    }
    Ok(())
}

impl<'a> Tensor<'a> {
    /// Admit disjoint transforms of equal degree with `P > tnQ` and `gcd(t,Q)=1`.
    pub fn new(q: Ntt<'a>, p: Ntt<'a>, t: &Modulus) -> Result<Self, PolyError> {
        let (source, aux) = (q.ring(), p.ring());
        if source.degree() != aux.degree() {
            return Err(PolyError::RingMismatch);
        }
        if source.moduli().len() > 6 || aux.moduli().len() > 6 {
            return Err(PolyError::InvalidBasis);
        }
        inverse_product(source, t)?;
        let mut inverse = [0; 6];
        for (v, m) in inverse.iter_mut().zip(aux.moduli()) {
            *v = inverse_product(source, m)?;
        }
        // M=(Q−1)/2, |X|≤2nM², so 2|round(tX/Q)|≤tn(Q−2+1/Q)+1 < tnQ.
        if capacity(aux, &[]) <= capacity(source, &[t.value(), source.degree() as u64]) {
            return Err(PolyError::InsufficientWindow);
        }
        let scratch = source
            .residue_count()
            .max(aux.residue_count())
            .checked_mul(5)
            .filter(|&words| words <= isize::MAX as usize / 8)
            .ok_or(PolyError::CapacityExceeded)?;
        Ok(Self {
            q,
            p,
            t: t.value(),
            inverse,
            scratch,
        })
    }

    /// Five polynomials in the larger basis. Tables and retained outputs are separate.
    pub fn scratch_words(&self) -> usize {
        self.scratch
    }

    /// Return the three components in increasing order, each in Q's coefficient
    /// layout. After size and context validation, scratch (including tails) is
    /// cleared on exit. The caller owns all inputs and the `3nk` output words.
    pub fn multiply<S: AsRef<[u64]>>(
        &self,
        lhs: [&Poly<'_, Coeff, S>; 2],
        rhs: [&Poly<'_, Coeff, S>; 2],
        out: &mut [u64],
        scratch: &mut [u64],
    ) -> Result<(), PolyError> {
        let (q, p) = (self.q.ring(), self.p.ring());
        let inputs = [lhs[0], lhs[1], rhs[0], rhs[1]];
        if inputs.iter().any(|a| a.ring() != q) {
            return Err(PolyError::RingMismatch);
        }
        if out.len() != 3 * q.residue_count() || scratch.len() < self.scratch {
            return Err(PolyError::WrongLength);
        }
        // At most six limbs per basis: 6·7/2 + 6·7 = 63 public words.
        let (mut up, mut down) = ([0; 63], [0; 63]);
        let extend = Projection::new(q, p, &mut up[..Projection::table_words(q, p)?])?;
        let return_to_q = Projection::new(p, q, &mut down[..Projection::table_words(p, q)?])?;
        let mut digits = [0; 6];
        with_temporary_residues(scratch, |work| {
            tensor_in(self.q, work, |i, dst| {
                dst.copy_from_slice(inputs[i].residues());
                Ok(())
            })?;
            // Temporarily retain tX mod Q in the final output.
            for (i, (dst, src)) in out
                .chunks_exact_mut(q.degree())
                .zip(work.chunks_exact(q.degree()))
                .enumerate()
            {
                let m = &q.moduli()[i % q.moduli().len()];
                for (d, &x) in dst.iter_mut().zip(src) {
                    *d = m.reduce(u128::from(self.t) * u128::from(x)).into_u64();
                }
            }
            tensor_in(self.p, work, |i, dst| {
                extend.centered(inputs[i], dst, &mut digits)
            })?;
            let (products, spare) = work.split_at_mut(3 * p.residue_count());
            let remainder = &mut spare[..p.residue_count()];
            for (dst, product) in out
                .chunks_exact_mut(q.residue_count())
                .zip(products.chunks_exact_mut(p.residue_count()))
            {
                // r=center_Q(tX). Compute h=(tX−r)/Q mod P. Both reduced
                // products are below 2^125, including the biased difference.
                extend.centered(&q.import_coeffs(dst)?, remainder, &mut digits)?;
                for (i, (xs, rs)) in product
                    .chunks_exact_mut(p.degree())
                    .zip(remainder.chunks_exact(p.degree()))
                    .enumerate()
                {
                    let m = &p.moduli()[i];
                    for (x, &r) in xs.iter_mut().zip(rs) {
                        let tx = m.reduce(u128::from(self.t) * u128::from(*x)).into_u64();
                        *x = m
                            .reduce(u128::from(tx + m.value() - r) * u128::from(self.inverse[i]))
                            .into_u64();
                    }
                }
                return_to_q.centered(&p.import_coeffs(product)?, dst, &mut digits)?;
            }
            Ok(())
        })
    }
}
