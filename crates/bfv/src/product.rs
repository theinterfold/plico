// SPDX-License-Identifier: LGPL-3.0-only

use crate::inverse_product;
use plico_math::rns::{
    Coeff, Modulus, Ntt, Poly, PolyError, Projection, Ring, with_temporary_residues,
};

/// Multiply two ciphertexts before relinearization. The three components
/// are a₀b₀, a₀b₁+a₁b₀ and a₁b₁, each scaled by t/Q and rounded once.
///
/// Center each input in Q before extending it. For each integer coefficient
/// X, compute `r = center_Q(tX)` and recover `h = (tX−r)/Q` modulo P. Odd Q
/// makes the nearest integer unique. With `M = (Q−1)/2`, even the middle
/// coefficient satisfies `|X| ≤ 2nM²`, so `2|h| ≤ tn(Q−2+1/Q)+1 < tnQ`.
/// Requiring `P > tnQ` makes the centered lift of h exact. Only its residues
/// in Q leave this operation; P is temporary workspace.
pub struct CiphertextProduct<'a> {
    q: Ntt<'a>,
    p: Ntt<'a>,
    t: u64,
    inverse: &'a [u64],
    extend: Projection<'a>,
    project: Projection<'a>,
    scratch: usize,
}

// One word per factor, most significant first. Borrow the table before setup.
fn capacity(value: &mut [u64], ring: Ring<'_>, factors: &[u64]) {
    value.fill(0);
    *value.last_mut().unwrap() = 1;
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

impl<'a> CiphertextProduct<'a> {
    /// Public table size, including a change of basis in each direction.
    pub fn table_words(q: Ntt<'_>, p: Ntt<'_>) -> Result<usize, PolyError> {
        let (q, p) = (q.ring(), p.ring());
        let words =
            Projection::table_words(q, p)? + Projection::table_words(p, q)? + p.moduli().len();
        if words > isize::MAX as usize / 8 {
            return Err(PolyError::CapacityExceeded);
        }
        Ok(words)
    }

    /// Admit disjoint transforms of equal degree with `P > tnQ` and `gcd(t,Q)=1`.
    pub fn new(
        q: Ntt<'a>,
        p: Ntt<'a>,
        t: &Modulus,
        table: &'a mut [u64],
    ) -> Result<Self, PolyError> {
        let (source, aux) = (q.ring(), p.ring());
        if source.degree() != aux.degree() {
            return Err(PolyError::RingMismatch);
        }
        if table.len() != Self::table_words(q, p)? {
            return Err(PolyError::WrongLength);
        }
        inverse_product(source, t)?;
        let limbs = source.moduli().len().max(aux.moduli().len());
        // For k,d≥1 the two projection tables alone hold ≥2(max(k,d)+2) words.
        let (a, b) = table.split_at_mut(limbs + 2);
        let b = &mut b[..a.len()];
        capacity(a, aux, &[]);
        capacity(b, source, &[t.value(), source.degree() as u64]);
        // M=(Q−1)/2, |X|≤2nM², so 2|round(tX/Q)|≤tn(Q−2+1/Q)+1 < tnQ.
        if a <= b {
            return Err(PolyError::InsufficientWindow);
        }
        let (inverse, table) = table.split_at_mut(aux.moduli().len());
        for (v, m) in inverse.iter_mut().zip(aux.moduli()) {
            *v = inverse_product(source, m)?;
        }
        let (up, down) = table.split_at_mut(Projection::table_words(source, aux)?);
        let scratch = source
            .residue_count()
            .max(aux.residue_count())
            .checked_mul(5)
            .and_then(|s| s.checked_add(limbs))
            .filter(|&words| words <= isize::MAX as usize / 8)
            .ok_or(PolyError::CapacityExceeded)?;
        Ok(Self {
            q,
            p,
            t: t.value(),
            inverse,
            extend: Projection::new(source, aux, up)?,
            project: Projection::new(aux, source, down)?,
            scratch,
        })
    }

    /// Five polynomials and one digit per limb of the larger basis.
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
        with_temporary_residues(scratch, |work| {
            let (digits, work) = work.split_at_mut(q.moduli().len().max(p.moduli().len()));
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
                self.extend.centered(inputs[i], dst, digits)
            })?;
            let (products, spare) = work.split_at_mut(3 * p.residue_count());
            let remainder = &mut spare[..p.residue_count()];
            for (dst, product) in out
                .chunks_exact_mut(q.residue_count())
                .zip(products.chunks_exact_mut(p.residue_count()))
            {
                // r=center_Q(tX). Compute h=(tX−r)/Q mod P. Both reduced
                // products are below 2^125, including the biased difference.
                self.extend
                    .centered(&q.import_coeffs(dst)?, remainder, digits)?;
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
                self.project
                    .centered(&p.import_coeffs(product)?, dst, digits)?;
            }
            Ok(())
        })
    }
}
