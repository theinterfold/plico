#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
# Exercise one regression at a time. Never edit the user's checkout.
pick=${1-all}
cp -R Cargo.toml Cargo.lock rust-toolchain.toml clippy.toml crates "$out/"
cd "$out"
export CARGO_TARGET_DIR="$out/target"
for profile in debug release; do
    flags=
    if test "$profile" = release; then flags=--release; fi
    cargo +1.95.0 test --locked --workspace --lib $flags > "$profile.log" 2>&1
done

total=0
fault() {
    local id=$1 want=$2 op=${1%%.*} pkg=bfv file flags profile log
    if test "$pick" != all && test "$pick" != "$op" && test "$pick" != "$id"; then return; fi
    case "$op" in
        projection|product) pkg=math; file=rns/$op.rs;;
        rows) file=tests/${5-rows/fixture.rs};;
        *) file=${5-$op.rs};;
    esac
    file=crates/$pkg/src/$file
    # Literal, unique edit. Keep a missed pattern, failed compilation or
    # empty test filter distinct from a test that actually detects the fault.
    awk -v from="$3" -v to="$4" '
        { text = text $0 "\n" }
        END {
            at = index(text, from)
            tail = substr(text, at + length(from))
            if (!at || index(tail, from) || ("x" from) == ("x" to)) exit 1
            printf "%s%s%s", substr(text, 1, at-1), to, tail
        }
    ' "$repo/$file" > "$file" || { echo "$id: edit no longer unique"; exit 1; }
    for profile in debug release; do
        flags=
        if test "$profile" = release; then flags=--release; fi
        log=$id-$profile.log
        if cargo +1.95.0 test --locked --lib -p "plico-$pkg" $flags -- "$want" > "$log" 2>&1; then
            echo "$id: survived or missing test ($log)"; exit 1
        fi
        if ! grep -q "^test .*::$want.* FAILED" "$log" || ! grep -q '0 passed; 1 failed;' "$log"; then
            echo "$id: unexpected failure ($log)"; exit 1
        fi
    done
    cp "$repo/$file" "$file"
    total=$((total + 1))
    echo "$id detected in debug and release by $want"
}

fault projection.midpoint every_small_crt_tuple 'q.add_canonical_residues(x, q.q / 2)' 'q.add_canonical_residues(x, q.q / 2 + 1)'
fault projection.half every_small_crt_tuple 'prefixes(m, basis, &mut row[..k]);' 'let product = prefixes(m, basis, &mut row[..k]); if m.q.is_multiple_of(2) { row[k] = product / 2; continue; }'
fault projection.carry weighted_digits 'weights.chunks(8).zip(digits.chunks(8))' 'weights.chunks(64).zip(digits.chunks(64))'
fault projection.degree projection_rejects 'source.degree() != destination.degree()' false
fault projection.table projection_rejects 'table.len() != Self::table_words' 'table.len() < Self::table_words'
fault projection.odd projection_rejects 'q.q.is_multiple_of(2)' false
fault projection.ring projection_rejects 'input.ring() != self.source' false
fault decode.midpoint 'decode::midpoint' projection.centered projection.canonical
fault decode.length reject_missing_inverse 'out.len() != n' 'out.len() < n'
fault decode.scratch reject_missing_inverse 'scratch.len() < ring.residue_count()' 'scratch.len() + 1 < ring.residue_count()'
fault tensor.cross all_components 'a.try_add_evaluations(&c)' 'a.try_add_evaluations(&b)'
fault tensor.lift full_level_product 'extend.centered(inputs' 'extend.canonical(inputs'
fault tensor.capacity capacity_includes 't.value(), source.degree() as u64' 't.value(), 1'
fault tensor.degree tensor_rejects 'source.degree() != aux.degree()' false
fault tensor.limbs tensor_rejects 'source.moduli().len() > 6 || aux.moduli().len() > 6' false
fault tensor.unit all_components 'inverse_product(source, t)?;' ''
# P is odd and tnQ is even: replacing <= with < cannot change admission.
fault product.fold threshold_quotients 'emit(z - ctx.product' 'emit(z + ctx.product'
fault product.quotient threshold_quotients 'k as i128 + i128::from(adjust)' 'k as i128 + 1 + i128::from(adjust)'
fault product.adjust quotient_handles_signed 'r > self.q / 2' 'r >= self.q / 2'
fault product.window last_pair_of_distinguishable 'bound > (product' 'bound >= (product'
fault product.degree exact_products_keep 'aux.degree() != ciphertext.degree()' false
fault product.disjoint exact_products_keep '.any(|m| m.q.is_multiple_of(p.q) || m.q.is_multiple_of(q.q))' '.any(|_| false)'
fault product.bound exact_products_keep 'ctx.prepare(left, ctx.bounds[0], scratch)' 'ctx.prepare(left, u64::MAX, scratch)'

fault sampling.split wide_signed_endpoints 'w[2] >> 17' 'w[2] >> 16'
fault sampling.carry wide_signed_endpoints 'carry: top >> 17' 'carry: top >> 18'
for word in 0 1 3 4; do
    fault "sampling.plus$word" wide_signed_endpoints 'self.offset[2] & 131071' "self.offset[$word] & 131071"
    fault "sampling.minus$word" wide_signed_endpoints 'words[2] & 131071' "words[$word] & 131071"
done
fault sampling.delivery successful_opening 'self.noise)?,\n        )' 'self.noise)?,\n        ).and(Err(Error::Unavailable))'
fault sampling.mask wide_draws_ignore 'w[size - 1] &= top;' 'let _ = top;'
fault sampling.width wide_draws_ignore 'limit[size - 1].leading_zeros()' '(limit[size - 1].leading_zeros() + 1)'
fault sampling.rejection rejected_wide 'Ok((!borrow).then_some(()))' 'Ok(Some(()))'
fault sampling.tag independent_labels 'Purpose::Secret => (1,' 'Purpose::Secret => (8,'
fault sampling.slot independent_labels 'Purpose::UserU => (2, 0,' 'Purpose::UserU => (2, 1,'
fault sampling.bound independent_labels '[20, 0, 0, 0, 0], 20)' '[21, 0, 0, 0, 0], 20)'
fault sampling.support independent_labels '[20, 0, 0, 0, 0], 20)' '[20, 0, 0, 0, 0], 19)'
fault sampling.ring malformed_context 'check_threshold(ring)?;' ''
fault sampling.member malformed_context 'slot.member >= 19' 'slot.member >= 20'
fault sampling.clear successful_opening 'with_temporary_residues(self.noise, |_| ());' ''
fault sampling.offset wide_signed_endpoints 'with_temporary_residues(&mut self.offset, |_| ());' ''
fault sampling.halves wide_signed_endpoints 'with_temporary_residues(words, |_| ());' 'let _ = words;'
fault sharing.mask each_mask_has 'limb as u8, degree as u8' '0, degree as u8'
fault sharing.degree small_horner '.fold(0_u128, |v, ' '.skip(1).fold(0_u128, |v, '
fault sharing.coordinates all_late_quorums 'members.map(|m| u64::from(m.id) + 1)' '[1_u64,2,3,4,5,6,7,8,9,10]'
fault sharing.anchor withholding_and_invalid ' || !verify(m, s.values.residues())' ''
fault sharing.rejection each_mask_has '(lo >= threshold).then_some(hi)' 'Some(hi)'
fault sharing.cutoff mask_cutoff 'q.wrapping_neg() % q' 'q.wrapping_neg() / q'
fault sharing.equality mask_cutoff 'lo >= threshold' 'lo > threshold'
fault sharing.limit mask_cutoff 'ring.degree() > 16384' 'ring.degree() >= 16384' lib.rs
fault sharing.slot same_deal 'Sharing::Noise(i) => (7, i)' 'Sharing::Noise(_) => (7, 0)'
fault sharing.ring withholding_and_invalid 'check_threshold(ring)?;\n        let members' 'let members'
fault sharing.order withholding_and_invalid '|| !roster.is_sorted_by(|a, b| a < b)' ''
fault sharing.context withholding_and_invalid 's.values.ring() != self.ring || ' ''
fault sharing.extra withholding_and_invalid 'shares.len() != 10' 'shares.len() < 10'
fault sharing.recipient permuted_deal 'for (row, &y) in out.chunks_exact_mut(n).zip(values.iter()) {\n                        row[j]' 'for (&x, &y) in self.coordinates.iter().zip(values.iter()) {\n                        out[usize::from(x - 1) * n + j]'

fault encryption.carry encryption_preserves 'z[j] = (scaled / u128::from(T)) as u64;' 'z[j] = (scaled / u128::from(T)) as u64 + 1;'
fault encryption.quotient encryption_preserves 'r.cast_unsigned()' '(-r).cast_unsigned()'
fault encryption.order encryption_preserves '(2 * leg + i)' '(2 * i + leg)'
fault encryption.limb encryption_checks_each_bound '(x >= q)' '(x >= T)'
fault encryption.error encryption_checks_each_bound 'x.unsigned_abs() > 20' 'x.unsigned_abs() > 21'
fault encryption.level encryption_rejects_relabelled 'self.level != 0' 'false'
fault encryption.self encryption_rejects_relabelled 'label.recipient == label.dealer' 'false'
fault encryption.limit encryption_degree_limit 'n > 16384 || ' ''
fault encryption.degree encryption_degree_limit 'n > 16384' 'n >= 16384'
fault encryption.dealer encryption_degree_limit 'label.dealer >= 19' 'label.dealer >= 18'
fault encryption.binding encryption_binds '!authenticate(&self)' 'false'
fault encryption.tail encryption_clears 'with_temporary_residues(scratch,' 'with_temporary_residues(&mut scratch[..14 * n],'

# Compatibility reader and data faults are separate from library faults.
fault rows.role all_twelve_anchors 'r[0] == family.name()' 'r[0] != family.name()'
fault rows.retry rejected_word '((z as u64) >= q.wrapping_neg() % q)' true
fault rows.seed all_twelve_anchors '0x23, 0x5a' '0x24, 0x5a'
fault rows.digest all_twelve_anchors 12305db3ac5e8351 02305db3ac5e8351 rows.txt
fault rows.commitment all_twelve_anchors 65616687243804606 65616687243804607 rows.txt
if test "$total" = 0; then echo "No such mutation: $pick"; exit 2; fi
echo "$total detected"
