# Security

**Use Plico only with public inputs.** Validation reveals success or failure.
Sampling retries, field operations and generated machine code have no constant-time
guarantee. Arithmetic checks alone cannot authorize an encryption or opening.

## Application responsibilities

- Authenticate parameters, ordered membership, keys, messages and proofs.
  Check resource limits and the noise budget for the intended computation.
- Bind each draw job to its context and operation. Supply independent uniform
  words per draw ID and fresh `u`, `e0` and `e1` for every encrypted row.
- Bind a row's dealer, recipient, limb, role and noise slot to the exact key
  and share. Authenticate the ciphertext and recipient key before decryption.
  Verify the recovered share against the original deal. Select eligible
  responders late and verify each share against its selected record.
- Reload and authenticate the exact noise share for a slot. A cleared buffer
  can encode a legitimate zero. Before accepting a reservation, durably pair
  slot and authorized target one-to-one per key and member. Reject reuse in
  either direction across workers, failures and restarts. Persist publications
  before sending and replay their exact bytes. Stop on ambiguous history.
- Authenticate both ciphertext components and the aggregate key and noise
  shares against the reservation. Anyone who obtains a quorum of full
  partial decryptions can reconstruct the entire phase. Restrict access to
  stored shares, logs and adapter copies accordingly. The C6 commitment covers
  only a prefix per limb. Verify any whole-result guarantee separately.
- For V1, authenticate the transcript version, ordered basis, session,
  roster, member, role, slot and prefix width separately. Key and noise
  aggregates share a domain. A trailing zero can coincide with padding.
  Bind a prepared transport key to the frozen session and check every row.
  Supply a digest of the exact authorized ciphertext encoding. Reuse it only
  for those authenticated bytes. Recheck bindings after restore and confirm
  current authority at reservation.
- Authenticate the configuration ID, statement, chain, contract, request,
  committee, ordered dealer set and expected envelope together. Check the
  encryption proof against `CommitteeKey::rows()[0]`. The envelope hash omits
  `d1`; its seed is checked separately. Neither commitment grants authority.
  The V1 seeds are fixed across ceremonies. No new setup, dealer restart or
  private operation is authorized by reading them. Retain the original
  publication for exact replay. Missing history must stop a retry.
- `v1::fixture` has no private randomness. Anyone can derive its keys, masks,
  transport coins and noise. Authenticate each C0 owner and commitment,
  persist the frozen view before dealing, and verify each complete signed
  contribution against its manifest. Discard staged events on failure.
  A recipient who received every share can hold a point even after exclusion.
  Small can have 19 such holders. Only eligible roster members may open.
- Supply fresh client coins even for identical messages. Clear the coins,
  plaintext and witness copies in the adapter. Authenticate the program,
  selection, metadata, both verifier chains, input constraints and exact count.
  Cap the size of every entry and supply the complete bytes even for
  rejected occurrences. `Run::admit` trusts the caller's verification result.
  Guest execution alone cannot establish that ciphertexts are fresh or bounded.
- `Run::with_authorized` requires an independent application verdict. Confirm
  finality, current eligibility and both reservation indexes atomically.
  Keep an exclusive lease until the result is durable or the attempt stops.
  A `Stored` digest cannot detect rollback. Authenticate the latest revision
  outside the store and fail closed on missing, stale or partial records.
  Verify C4 and the signed full-share digest independently of the C6 prefix.

## Cleanup

`Residue`, `Lift` and `Split` clear the stored scalar, sampled offset, split
parts and carry on drop. Every draw callback receives zeroed words. Dealing
clears its polynomial coefficients and, on draw failure or unwinding, the
entire admitted output limb. The caller clears earlier successful limbs.
After a successful reservation, `Opening` clears the borrowed noise on drop,
including on validation or worker failure. Callers of `Opening::reserve`
clear refused inputs. `v1::Commitments::check_aggregates` takes responsibility
for noise on entry. `CheckedAggregates` clears it on refusal or cancellation
and transfers it to `Opening` on success. The caller clears the aggregate key.
After owner and size checks, `Fixture::c0` clears the generated transport
secret on error or unwinding. Success transfers cleanup to the caller.
The adapter always clears its own copies, including those made by a failed
callback. Discard the public key if the operation fails.
`DealerWork` clears its matrix, factors and errors. Recovery clears the C4
aggregates and decrypted rows when its callbacks finish. The caller clears
saved transport secrets, local shares and every staged or persisted copy.
`Authorized::combine` clears the reconstructed phase and decoded message.
The caller clears the full shares and every copy retained for C6 and C7.

Temporary scopes clear admitted scratch, including unused tails, on return,
error or Rust unwinding. This includes conversion bytes, products and their
mixed-radix digits, projection, decoding, transport and partial decryption
evidence. Fill temporary operands inside their scope.
If a capacity check fails, the caller still owns both buffers.

V1 guards the signed packing input, shifted digit, packed integer, absorbed
field word and four stored sponge words. C4 emits packed bytes directly to
the caller, who clears them. Field arithmetic branches on values. Copies
inside field conversions and permutation intermediates have no clearing
guarantee. Only hash public inputs.

Callers clear input storage, sampler state, partial and retained outputs,
quotients, callback and worker copies, unguarded conversions and spare
capacity outside supplied slices. An error cannot undo earlier output writes.
Cleanup cannot cover aborts, traps, forced termination, skipped destructors,
registers, compiler spills or prior locations of moved values.

Report security concerns privately to a Plico maintainer. Never include secret material.
