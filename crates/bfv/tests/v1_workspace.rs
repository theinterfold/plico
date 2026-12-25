// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;

use plico_bfv::{
    Error,
    v1::{Commitments, Profile, Request, Session, Setup, fixture::*},
};
use plico_math::rns::PolyError;

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 key and recipient workspaces")]
fn separate_workers_need_only_their_own_stage() {
    let profile = Profile::Minimum;
    let n = fixtures::degrees().last().unwrap();
    let hashes = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let qs: Vec<_> = profile
        .transport()
        .moduli()
        .iter()
        .map(|q| q.value())
        .collect();
    let mut dkg = fixtures::Basis::new(n, &qs);
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 3));
    let (dkg, aux) = (dkg.transform(), aux.transform());
    let request = Request {
        chain: [1; 32],
        contract: [2; 20],
        id: [3; 32],
        committee: [4; 32],
    };
    let session = Session::new(profile, request, &[0, 2]).unwrap();
    let f = Fixture::new(&hashes, &setup, profile, request, &dkg, &aux).unwrap();

    // Computing b = −as+e needs two three-prime operands. Restoring it
    // only needs a two-limb transform table and an expanded polynomial.
    // Neither operation may write even the first word on a short buffer.
    let mut keys = vec![vec![92; 4 * n]; 3];
    let mut secret = vec![93; n];
    let mut words = vec![91; f.c0_words()];
    assert_eq!(words.len(), 6 * n);
    assert!(matches!(
        f.c0_only(0, &mut keys[0], &mut secret, &mut words[1..], |_| panic!()),
        Err(Error::InvalidContext)
    ));
    assert!(keys[0].iter().all(|&x| x == 92));
    assert!(secret.iter().all(|&x| x == 93));
    assert!(words.iter().all(|&x| x == 91));
    let mut wire = vec![0; C0::BYTES];
    let mut restored = vec![92; 4 * n];
    let mut slots = [None; 3];
    // Retain only the last recipient's secret for the local C0 check.
    for (i, key) in keys.iter_mut().enumerate() {
        let c0 = f
            .c0_only(i as u8, key, &mut secret, &mut words, |_| Ok(()))
            .unwrap();
        assert!(words.iter().all(|&x| x == 0));
        slots[i] = Some(c0);
    }
    let c0 = slots[2].unwrap();
    c0.write(&mut wire).unwrap();
    let len = Fixture::READ_C0_WORDS;
    words.fill(91);
    assert!(matches!(
        f.read_c0(c0.record(), &wire, &mut restored, &mut words[..len - 1]),
        Err(Error::InvalidContext)
    ));
    assert!(restored.iter().all(|&x| x == 92));
    assert!(words.iter().all(|&x| x == 91));
    let view_id = f.freeze(&slots).unwrap().id();
    slots[2] = Some(
        f.read_c0(c0.record(), &wire, &mut restored, &mut words[..len])
            .unwrap(),
    );
    assert!(words[..len].iter().all(|&x| x == 0));
    assert!(words[len..].iter().all(|&x| x == 91));
    let view = f.freeze(&slots).unwrap();
    view.check(view_id).unwrap();

    // Keep only recipient 2's deliveries. Check every recovered coefficient
    // against the pre-encryption row, including the last word of each limb.
    let mut links = vec![vec![Link::default(); view.links()]; 2];
    let mut records = Vec::new();
    let mut rows = Vec::new();
    let mut deliveries = Vec::new();
    for (&dealer, links) in session.roster().iter().zip(&mut links) {
        let work = DealerWork {
            words: &mut vec![0; f.scratch_words()],
            factors: &mut vec![0; 3 * n],
            errors: &mut vec![0; 2 * n],
        };
        let record = view
            .replay(view_id, dealer, work, links, |event| {
                match event {
                    Event::Key(r) => rows.push(((dealer, r.component, r.index), r.values.to_vec())),
                    Event::Local(id, m) if id.recipient == 2 => {
                        deliveries.push((id, m.to_vec(), m.to_vec()));
                    }
                    Event::Encrypted { row, evidence, .. } if row.id.recipient == 2 => {
                        deliveries.push((
                            row.id,
                            evidence.ciphertext.to_vec(),
                            row.message.to_vec(),
                        ));
                    }
                    _ => {}
                }
                Ok(())
            })
            .unwrap();
        records.push(record);
    }
    let accepted = view.accept(session, &records, |_, _| Ok(())).unwrap();
    // One incoming polynomial and its running sum must coexist. Check
    // capacity before emitting an envelope header or fetching any row.
    let mut envelope = vec![92; Setup::ENVELOPE_BYTES];
    let mut words = vec![91; Fixture::AGGREGATE_WORDS];
    assert!(matches!(
        accepted.aggregate(&mut envelope, &mut words[1..], |_, _, _, _| panic!()),
        Err(Error::Arithmetic(PolyError::WrongLength))
    ));
    assert!(envelope.iter().all(|&x| x == 92));
    assert!(words.iter().all(|&x| x == 91));
    let candidate = accepted
        .aggregate(&mut envelope, &mut words, |d, c, i, out| {
            out.copy_from_slice(&rows.iter().find(|r| r.0 == (d, c, i)).unwrap().1);
            Ok(())
        })
        .unwrap();
    assert!(words.iter().all(|&x| x == 0));
    let mut pair = vec![0; 2 * Setup::WORDS];
    let key = hashes
        .bind_key(
            candidate.publication(),
            &setup,
            &envelope,
            &mut pair,
            &mut words,
        )
        .unwrap();

    // The local check releases its two operands before the two totals,
    // secret, ciphertext, message and decryption take over the workspace.
    let mut words = vec![91; f.recovery_words()];
    let recipient = || Recipient {
        member: 2,
        secret: &secret,
    };
    assert!(matches!(
        candidate.recover::<()>(
            &key,
            recipient(),
            &mut words[1..],
            |_, _| panic!(),
            |_| panic!(),
            |_| panic!()
        ),
        Err(Error::Arithmetic(PolyError::WrongLength))
    ));
    assert!(words.iter().all(|&x| x == 91));
    let mut checked = 0;
    candidate
        .recover(
            &key,
            recipient(),
            &mut words,
            |id, out| {
                out.copy_from_slice(&deliveries.iter().find(|r| r.0 == id).unwrap().1);
                Ok(())
            },
            |row| {
                assert_eq!(
                    row.message,
                    deliveries.iter().find(|r| r.0 == row.id).unwrap().2
                );
                checked += 1;
                Ok(())
            },
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(checked, 2 * 2 * 6);
    assert!(words.iter().all(|&x| x == 0));
    secret.fill(0);
}
