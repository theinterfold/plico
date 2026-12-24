// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

#[path = "../../../testing/fixtures.rs"]
mod fixtures;
use plico_bfv::{
    Error,
    v1::{fixture::*, *},
};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[cfg_attr(debug_assertions, ignore = "secure-16384 Minimum row bindings")]
fn ordered_generation_and_aggregation_bindings() {
    // Interfold 08b4dab: chain 31337, E3 7, addresses 04..04, 05..05,
    // 06..06. The two senders occupy positions 0 and 2 even when dealer
    // 2 arrives first. All three C0 keys are present.
    let profile = Profile::Minimum;
    let mut request = Request {
        chain: [0; 32],
        contract: [2; 20],
        id: [0; 32],
        committee: Keccak256::digest([[4; 20], [5; 20], [6; 20]].concat()).into(),
    };
    request.chain[30..].copy_from_slice(&31337u16.to_be_bytes());
    request.id[31] = 7;
    let session = Session::new(profile, request, &[0, 2]).unwrap();
    let mut expected = include_str!("../../../testing/v1-rows.txt").lines();
    let mut check = |line: String| assert_eq!(expected.next(), Some(line.as_str()));

    // Interfold ABI words are 32 bytes, including the left-padded address.
    // Protocol 4 uses the same ring and row commitments but a different session.
    let proof_session = |protocol| {
        let word = |x| {
            let mut bytes = [0; 32];
            bytes[31] = x;
            bytes
        };
        let mut address = [0; 32];
        address[12..].copy_from_slice(&request.contract);
        let words = [
            Keccak256::digest(b"interfold.lbfv.proof-domain:v1").into(),
            word(1),
            word(protocol),
            request.chain,
            address,
            request.id,
            profile.id(),
            request.committee,
            word(1),
            word(0),
            word(0),
        ];
        hex(Keccak256::digest(words.as_flattened()).into())
    };
    check(format!("session {}", proof_session(11)));
    assert_ne!(proof_session(11), proof_session(4));

    // The set instead packs H and the original IDs in four bytes each.
    // Using fold positions would hash [0,1] even though dealer 1 is absent.
    let parties = |ids: &[u8]| {
        let mut h = Keccak256::new();
        h.update(Keccak256::digest(b"interfold.lbfv.accepted-party-set:v1"));
        h.update(u32::try_from(ids.len()).unwrap().to_be_bytes());
        for &id in ids {
            h.update(u32::from(id).to_be_bytes());
        }
        hex(h.finalize().into())
    };
    check(format!("parties {}", parties(session.roster())));
    assert_ne!(parties(session.roster()), parties(&[0, 1]));

    let n = fixtures::degrees().last().unwrap();
    assert_eq!(profile.threshold().degree(), n);
    let h = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let mut transport = fixtures::Basis::new(
        n,
        &profile
            .transport()
            .moduli()
            .iter()
            .map(|q| q.value())
            .collect::<Vec<_>>(),
    );
    let mut aux = fixtures::Basis::new(n, &fixtures::primes(n, 60, 2));
    let (transport, aux) = (transport.transform(), aux.transform());
    let fixture = Fixture::new(&h, &setup, profile, request, &transport, &aux).unwrap();
    let mut work = vec![0; fixture.scratch_words()];
    let mut keys = vec![vec![0; 4 * n]; 3];
    let mut secret = vec![0; n];
    let slots: Vec<_> = keys
        .iter_mut()
        .enumerate()
        .map(|(i, k)| {
            Some(
                fixture
                    .c0(i as u8, k, &mut secret, &mut work, |_| Ok(()))
                    .unwrap(),
            )
        })
        .collect();
    secret.fill(0);
    let view = fixture.freeze(&slots).unwrap();
    let mut links = vec![vec![Link::default(); view.links()]; 2];
    let mut dealers = Vec::new();
    let mut rows = Vec::new();
    for (id, links) in [2, 0].into_iter().zip(&mut links) {
        let record = view
            .replay(
                view.id(),
                id,
                DealerWork {
                    words: &mut work,
                    factors: &mut vec![0; 3 * n],
                    errors: &mut vec![0; 2 * n],
                },
                links,
                |event| {
                    if let Event::Key(row) = event {
                        rows.push(((id, row.component, row.index), row.values.to_vec()));
                    }
                    Ok(())
                },
            )
            .unwrap();
        dealers.push(record);
    }
    check(format!("view {}", hex(view.id())));
    for (id, dealer) in session.roster().iter().zip(dealers.iter().rev()) {
        let [sk, sm, r] = dealer.constants().map(hex);
        check(format!(
            "dealer {id} {} {sk} {sm} {r}",
            hex(dealer.document())
        ));
    }
    let accepted = view.accept(session, &dealers, |_, _| Ok(())).unwrap();
    check(format!("accepted {}", hex(accepted.id())));
    let mut envelope = vec![0; Setup::ENVELOPE_BYTES];
    let read = |key, dst: &mut [u64]| {
        dst.copy_from_slice(&rows.iter().find(|r| r.0 == key).unwrap().1);
        Ok(())
    };
    // Both substitutions are real generation rows with the same shape,
    // dealer and request. Neither may fill D0[0] during aggregation.
    for replacement in [(Component::D0, 1), (Component::D2, 0)] {
        assert!(matches!(
            accepted.aggregate(&mut envelope, &mut work, |id, kind, i, dst| {
                let (kind, i) = if (id, kind, i) == (0, Component::D0, 0) {
                    replacement
                } else {
                    (kind, i)
                };
                read((id, kind, i), dst)
            }),
            Err(Error::InvalidShare)
        ));
    }
    // Addition commutes. Check which dealer supplies each input first:
    // summing in arrival order would give exactly the same envelope.
    let mut ids = session.roster().iter().cycle().take(2 * 18);
    let candidate = accepted
        .aggregate(&mut envelope, &mut work, |id, kind, i, dst| {
            assert_eq!(ids.next(), Some(&id));
            read((id, kind, i), dst)
        })
        .unwrap();
    assert_eq!(ids.next(), None);
    // The vector lists the PK family first. The seeded wire order is
    // D0, D2, B; the SHA-256 below pins that order separately.
    for kind in [Component::B, Component::D0, Component::D2] {
        for i in 0..6 {
            let a = hex(dealers[1].row(kind, i).unwrap());
            let b = hex(dealers[0].row(kind, i).unwrap());
            let sum = hex(candidate.row(kind, i).unwrap());
            check(format!("{kind:?} {i} {a} {b} {sum}"));
        }
        assert!(candidate.row(kind, 6).is_err());
    }
    let publication = candidate.publication();
    let mut pair = vec![0; 2 * Setup::WORDS];
    let key = h
        .bind_key(publication, &setup, &envelope, &mut pair, &mut work)
        .unwrap();
    let (pk, rlk) = key.families();
    check(format!(
        "aggregate {} {} {}",
        hex(pk),
        hex(rlk),
        hex(publication.envelope.0)
    ));
    check(format!("sha256 {}", hex(Sha256::digest(&envelope).into())));
    assert_eq!(expected.next(), None);
}
