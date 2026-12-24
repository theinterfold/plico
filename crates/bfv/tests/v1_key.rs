// SPDX-License-Identifier: LGPL-3.0-only
#![cfg(feature = "v1")]

use plico_bfv::{
    Error,
    v1::{
        Commitments, EnvelopeCommitment, Family, Profile, Publication, RowCommitment, Session,
        Setup,
    },
};
use plico_math::rns::PolyError;
use sha2::{Digest, Sha256};

#[path = "../../../testing/seeded.rs"]
mod seeded;
use seeded::{digest, envelope, publication, request};

#[test]
fn reject_aliases_and_wrong_setup_before_retaining_a_key() {
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let h = Commitments::default();
    let mut bytes = envelope();
    let mut out = vec![1; 2 * Setup::WORDS];
    let mut work = vec![2; Setup::WORDS];
    let mut reject = |bytes: &[u8]| {
        assert!(
            h.bind_key(publication(), &setup, bytes, &mut out, &mut work)
                .is_err()
        )
    };
    bytes.copy_within(23..651301, 651301);
    reject(&bytes);
    bytes = envelope();
    // Magic, schema, PK length, RLK length, key-switch order, nested length,
    // row order, representation, degree, data size, URS and CRS respectively.
    for i in [0, 9, 13, 17, 18, 19, 23, 28, 30, 34, 3907693, 7815400] {
        bytes[i] ^= 1;
        reject(&bytes);
        bytes[i] ^= 1;
    }
    reject(&bytes[..bytes.len() - 1]);
    bytes.push(0);
    reject(&bytes);
    // Framing and duplicate rows must fail before hashing clears its work.
    assert!(work.iter().all(|&x| x == 2));
    assert!(out.iter().all(|&x| x == 1));
}

#[test]
#[cfg_attr(debug_assertions, ignore = "full-size V1 compatibility")]
fn all_twelve_reference_polynomials() {
    // SHA-256 of every power-basis u64, little-endian, from fhe.rs e454a38.
    // Changing even a single rejection or slot order changes the whole row.
    let vectors = [
        "12305db3ac5e83517130724dcdbe6e6eed4ed76f56ec3fd987e3f149c3a82ce6",
        "811c044827cbd329f6ff7483f60c439c0cc3fcc895d1db8637f7d738be64b340",
        "3bdfaf0e65466badaa5d1e09223574ae49feb59c85c339630a3eff54c1bd3982",
        "c7d20aac4ed02424cee9932ab113060170597d2c6ccad277223902120e762aec",
        "a60b6ecb58b361612930df1cc53f5041ddd70c206b71d1ca9a60f93c2bb512a8",
        "28873d30a261fbdf2dbe12d4abc0b09e26f7aac5b50df7990243d800aa4b8d48",
        "74f9f6c9bce7200faa2de6cfcf1aa759925ada2531b0c85c4ce1b60f37493e6f",
        "7dc990197f98920a9b5b69260b37d9b4c33f2e379dd311986bae73238c312c65",
        "5a83a1d5d0127a9d519d69b8f012806b7033675ef5f960c816fe3d5e04f66306",
        "6676adc14bb895ba4c7a18e6a3e39204120e2aea588e566d7bf44d96361fd630",
        "3c9b70bf193158405b9fd0e13f3fc665a9c0cafaa90002db157778989f4df86d",
        "af980a8a65edaffd9019d75f8d30c5b5b384e05d2f8acc07f7bc0a7444e122dc",
    ];
    let mut table = vec![0; Setup::WORDS];
    assert!(Setup::new(&mut table[1..]).is_err());
    let setup = Setup::new(&mut table).unwrap();
    let mut words = vec![7; Setup::WORDS];
    assert!(setup.row(Family::Crs, 6, &mut words).is_err());
    assert!(setup.row(Family::Urs, 0, &mut words[1..]).is_err());
    assert!(words.iter().all(|&x| x == 7));
    for (i, expected) in vectors.into_iter().enumerate().rev() {
        let family = if i < 6 { Family::Crs } else { Family::Urs };
        let row = setup.row(family, i % 6, &mut words).unwrap();
        let mut hash = Sha256::new();
        for x in row.residues() {
            hash.update(x.to_le_bytes());
        }
        assert_eq!(
            <[u8; 32]>::from(hash.finalize()),
            digest(expected),
            "setup polynomial {i}"
        );
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "full-size V1 compatibility")]
fn bind_both_families_and_link_the_first_row() {
    // Independent V1 reader at 08b4dab. D0 and D2 use a different SAFE
    // domain from b,a; the client proof uses the first ordered PK row.
    let h = Commitments::default();
    let mut table = vec![0; Setup::WORDS];
    let setup = Setup::new(&mut table).unwrap();
    let mut out = vec![7; 2 * Setup::WORDS];
    let mut work = vec![7; Setup::WORDS + 1];
    let mut bytes = envelope();
    let expected = publication();
    assert!(
        h.bind_key(expected, &setup, &bytes, &mut out[1..], &mut work)
            .is_err()
    );
    assert!(
        h.bind_key(expected, &setup, &bytes, &mut out, &mut work[2..])
            .is_err()
    );
    assert!(work.iter().all(|&x| x == 7));
    // Preserve every framing byte, encode exactly q0 in the first coefficient.
    let saved = bytes[37..44].to_vec();
    bytes[37..44].copy_from_slice(&4503599637200897u64.to_le_bytes()[..7]);
    assert!(matches!(
        h.bind_key(expected, &setup, &bytes, &mut out, &mut work),
        Err(Error::Arithmetic(PolyError::NonCanonicalResidue))
    ));
    assert!(work.iter().all(|&x| x == 0));
    bytes[37..44].copy_from_slice(&saved);
    // A changed D2_5 leaves row zero intact. A parser that authenticates only
    // the encryption key or one RLK row accepts this mutation.
    let pos = 7164120 + 14;
    bytes[pos] ^= 1;
    assert!(matches!(
        h.bind_key(expected, &setup, &bytes, &mut out, &mut work),
        Err(Error::InvalidContext)
    ));
    assert!(out.iter().all(|&x| x == 7));
    bytes[pos] ^= 1;
    let key = h
        .bind_key(expected, &setup, &bytes, &mut out, &mut work[1..])
        .unwrap();
    assert_eq!(key.encoded(), bytes);
    assert_eq!(
        key.families(),
        (
            digest("115c4c0ea72e39feea7ee9540e26040571dc1bc9184f96029cb5a0ca4a7e3375"),
            digest("12d77faf9090175e2b9016c40dc444987e831c26f85d988522a30c5cdab8d628")
        )
    );
    let ([b, a], row) = key.row_zero();
    assert_eq!(
        row,
        RowCommitment(digest(
            "0dd9b66c2014350825aa49136af62315353537b2e27432a39765e1bed1f8b30b"
        ))
    );
    assert_eq!(row, key.rows()[0]);
    for limb in b.chunks_exact(16384) {
        assert_eq!(limb[0], 13);
        assert!(limb[1..].iter().all(|&x| x == 0));
    }
    assert_eq!(
        a,
        setup
            .row(Family::Crs, 0, &mut work[1..])
            .unwrap()
            .residues()
    );
    key.check(publication()).unwrap();
    assert!(
        key.check(Publication {
            envelope: EnvelopeCommitment(row.0),
            ..expected
        })
        .is_err()
    );
    let mut changed = publication();
    changed.session = Session::new(Profile::Minimum, request(), &[0, 1]).unwrap();
    assert!(key.check(changed).is_err());
}
