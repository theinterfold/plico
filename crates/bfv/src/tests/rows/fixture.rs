// SPDX-License-Identifier: LGPL-3.0-only

// Read-only compatibility vectors. These identify no authorized ceremony.
#[derive(Clone, Copy)]
pub enum Family {
    Crs,
    Urs,
}

impl Family {
    pub fn seed(self) -> [u8; 32] {
        match self {
            Self::Crs => [
                0x23, 0x5a, 0x38, 0xb7, 0x34, 0xd5, 0xf8, 0x73, 0xbd, 0x8e, 0x54, 0x79, 0xa1, 0x9b,
                0x88, 0x03, 0xe2, 0xc6, 0xf8, 0x2d, 0x76, 0x92, 0x71, 0x34, 0x78, 0x52, 0xd4, 0x1f,
                0xc1, 0xbe, 0x8d, 0xb5,
            ],
            Self::Urs => [
                0x1e, 0xf7, 0xb9, 0xcd, 0xfa, 0x8c, 0xc7, 0x3f, 0xa2, 0x9a, 0xf4, 0xc1, 0x89, 0x75,
                0xd7, 0x37, 0xc3, 0x96, 0xab, 0x27, 0x9a, 0xed, 0x56, 0x92, 0xb0, 0x23, 0x5b, 0xfc,
                0xcd, 0x77, 0x88, 0x4b,
            ],
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Crs => "crs",
            Self::Urs => "urs",
        }
    }
}

pub fn uniform(q: u64, word: u64) -> Option<u64> {
    let z = u128::from(q) * u128::from(word);
    ((z as u64) >= q.wrapping_neg() % q).then_some((z >> 64) as u64)
}

pub fn vectors(family: Family) -> impl Iterator<Item = [&'static str; 8]> {
    include_str!("../rows.txt")
        .lines()
        .map(|line| {
            let mut words = line.split_ascii_whitespace();
            let row = core::array::from_fn(|_| words.next().unwrap());
            assert!(words.next().is_none());
            row
        })
        .filter(move |r| r[0] == family.name())
}

pub fn verify_rows(family: Family, anchors: &[(&str, &str)]) -> bool {
    anchors.len() == 6
        && vectors(family)
            .enumerate()
            .map(|(i, f)| {
                assert_eq!(f[1].parse::<usize>().unwrap(), i);
                (f[6], f[7])
            })
            .eq(anchors.iter().copied())
}
