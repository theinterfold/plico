// SPDX-License-Identifier: LGPL-3.0-only
// Public SS definitions from Interfold 08b4dab, crates/bfv/params.

use crate::{Error, sharing::Committee};
use plico_math::rns::{Modulus, Ring};

pub(super) const N: usize = 16384;
pub(super) const L: usize = 6;
pub(super) const COORDS: [u8; 19] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];

const fn modulus(q: u64) -> Modulus {
    match Modulus::new(q) {
        Ok(m) => m,
        Err(_) => panic!("invalid profile modulus"),
    }
}

static THRESHOLD: [Modulus; L] = [
    modulus(4503599637200897),
    modulus(4503599635628033),
    modulus(4503599634644993),
    modulus(4503599634579457),
    modulus(4503599633989633),
    modulus(4503599632613377),
];
static TRANSPORT: [Modulus; 2] = [modulus(18014398510661633), modulus(18014398511382529)];

/// Read existing secure-16384 SS records on public fixtures. All three
/// definitions use the same level-zero rings and reference strings. None
/// authorizes a new ceremony, proof, publication or private operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Minimum,
    Micro,
    Small,
}

impl Profile {
    pub(super) fn committee(self) -> Result<Committee<'static>, Error> {
        let (n, h, t) = self.sizes();
        Committee::new(self.threshold(), &COORDS[..n], h, t)
    }

    pub const STATEMENT: &'static str = "interfold-bfv-v5";
    pub const PLAINTEXT: u64 = 65537;
    pub const ERROR: u8 = 20;
    pub const USER_ERROR: u128 = 438110171750601850880;
    pub const FAN_IN: usize = 5000;
    pub const DEPTH: u8 = 3;
    pub const WIDTH: usize = 50;

    /// Resolve the authenticated configuration. An unknown statement or
    /// committee never falls back to another definition with the same primes.
    pub fn resolve(id: [u8; 32], statement: &str) -> Result<Self, Error> {
        if statement != Self::STATEMENT {
            return Err(Error::InvalidContext);
        }
        [Self::Minimum, Self::Micro, Self::Small]
            .into_iter()
            .find(|p| p.id() == id)
            .ok_or(Error::InvalidContext)
    }

    /// Interfold's ABI configuration ID for the complete parameter pair.
    pub fn id(self) -> [u8; 32] {
        match self {
            Self::Minimum => [
                227, 3, 152, 249, 24, 118, 30, 109, 128, 220, 200, 252, 235, 203, 76, 37, 234, 240,
                80, 65, 76, 9, 200, 32, 245, 95, 154, 247, 111, 153, 136, 35,
            ],
            Self::Micro => [
                86, 16, 88, 197, 40, 7, 213, 140, 117, 118, 207, 95, 182, 42, 245, 72, 13, 108,
                141, 6, 197, 234, 212, 252, 33, 188, 196, 204, 160, 178, 212, 59,
            ],
            Self::Small => [
                29, 155, 2, 168, 173, 212, 212, 200, 224, 174, 214, 144, 83, 47, 245, 201, 63, 203,
                1, 168, 141, 177, 194, 221, 148, 171, 211, 192, 97, 232, 169, 65,
            ],
        }
    }

    /// Full membership N, accepted dealers H, opening quorum T+1.
    pub fn sizes(self) -> (usize, usize, usize) {
        match self {
            Self::Minimum => (3, 2, 2),
            Self::Micro => (9, 5, 5),
            Self::Small => (19, 14, 10),
        }
    }

    /// Inclusive B_sm in little-endian words. Use the depth-three bound for
    /// the entire execution, even when a particular output has lower depth.
    pub fn smudging(self) -> [u64; 5] {
        match self {
            Self::Minimum => [
                0,
                0xd9039e7b2010e000,
                0x07a08064e68d8882,
                0x2fdbfa95053bdd01,
                0x18767e6,
            ],
            Self::Micro => [
                0,
                0x5b610501e097e000,
                0x3d6afd4ee3794bd4,
                0x2c8d3d751b4c3c0e,
                0x2947f548,
            ],
            Self::Small => [
                0,
                0x94daf75122a4e000,
                0xcee1a90c4c86e84e,
                0xc8a38030b1bce489,
                0x1846795b2,
            ],
        }
    }

    pub fn threshold(self) -> Ring<'static> {
        Ring::new(N, &THRESHOLD).unwrap()
    }

    /// Transport uses the first threshold prime as its plaintext modulus.
    pub fn transport(self) -> Ring<'static> {
        Ring::new(N, &TRANSPORT).unwrap()
    }
}

/// Caller-authenticated chain ID, deployment, full request ID and digest of
/// ordered committee identities with their coordinate map.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub chain: [u8; 32],
    pub contract: [u8; 20],
    pub id: [u8; 32],
    pub committee: [u8; 32],
}

/// A frozen set of original zero-based party IDs in committee order.
/// The application verifies eligibility and authenticates this exact set.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Session<'a> {
    pub(super) profile: Profile,
    pub(super) request: Request,
    pub(super) roster: &'a [u8],
}

impl<'a> Session<'a> {
    pub fn new(profile: Profile, request: Request, roster: &'a [u8]) -> Result<Self, Error> {
        let (n, h, _) = profile.sizes();
        if roster.len() != h
            || !roster.is_sorted_by(|a, b| a < b)
            || usize::from(roster[h - 1]) >= n
        {
            return Err(Error::InvalidMembers);
        }
        Ok(Self {
            profile,
            request,
            roster,
        })
    }

    pub fn profile(self) -> Profile {
        self.profile
    }

    pub fn roster(self) -> &'a [u8] {
        self.roster
    }
}
