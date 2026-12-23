// SPDX-License-Identifier: LGPL-3.0-only

use super::{Commitments, Fr, Packing, Sponge};
use ark_ff::{AdditiveGroup, MontFp};

#[test]
fn permutation_and_rate_boundaries() {
    let v1 = Commitments::default();
    // TACEO t4 (4d3e9b4). Checking every word catches a misplaced capacity
    // word even when a caller reads only the first output.
    let mut state = [0, 1, 2, 3].map(Fr::from);
    v1.permutation.permute(&mut state);
    assert_eq!(
        state,
        [
            MontFp!("786823568102245344938517132468097745676732687098822989626730198331658606391"),
            MontFp!(
                "16105493617470833344375945651585194737369509580406730765188791202038211593826"
            ),
            MontFp!("2169165722086073256768101917994796590773204847633762971322389403847680713675"),
            MontFp!(
                "20837792685223053096472825292260687493226094382304778455120670180090619921530"
            ),
        ]
    );

    // V1 SAFE (08b4dab), [ABSORB(n), SQUEEZE(1)] on 1..=n. At a full
    // rate the next word or squeeze must permute exactly once.
    let answers: [Fr; 15] = [
        MontFp!("19912464478151363787593211625542090129779279254391195964409740260899471308215"),
        MontFp!("12321253013769007109981842680271658541675498110913370947898056875618001990858"),
        MontFp!("9387162422898179540852907740917946782235035760091196240715691107117190142876"),
        MontFp!("19252438608603011764395744888923974036412276108203406729523428934147420063716"),
        MontFp!("20199361020367571624996504069371932526637957269701120744265049948931678063855"),
        MontFp!("3342922881285626184162089355349193584447362662581118911780559273952488891935"),
        MontFp!("2346798131385841836941686129514596645993817736357607728485709594892424069482"),
        MontFp!("6715702312643765996290492447216203266902121933749088543301092743320162927950"),
        MontFp!("16883686691385050033859251446011449006902565099792391428121239840730813452361"),
        MontFp!("12876178377109339625708279677775688533145367143922909229482932765402129762747"),
        MontFp!("13650193094808451015615490087612123652307253287607764291233053399682384774531"),
        MontFp!("19925078567552120483433397047555546570715255593215445890059884779118248687993"),
        MontFp!("17589688134772116686233600899652319902119098990794417410042840726331352998399"),
        MontFp!("8058447307301584066193616565224036710360718288198774555968435456921021869544"),
        MontFp!("13785417763165043743683917628106709754173552380968210676695673264685945914193"),
    ];
    for (n, expected) in (1..).zip(answers) {
        let mut sponge = v1.sponge(b"PK", n).unwrap();
        for i in 1..=n {
            sponge.push(Fr::from(i as u64)).unwrap();
        }
        assert_eq!(sponge.finish().unwrap(), expected);
    }
}

#[test]
fn declared_lengths_and_digit_limits() {
    let v1 = Commitments::default();
    // The top bit encodes ABSORB. Truncating a length would reuse a tag.
    assert!(v1.sponge(b"PK", 0).is_err());
    assert!(v1.sponge(b"PK", 1 << 31).is_err());
    assert!(v1.sponge(b"PK", (1 << 31) - 1).is_ok());
    assert!(v1.sponge(&[1; 65], 1).is_err());
    let mut sponge = v1.sponge(&[1; 64], 1).unwrap();
    sponge.push(Fr::ZERO).unwrap();
    assert!(sponge.push(Fr::ZERO).is_err());
    assert!(v1.sponge(b"PK", 1).unwrap().finish().is_err());
    assert!(core::mem::needs_drop::<Sponge<'_>>());

    // A digit outside [0, 2^60) would borrow from or carry into its neighbor.
    let p = Packing::new(53);
    let offset = 1 << 56;
    let end = (1 << 60) - offset;
    assert_eq!(p.digit(-offset), Ok(0));
    assert_eq!(p.digit(end - 1), Ok((1 << 60) - 1));
    assert!(p.digit(-offset - 1).is_err());
    assert!(p.digit(end).is_err());
    // The widest supported inputs need a second word even to encode zero.
    let mut s = v1.sponge(b"PK", 1).unwrap();
    Packing::new(62).absorb(&mut s, [0].into_iter()).unwrap();
    let radix = Fr::from(1u128 << 68);
    assert_eq!(
        s.state[1],
        Fr::from(1u128 << 64) * (radix * radix + radix + Fr::from(1))
    );
}

#[test]
fn labelled_leaf_and_partial_native_prefix() {
    let v1 = Commitments::default();
    // [0,1] becomes [1,0] inside leaf 0. The final two digits are both
    // 2^56. The header plus one carrier gives IO words 0x80000008, 1.
    let mut leaf = v1.sponge(b"SHARE_COMPUTATION_CHUNK", 8).unwrap();
    assert_eq!(
        leaf.state[0],
        Fr::from(0xdb2538ccd620451f9eb91fd6c557195b_u128)
    );
    for x in [0, 2, 2, 1, 0, 8, 2] {
        leaf.push(Fr::from(x)).unwrap();
    }
    let p = Packing::new(53);
    let before = leaf.state[2];
    p.absorb(&mut leaf, [1, 0].into_iter()).unwrap();
    assert_eq!(
        leaf.state[2] - before,
        MontFp!("110427941548649022227232605966439319328038209638486934606056240206315520")
    );
    // V1 absorb_from after two complete rates and the last two words.
    assert_eq!(
        *leaf.state,
        [
            MontFp!(
                "18431320876557313413131426225802105837330247532186662965132829547936166178785"
            ),
            MontFp!(
                "10306353640284432225585408130290370279479143831417467577703981317371519465278"
            ),
            MontFp!(
                "17741855355426633657631255891604399012448309998087237366052180964294514831150"
            ),
            MontFp!(
                "11866122503475623474502776647957248819959414525692753197620416796769274200303"
            ),
        ]
    );
    assert_eq!(
        leaf.finish().unwrap(),
        MontFp!("12158079200795902033457852775487289166224090761956252088204608237877512164995")
    );

    // One ascending carrier per limb, including a zero coefficient at the
    // end of each. These are the V1 state immediately before squeezing.
    let mut prefix = v1.sponge(b"THRESHOLD_DECRYPTION_SHARE", 2).unwrap();
    let q = 9007199254740881;
    for row in [[q - 7, q - 6, q - 5], [1, 2, 3]] {
        p.absorb(&mut prefix, row.into_iter()).unwrap();
    }
    assert_eq!(
        prefix.state[0],
        Fr::from(0x5e99faae44fedecc8bc9ec0c8f555463_u128)
    );
    assert_eq!(
        prefix.state[1],
        MontFp!("124231434242229967447105376063233826786277869727559039356187553661190144")
    );
    assert_eq!(
        prefix.state[2],
        MontFp!("110427941548649022227232605966439321986494201208318683872434874587545600")
    );
    assert_eq!(prefix.state[3], Fr::ZERO);
    let mut wrong = v1.sponge(b"AGGREGATED_SHARES", 2).unwrap();
    for i in [1, 2] {
        wrong.push(prefix.state[i]).unwrap();
    }
    let digest = prefix.finish().unwrap();
    assert_ne!(wrong.finish().unwrap(), digest);
    assert_eq!(
        digest,
        MontFp!("16431158619623162194023833935863783388928633413117544512437581206643254490658")
    );
}
