// SPDX-License-Identifier: LGPL-3.0-only

mod fixture;
use fixture::{Family, uniform, verify_rows};

// Coefficient digests from the independent V1 replay paired with the
// verifier's decimal constants. Keep these independent of the vector reader.
const CRS: [(&str, &str); 6] = [
    (
        "12305db3ac5e83517130724dcdbe6e6eed4ed76f56ec3fd987e3f149c3a82ce6",
        "15421073189111819337929924723315792343247711604169103913635665616687243804606",
    ),
    (
        "811c044827cbd329f6ff7483f60c439c0cc3fcc895d1db8637f7d738be64b340",
        "734863481954081705758484095239010690682936517782169313709470229892501714496",
    ),
    (
        "3bdfaf0e65466badaa5d1e09223574ae49feb59c85c339630a3eff54c1bd3982",
        "6292642613420202668142712434527082648530110682167710551502951676983350275883",
    ),
    (
        "c7d20aac4ed02424cee9932ab113060170597d2c6ccad277223902120e762aec",
        "6034053676451792929476737770516835267638398890068325166220651599570010113604",
    ),
    (
        "a60b6ecb58b361612930df1cc53f5041ddd70c206b71d1ca9a60f93c2bb512a8",
        "14084382367851414919806131198326964201693588086172447550934217498830650489953",
    ),
    (
        "28873d30a261fbdf2dbe12d4abc0b09e26f7aac5b50df7990243d800aa4b8d48",
        "12326171667794262605656706597015046119710079053062585812749067329293510493851",
    ),
];
const URS: [(&str, &str); 6] = [
    (
        "74f9f6c9bce7200faa2de6cfcf1aa759925ada2531b0c85c4ce1b60f37493e6f",
        "224059420995110256882490790711148001635323979752363377936653591650541895282",
    ),
    (
        "7dc990197f98920a9b5b69260b37d9b4c33f2e379dd311986bae73238c312c65",
        "17672149973596647946127249047917659568235785447365783235728309014767924631017",
    ),
    (
        "5a83a1d5d0127a9d519d69b8f012806b7033675ef5f960c816fe3d5e04f66306",
        "11447800499370780308316278802849779236483583126407700163633336905513821449597",
    ),
    (
        "6676adc14bb895ba4c7a18e6a3e39204120e2aea588e566d7bf44d96361fd630",
        "6113156716239153001253912021873163606924053758331295673017266265297541418766",
    ),
    (
        "3c9b70bf193158405b9fd0e13f3fc665a9c0cafaa90002db157778989f4df86d",
        "380570051403084065450462453795339269665090224473704182585428697639453769115",
    ),
    (
        "af980a8a65edaffd9019d75f8d30c5b5b384e05d2f8acc07f7bc0a7444e122dc",
        "5630816878862633862821354053500073095982883724508434598958539439657181623055",
    ),
];

#[test]
fn rejected_word_does_not_consume_a_slot() {
    // Both draws belong to CRS row 0, limb 0, slot 1748. Accepting the
    // first low product shifts every subsequent evaluation by one.
    let q = crate::THRESHOLD[0];
    assert_eq!(uniform(q, 17499898129405402858), None);
    assert_eq!(uniform(q, 1196069055785986940), Some(292009047460144));
}

#[test]
fn all_twelve_anchors_have_fixed_roles_and_indices() {
    // CRS and URS share a shape. Bind the ordered pairs so neither a valid
    // digest alone nor a valid commitment alone can replace a row.
    for (family, hex) in [
        (
            Family::Crs,
            "235a38b734d5f873bd8e5479a19b8803e2c6f82d769271347852d41fc1be8db5",
        ),
        (
            Family::Urs,
            "1ef7b9cdfa8cc73fa29af4c18975d737c396ab279aed5692b0235bfccd77884b",
        ),
    ] {
        let expected =
            core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        assert_eq!(family.seed(), expected);
    }
    let (a, b) = (&CRS, &URS);
    assert_eq!(include_str!("rows.txt").lines().count(), 12);
    assert!(verify_rows(Family::Crs, a));
    assert!(verify_rows(Family::Urs, b));
    assert!(!verify_rows(Family::Crs, b));
    assert!(!verify_rows(Family::Urs, &b[..5]));
    let mut changed = *b;
    changed[0].0 = a[0].0;
    assert!(!verify_rows(Family::Urs, &changed));
    changed[0] = (b[0].0, a[0].1);
    assert!(!verify_rows(Family::Urs, &changed));
    let mut changed = *a;
    changed.swap(0, 1);
    assert!(!verify_rows(Family::Crs, &changed));
    changed[1] = changed[0];
    assert!(!verify_rows(Family::Crs, &changed));
}
