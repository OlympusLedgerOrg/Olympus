// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! OpenTimestamps receipts against Bitcoin headers, with the real receipts of the
//! first two entries of the public archive and the real blocks they name.

use olympus_verifier::bitcoin_time::{parse_receipt, TimeVerdict, TrustedHeaders};

/// The receipts of entries 1 and 2 of `OlympusLedgerOrg/olympus-checkpoints`
/// and the anchor hashes those entries state, with the real blocks.
const PUBLISHED: [(&str, &str, u64, u32); 2] = [
    (
        "2adcd7155ae128fdda12771b2d81850d7c938757a250efebb6f321c710d903a1",
        include_str!("fixtures/published_receipt_1.hex"),
        980_847,
        1_797_717_656,
    ),
    (
        "555491970df7d978944f5265b68732b40c4679dcd3eb190c1de4490a85587ab8",
        include_str!("fixtures/published_receipt_2.hex"),
        980_866,
        1_797_735_111,
    ),
];
const REAL_HEADERS: &str = include_str!("fixtures/bitcoin_headers.json");

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text.split_ascii_whitespace().collect::<String>()).unwrap()
}

#[test]
fn real_receipts_match_the_real_bitcoin_blocks() {
    let headers = TrustedHeaders::parse(REAL_HEADERS).unwrap();
    for (digest, receipt, height, time) in PUBLISHED {
        let digest = unhex(digest).try_into().unwrap();
        let claims = parse_receipt(&unhex(receipt), &digest).unwrap();
        let TimeVerdict::Verified(block) = headers.check(&claims) else {
            panic!("block {height} should match");
        };
        assert_eq!((block.height, block.time), (height, time));
    }
}

#[test]
fn a_header_for_the_right_height_with_another_root_is_a_mismatch() {
    let (digest, receipt, ..) = PUBLISHED[1];
    let digest = unhex(digest).try_into().unwrap();
    let mut claims = parse_receipt(&unhex(receipt), &digest).unwrap();
    claims[0].merkle_root[0] ^= 1;
    let headers = TrustedHeaders::parse(REAL_HEADERS).unwrap();
    assert_eq!(headers.check(&claims), TimeVerdict::Mismatch(980_866));
}

#[test]
fn damaged_receipts_are_refused() {
    let (digest, receipt, ..) = PUBLISHED[0];
    let digest: [u8; 32] = unhex(digest).try_into().unwrap();
    let good = unhex(receipt);
    let refused = |bytes: &[u8]| parse_receipt(bytes, &digest).unwrap_err();

    assert!(refused(&good[1..]).contains("not a detached"));
    assert!(refused(&good[..good.len() - 1]).contains("cut short"));
    assert!(refused(&[&good[..], &[0]].concat()).contains("after its end"));
    let mut unknown = good.clone();
    unknown[65] = 0x99;
    assert!(refused(&unknown).contains("unknown operation 0x99"));

    let head = &good[..65];
    let pending = [
        head,
        &[0x00],
        &[0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e],
        &[0],
    ]
    .concat();
    assert!(refused(&pending).contains("no Bitcoin attestation"));
    let deep = [head, &[0xf0, 0x00].repeat(300)].concat();
    assert!(refused(&deep).contains("nests too deeply"));
    // One long message, then branches that each copy it 200 times.
    let bitcoin = [
        &[0x00, 0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01][..],
        &[1, 1],
    ]
    .concat();
    let long = [&[0xf0, 0xa0, 0x1f][..], &[0x42; 4000]].concat();
    let branch = [&[0xf0, 0x00].repeat(200)[..], &[0x08], &bitcoin].concat();
    let wide = [&[0xff][..], &branch].concat().repeat(8);
    assert!(refused(&[head, &long, &wide, &branch].concat()).contains("expands to more"));
}

#[test]
fn unusable_headers_are_refused() {
    let refused = |json: &str| TrustedHeaders::parse(json).err().unwrap();
    let good = REAL_HEADERS;
    assert!(refused(&good.replace("mainnet", "testnet")).contains("bitcoin-mainnet"));
    assert!(refused(&good.replace("980847", "980867")).contains("heights must increase"));
    // The first header's nonce, then one hash digit.
    assert!(refused(&good.replace("36dd2029", "36dd2028")).contains("does not hash to"));
    assert!(refused(&good.replace("0ca83a\"", "0ca83b\"")).contains("does not hash to"));
    assert!(
        refused(r#"{"schema_version":1,"network":"bitcoin-mainnet","headers":[]}"#)
            .contains("expected 1 to")
    );
}
