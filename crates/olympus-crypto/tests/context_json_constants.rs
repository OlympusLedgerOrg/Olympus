// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! `context.json` is what non-Rust agents read instead of this crate, and its
//! `critical_constants` quotes the domain prefixes that go into the hashes.
//!
//! Each quote is checked against the constant **and** against the hash the
//! constant feeds, because those are not the same claim: `node_hash` composes
//! `NODE_PREFIX` with `SEP`, so the quoted `OLY:NODE:V1|` is the preimage
//! prefix, not the constant's value. A test that only compared quoted strings
//! would keep passing while every consumer of the file recomputed the wrong
//! bytes. The structured leaf layout is compared component by component in
//! order for the same reason: the components are a byte sequence, so a token
//! found somewhere in the prose proves nothing about the bytes it names.

use olympus_crypto::{
    blake3_hash, empty_leaf, leaf_hash, length_prefixed, node_hash, EMPTY_LEAF_PREFIX,
    LEAF_BODY_FIELD_COUNT, LEAF_OBJECT_TYPE, LEAF_PREFIX, LEAF_VERSION, NODE_PREFIX, OLY_NAMESPACE,
    OLY_STRUCT_MARKER, SEP,
};

fn context_json() -> serde_json::Value {
    let path = format!("{}/../../context.json", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

fn quoted_value(context: &serde_json::Value, key: &str) -> String {
    context["critical_constants"][key]
        .as_str()
        .unwrap_or_else(|| panic!("context.json: critical_constants.{key} must be a string"))
        .to_owned()
}

#[test]
fn context_json_node_prefix_is_the_node_hash_preimage_prefix() {
    let quoted = quoted_value(&context_json(), "node_prefix");

    let mut expected = Vec::from(NODE_PREFIX);
    expected.extend_from_slice(SEP);
    assert_eq!(
        quoted.as_bytes(),
        expected.as_slice(),
        "context.json quotes the node domain as OLY:NODE:V1|"
    );

    // The quoted prefix must be the one `node_hash` actually hashes:
    // NODE_PREFIX || SEP || left || SEP || right.
    let (left, right) = ([0x11u8; 32], [0x22u8; 32]);
    let mut preimage = expected;
    preimage.extend_from_slice(&left);
    preimage.extend_from_slice(SEP);
    preimage.extend_from_slice(&right);
    assert_eq!(
        node_hash(&left, &right),
        blake3_hash(&[preimage.as_slice()]),
        "node_hash no longer hashes the domain prefix context.json quotes"
    );
}

#[test]
fn context_json_empty_leaf_prefix_is_the_empty_leaf_preimage() {
    let quoted = quoted_value(&context_json(), "empty_leaf_prefix");

    assert_eq!(
        quoted.as_bytes(),
        EMPTY_LEAF_PREFIX,
        "context.json quotes the empty-leaf sentinel domain"
    );
    assert_eq!(
        empty_leaf(),
        blake3_hash(&[quoted.as_bytes()]),
        "empty_leaf() no longer hashes the prefix context.json quotes"
    );
}

#[test]
fn context_json_legacy_leaf_prefix_is_the_pinned_legacy_tag() {
    let quoted = quoted_value(&context_json(), "leaf_prefix_legacy");
    // The field carries a prose suffix; the tag itself is the first token.
    let tag = quoted.split_whitespace().next().unwrap_or_default();

    let mut expected = Vec::from(LEAF_PREFIX);
    expected.extend_from_slice(SEP);
    assert_eq!(
        tag.as_bytes(),
        expected.as_slice(),
        "context.json quotes the retained legacy leaf tag"
    );
}

#[test]
fn context_json_structured_leaf_prefix_matches_the_leaf_hash_preimage() {
    let described = quoted_value(&context_json(), "leaf_prefix_format");
    let namespace = std::str::from_utf8(OLY_NAMESPACE).expect("OLY_NAMESPACE is ASCII");

    // The label and the layout are separate claims, and both are compared
    // exactly: the label must name the ADR that defines the bytes, and the
    // expression must list the prefix components in the order `leaf_hash`
    // hashes them.
    let (label, expression) = described.split_once(": ").unwrap_or_else(|| {
        panic!("context.json: leaf_prefix_format must read `<label>: <expression>`: {described:?}")
    });
    assert_eq!(
        label, "ADR-0005 structured binary",
        "context.json: leaf_prefix_format must name the ADR that defines the layout: {described:?}"
    );
    let components: Vec<String> = expression
        .split("||")
        .map(|component| component.trim().to_owned())
        .collect();
    let expected = [
        format!("u8({OLY_STRUCT_MARKER:#04x})"),
        format!("'{namespace}'"),
        "u8(LEAF)".to_owned(),
        "u8(V1)".to_owned(),
        "lp(shard_id)".to_owned(),
    ];
    assert_eq!(
        components, expected,
        "context.json: leaf_prefix_format must describe the ADR-0005 prefix in hash order: \
         {described:?}"
    );

    // The assertions above only prove the prose is spelled the way the
    // constants are named. Build the prefix in the stated order, append the
    // ADR-0005 body, and require that `leaf_hash` returns BLAKE3 of exactly
    // that preimage — otherwise the file describes bytes nobody hashes.
    let shard = b"files";
    let (key, value) = ([0x33u8; 32], [0x44u8; 32]);
    let parser: &[u8] = b"fallback@1.0.0";
    let (cpv, model): (&[u8], &[u8]) = (b"v1", b"none");

    let mut preimage = Vec::new();
    preimage.push(OLY_STRUCT_MARKER);
    preimage.extend_from_slice(OLY_NAMESPACE);
    preimage.push(LEAF_OBJECT_TYPE);
    preimage.push(LEAF_VERSION);
    preimage.extend_from_slice(&length_prefixed(shard));
    preimage.push(LEAF_BODY_FIELD_COUNT);
    preimage.extend_from_slice(&length_prefixed(&key));
    preimage.extend_from_slice(&value);
    preimage.extend_from_slice(&length_prefixed(parser));
    preimage.extend_from_slice(&length_prefixed(cpv));
    preimage.extend_from_slice(&length_prefixed(model));

    assert_eq!(
        leaf_hash(shard, &key, &value, parser, cpv, model),
        blake3_hash(&[preimage.as_slice()]),
        "leaf_hash does not hash the structured prefix context.json describes"
    );
}
