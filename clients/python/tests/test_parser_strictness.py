# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Audit L5 + Python half of L11: strict proof/bundle parsing.

Every negative case asserts the verdict class AND the named reason
(``verify_detailed`` / ``MalformedBundle`` message), with the
unmutated vector bundle as the positive control: each mutation below
previously verified VALID, aliased to different bytes, or escaped as
a bare ``struct.error``.
"""

import copy
import json
import pathlib
import re

import pytest

from olympus_manifest import smt, verify, verify_against_manifest_detailed
from olympus_manifest.checkpoint_bundle import (
    MalformedBundle,
    parse_bundle_json,
    verify_bundle,
)
from olympus_manifest.proof import Verdict, record_tree_key, verify_detailed

VECTORS = json.loads((pathlib.Path(__file__).parent / "vectors.json").read_text())
ROOT = bytes.fromhex(VECTORS["manifest_root"])


def _inclusion():
    return copy.deepcopy(VECTORS["inclusion_bundle"])


def _exclusion():
    return copy.deepcopy(VECTORS["exclusion_bundle"])


def _assert_malformed(bundle, reason_part):
    outcome = verify_detailed(bundle, ROOT)
    assert outcome.verdict is Verdict.MALFORMED, outcome
    assert outcome.reason is not None and reason_part in outcome.reason, outcome
    # The class-only entry point agrees and never raises.
    assert verify(bundle, ROOT) is Verdict.MALFORMED


def test_positive_controls_verify_valid_with_no_reason():
    for bundle in (_inclusion(), _exclusion()):
        outcome = verify_detailed(bundle, ROOT)
        assert outcome.verdict is Verdict.VALID
        assert outcome.reason is None
        assert outcome.is_valid


@pytest.mark.parametrize("bad_version", [-1, 2**64, True, "1", 1.0, None])
def test_record_version_must_be_u64(bad_version):
    bundle = _inclusion()
    bundle["record_version"] = bad_version
    _assert_malformed(bundle, "record_version must be an unsigned 64-bit integer")


@pytest.mark.parametrize("bad_version", [-1, 2**64, True, "1"])
def test_dataset_version_must_be_u64(bad_version):
    bundle = _inclusion()
    bundle["version"] = bad_version
    _assert_malformed(bundle, "version must be an unsigned 64-bit integer")


def test_record_tree_key_rejects_out_of_range_version_by_name():
    # The public derivation names the bound instead of escaping as
    # struct.error; the u64 extremes still derive.
    for bad in (-1, 2**64, True):
        with pytest.raises(ValueError, match="unsigned 64-bit"):
            record_tree_key("alpha", "a-1", bad)
    assert len(record_tree_key("alpha", "a-1", 0)) == 32
    assert len(record_tree_key("alpha", "a-1", 2**64 - 1)) == 32


def test_unknown_bundle_field_is_malformed():
    bundle = _inclusion()
    bundle["evil"] = 1
    _assert_malformed(bundle, "unknown bundle field(s): evil")


def test_unknown_smt_proof_field_is_malformed():
    bundle = _inclusion()
    bundle["smt_proof"]["evil"] = 1
    _assert_malformed(bundle, "unknown smt_proof field(s): evil")


@pytest.mark.parametrize("target", ["bundle", "smt_proof"])
@pytest.mark.parametrize("unknown_string_key", [False, True])
def test_non_string_proof_object_key_is_malformed(target, unknown_string_key):
    bundle = _inclusion()
    obj = bundle if target == "bundle" else bundle["smt_proof"]
    if unknown_string_key:
        obj["extra"] = 1
    obj[42] = 1
    _assert_malformed(bundle, f"{target} keys must be strings")


def test_missing_smt_proof_field_is_malformed_not_smt_invalid():
    bundle = _inclusion()
    del bundle["smt_proof"]["parser_id"]
    _assert_malformed(bundle, "smt_proof fields are not exact: missing parser_id")


def test_exclusion_with_provenance_field_is_malformed():
    bundle = _exclusion()
    bundle["smt_proof"]["parser_id"] = "olympus.manifest@v1"
    _assert_malformed(bundle, "unexpected parser_id")


@pytest.mark.parametrize("content_hash", ["11" * 32, None, False])
def test_exclusion_with_invalid_content_hash_is_malformed(content_hash):
    bundle = _exclusion()
    bundle["content_hash"] = content_hash
    _assert_malformed(bundle, "content_hash must be absent or empty")


def test_exclusion_with_empty_content_hash_still_verifies():
    # The Rust producer serialises exclusion content_hash as absent,
    # but its default empty string is the same statement.
    bundle = _exclusion()
    bundle["content_hash"] = ""
    assert verify(bundle, ROOT) is Verdict.VALID
    del bundle["content_hash"]
    assert verify(bundle, ROOT) is Verdict.VALID


@pytest.mark.parametrize(
    "field,value",
    [
        ("manifest_root", "AB" * 32),  # uppercase hex
        ("manifest_root", " " + "ab" * 32),  # hex whitespace
        ("manifest_root", "zz" * 32),  # not hex at all
        ("manifest_root", "ab" * 31),  # 62 chars: not a hash32
        ("content_hash", "AB" * 32),
        ("content_hash", "ab cd" + "ab" * 30),
    ],
)
def test_hash_fields_must_be_64_lowercase_hex(field, value):
    bundle = _inclusion()
    bundle[field] = value
    _assert_malformed(bundle, f"{field} must be exactly 64 lowercase hex")


def test_int_key_does_not_alias_to_zero_bytes():
    # bytes(32) is 32 zero bytes; an int key must be malformed, not a
    # key mismatch against the zero key.
    bundle = _inclusion()
    bundle["smt_proof"]["key"] = 32
    _assert_malformed(bundle, "smt_proof.key is malformed")


def test_int_value_hash_does_not_alias_to_zero_bytes():
    bundle = _inclusion()
    bundle["smt_proof"]["value_hash"] = 32
    _assert_malformed(bundle, "smt_proof.value_hash is malformed")


def test_bool_sibling_bytes_are_malformed():
    bundle = _inclusion()
    bundle["smt_proof"]["siblings"][0] = [True] * 32
    _assert_malformed(bundle, "smt_proof.siblings[0] is malformed")


def test_int_sibling_does_not_alias_to_zero_bytes():
    bundle = _inclusion()
    bundle["smt_proof"]["siblings"][0] = 32
    _assert_malformed(bundle, "smt_proof.siblings[0] is malformed")


@pytest.mark.parametrize(
    "bad,error,reason",
    [
        (32, TypeError, "expected byte array, lowercase hex, or bytes, got int"),
        (0, TypeError, "expected byte array, lowercase hex, or bytes, got int"),
        (True, TypeError, "expected byte array, lowercase hex, or bytes, got bool"),
        ("AB" * 32, ValueError, "expected even-length lowercase hex"),
        ("ab cd", ValueError, "expected even-length lowercase hex"),
        (" ab", ValueError, "expected even-length lowercase hex"),
        ("abc", ValueError, "expected even-length lowercase hex"),
        ([True] * 32, ValueError, "byte array entries must be integers in 0..=255"),
        ([256], ValueError, "byte array entries must be integers in 0..=255"),
        ([-1], ValueError, "byte array entries must be integers in 0..=255"),
        ([1.0], ValueError, "byte array entries must be integers in 0..=255"),
        (None, TypeError, "expected byte array, lowercase hex, or bytes, got NoneType"),
        (1.5, TypeError, "expected byte array, lowercase hex, or bytes, got float"),
        ({"0": 1}, TypeError, "expected byte array, lowercase hex, or bytes, got dict"),
    ],
)
def test_to_bytes_rejects_aliasing_forms(bad, error, reason):
    with pytest.raises(error, match=rf"^{re.escape(reason)}$"):
        smt._to_bytes(bad)


@pytest.mark.parametrize(
    "good,expected",
    [
        ([1, 2, 255], b"\x01\x02\xff"),
        ("ab" * 32, bytes.fromhex("ab" * 32)),
        (b"\x01\x02", b"\x01\x02"),
        ([], b""),
    ],
)
def test_to_bytes_accepts_canonical_forms(good, expected):
    assert smt._to_bytes(good) == expected


def test_smt_verifiers_reject_unknown_fields():
    # Positive controls first: the unmutated proofs verify.
    inclusion = copy.deepcopy(VECTORS["inclusion_bundle"]["smt_proof"])
    exclusion = copy.deepcopy(VECTORS["exclusion_bundle"]["smt_proof"])
    assert smt.verify_existence(inclusion, ROOT) is True
    assert smt.verify_nonexistence(exclusion, ROOT) is True

    inclusion["evil"] = 1
    assert not smt._has_exact_fields(inclusion, smt._EXISTENCE_FIELDS)
    assert smt.verify_existence(inclusion, ROOT) is False
    exclusion["evil"] = 1
    assert not smt._has_exact_fields(exclusion, smt._NONEXISTENCE_FIELDS)
    assert smt.verify_nonexistence(exclusion, ROOT) is False


def test_shard_root_verifiers_reject_unknown_fields():
    sp = VECTORS["shard_scoped_proof"]
    existence = copy.deepcopy(sp["existence_proof"])
    nonexistence = copy.deepcopy(sp["nonexistence_proof"])
    shard_a = bytes.fromhex(sp["shard_a_root"])
    assert (
        smt.verify_existence_against_shard_root(
            existence, sp["existence_shard_id"], shard_a
        )
        is True
    )
    assert (
        smt.verify_nonexistence_against_shard_root(
            nonexistence, sp["nonexistence_shard_id"], shard_a
        )
        is True
    )
    existence["evil"] = 1
    assert not smt._has_exact_fields(existence, smt._EXISTENCE_FIELDS)
    assert (
        smt.verify_existence_against_shard_root(
            existence, sp["existence_shard_id"], shard_a
        )
        is False
    )
    nonexistence["evil"] = 1
    assert not smt._has_exact_fields(nonexistence, smt._NONEXISTENCE_FIELDS)
    assert (
        smt.verify_nonexistence_against_shard_root(
            nonexistence, sp["nonexistence_shard_id"], shard_a
        )
        is False
    )


def test_manifest_root_in_manifest_must_be_lowercase_hex():
    manifest = copy.deepcopy(VECTORS["manifest"])
    manifest["manifest_root"] = manifest["manifest_root"].upper()
    outcome = verify_against_manifest_detailed(_inclusion(), manifest)
    assert outcome.verdict is Verdict.MALFORMED, outcome
    assert "manifest_root must be exactly 64 lowercase hex" in outcome.reason


# ── audit L11: bundle JSON constants / surrogates ───────────────────────────
# A superseded bundle is refused by name as UNANCHORED only if its
# bytes parse strictly; NaN/Infinity and lone-surrogate escapes make
# it MALFORMED, matching the Rust serde parser (and the JS parser for
# the constants), instead of Python alone calling it UNANCHORED.


@pytest.mark.parametrize(
    "text,reason",
    [
        ('{"schema":"olympus-checkpoint-bundle/v8","x":NaN}', 'non-JSON constant "NaN"'),
        (
            '{"schema":"olympus-checkpoint-bundle/v8","x":Infinity}',
            'non-JSON constant "Infinity"',
        ),
        (
            '{"schema":"olympus-checkpoint-bundle/v8","x":-Infinity}',
            'non-JSON constant "-Infinity"',
        ),
        ('{"schema":"olympus-checkpoint-bundle/v9","x":NaN}', 'non-JSON constant "NaN"'),
        ('{"schema":"olympus-checkpoint-bundle/v8","x":1e999}', "is not finite"),
        ('{"schema":"olympus-checkpoint-bundle/v8","x":"\\ud800"}', "lone-surrogate"),
        ('{"schema":"olympus-checkpoint-bundle/v8","\\ud800":1}', "lone-surrogate"),
        (
            '{"schema":"olympus-checkpoint-bundle/v8","x":["\\udc00"]}',
            "lone-surrogate",
        ),
    ],
)
def test_bundle_json_rejects_constants_and_lone_surrogates(text, reason):
    with pytest.raises(MalformedBundle, match=reason):
        parse_bundle_json(text)


def test_superseded_bundle_clean_bytes_still_unanchored_by_name():
    # Positive control: the same superseded schema with strictly
    # parseable bytes (valid surrogate pair included) is UNANCHORED
    # superseded_schema_v8, not MALFORMED.
    bundle = parse_bundle_json(
        '{"schema":"olympus-checkpoint-bundle/v8","x":"\\ud83d\\ude00"}'
    )
    verdict = verify_bundle(bundle, b"\x00" * 64, openssl="/nonexistent/openssl")
    assert verdict.verdict == "UNANCHORED"
    assert verdict.reason == "superseded_schema_v8"


@pytest.mark.parametrize("bad", ["zz" * 32, "ab" * 31, None])
def test_shard_root_verifiers_validate_unused_upper_siblings(bad):
    # Only the leaf-side 192 siblings are folded, but the other 64 must still
    # be 32-byte hashes, as in the Rust and JS verifiers (audit V9-L1).
    sp = VECTORS["shard_scoped_proof"]
    shard_a = bytes.fromhex(sp["shard_a_root"])
    existence = copy.deepcopy(sp["existence_proof"])
    nonexistence = copy.deepcopy(sp["nonexistence_proof"])
    existence["siblings"][255] = bad
    nonexistence["siblings"][200] = bad
    assert (
        smt.verify_existence_against_shard_root(
            existence, sp["existence_shard_id"], shard_a
        )
        is False
    )
    assert (
        smt.verify_nonexistence_against_shard_root(
            nonexistence, sp["nonexistence_shard_id"], shard_a
        )
        is False
    )
