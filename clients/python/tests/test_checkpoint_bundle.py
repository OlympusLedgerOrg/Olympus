# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

"""Shared differential bundle fixtures: verdict, exit code, reason and
witness status must agree across the JS, Rust and Python bundle
verifiers. Bundle v9 only; superseded v8/v7/v6 fixtures must be
refused by name as UNANCHORED, and an injected ``ed25519`` block in a
v9 bundle is an unknown field.

Fixture cases that reach the SLH-DSA leg run only when
``OLYMPUS_TEST_OPENSSL`` names an OpenSSL 3.5+ executable. Superseded
refusal and witness parse/cap/label refusals happen before any
signature work and run unconditionally.
"""

import copy
import json
import os
import re
from pathlib import Path

import pytest
from olympus_manifest.checkpoint_bundle import (
    InvalidBundle,
    MalformedBundle,
    parse_anchor_pin,
    parse_bundle_json,
    parse_witness_pin_json,
    roster_pin_id,
    verify_bundle,
)

VECTORS = Path(__file__).resolve().parents[3] / "verifiers/test_vectors"
FIXTURES = json.loads(
    (VECTORS / "checkpoint_bundle_v9_vectors.json").read_text(encoding="utf-8")
)
V9_PATH = VECTORS / "checkpoint_bundle_v9_vectors.json"


def _openssl():
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if not openssl:
        pytest.skip("set OLYMPUS_TEST_OPENSSL to the absolute path of OpenSSL 3.5+")
    return openssl


def _check_case(case, pinned, openssl):
    pin = parse_anchor_pin(case["anchor_pin"]) if case.get("anchor_pin") else None
    witness_pin = None
    raw_pin = next(
        (case[k] for k in ("witness_pin", "witnesses", "witness_keys") if case.get(k) is not None),
        None,
    )
    if raw_pin is not None:
        witnesses = raw_pin["witnesses"] if isinstance(raw_pin, dict) else raw_pin
        witness_pin = [bytes.fromhex(w) for w in witnesses]
    kwargs = {
        "witness_pin": witness_pin,
        "require_witness": bool(case.get("require_witness", False)),
        "openssl": openssl,
    }
    if case["expect_verdict"] == "INVALID":
        with pytest.raises(InvalidBundle) as caught:
            verify_bundle(case["bundle"], pinned, pin, **kwargs)
        assert case["expect_reason"] in str(caught.value), case["name"]
    elif case["expect_verdict"] == "MALFORMED":
        with pytest.raises(MalformedBundle) as caught:
            verify_bundle(case["bundle"], pinned, pin, **kwargs)
        if case.get("expect_reason"):
            assert case["expect_reason"] in str(caught.value), case["name"]
    else:
        result = verify_bundle(case["bundle"], pinned, pin, **kwargs)
        assert result.verdict == case["expect_verdict"], case["name"]
        assert result.reason == case["expect_reason"], case["name"]
        if case.get("expect_witness_status") is not None:
            assert result.witness_status == case["expect_witness_status"], case["name"]
        if case.get("expect_roster_pin") is not None:
            assert case["expect_roster_pin"] in "\n".join(result.lines), case["name"]


def test_bundle_v9_differential_fixtures():
    openssl = _openssl()
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    for case in FIXTURES["cases"]:
        _check_case(case, pinned, openssl)


def test_superseded_schemas_refused_by_name_without_openssl():
    # Refusal by name happens before any signature work: no OpenSSL
    # needed, never VALID, witness status "superseded".
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    for case in FIXTURES["cases"]:
        if case["expect_reason"] and case["expect_reason"].startswith(
            "superseded_schema_"
        ):
            result = verify_bundle(
                case["bundle"], pinned, openssl="/nonexistent/openssl"
            )
            assert result.verdict == "UNANCHORED", case["name"]
            assert result.reason == case["expect_reason"], case["name"]
            assert result.witness_status == "superseded", case["name"]
            assert "refused by name" in result.lines[0], case["name"]


@pytest.mark.parametrize(
    "extra,reason",
    [
        ({"extra": "\ud800"}, "lone-surrogate string escape"),
        ({"\udc00": None}, "lone-surrogate string escape"),
        ({"extra": [{"deep": "x\ud800y"}]}, "lone-surrogate string escape"),
        ({"number": float("inf")}, "number is not finite"),
        ({"number": float("nan")}, "number is not finite"),
    ],
)
def test_superseded_object_with_unrepresentable_value_is_malformed(extra, reason):
    # The object entry point classifies like the text parser: a
    # superseded bundle carrying a value JSON text cannot represent
    # is MALFORMED, never UNANCHORED by name. Positive control: the
    # clean superseded fixtures above still return UNANCHORED.
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    bundle = {"schema": "olympus-checkpoint-bundle/v8", **extra}
    with pytest.raises(MalformedBundle, match=reason):
        verify_bundle(bundle, pinned, openssl="/nonexistent/openssl")


def test_cyclic_bundle_object_is_malformed():
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    bundle = {"schema": "olympus-checkpoint-bundle/v8"}
    bundle["self"] = bundle
    with pytest.raises(MalformedBundle, match="cycle"):
        verify_bundle(bundle, pinned, openssl="/nonexistent/openssl")


def test_injected_ed25519_block_is_unknown_field_without_openssl():
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    bundle = copy.deepcopy(FIXTURES["cases"][0]["bundle"])
    assert "ed25519" not in bundle
    bundle["ed25519"] = {"scheme": "Ed25519 (RFC 8032)"}
    with pytest.raises(MalformedBundle, match="exactly the keys"):
        verify_bundle(bundle, pinned, openssl="/nonexistent/openssl")


def _v9_bundle(witness):
    bundle = copy.deepcopy(FIXTURES["cases"][0]["bundle"])
    bundle["witness"] = witness
    return bundle


def _witness(**overrides):
    block = {
        "threshold": "2",
        "roster": ["00" * 64, "11" * 64],
        "approvals": [],
        "witness_status": "unsatisfied",
    }
    block.update(overrides)
    return block


def test_bundle_v9_witness_ladder():
    openssl = _openssl()
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    anchor = parse_anchor_pin(FIXTURES["cases"][0]["anchor_pin"])
    approval = {"key_id_hex": "22" * 32, "signature_hex": "33" * 29792}

    def run(witness, **kwargs):
        return verify_bundle(
            _v9_bundle(witness), pinned, anchor, openssl=openssl, **kwargs
        )

    result = run(None)
    assert (result.verdict, result.witness_status) == ("VALID", "off")
    result = run(None, require_witness=True)
    assert (result.verdict, result.reason) == (
        "WITNESS_UNSATISFIED",
        "witness_required_no_pin",
    )
    result = run(_witness(roster=[]))
    assert (result.verdict, result.witness_status) == ("VALID", "unsatisfied")
    result = run(
        _witness(
            roster=[f"{i:02x}" * 64 for i in range(17)],
            witness_status="legacy_oversized_roster",
        ),
        require_witness=True,
        witness_pin=[pinned],
    )
    assert (result.verdict, result.reason, result.witness_status) == (
        "WITNESS_UNSATISFIED",
        "witness_required_unsatisfied",
        "legacy_oversized_roster",
    )
    # Approvals that do not count: unsatisfied without a pin, and a
    # producer satisfied label over them is INVALID.
    result = run(_witness(approvals=[approval, approval]))
    assert (result.verdict, result.witness_status) == ("VALID", "unsatisfied")
    with pytest.raises(InvalidBundle) as caught:
        run(_witness(approvals=[approval], witness_status="satisfied"))
    assert "witness_status_mismatch" in str(caught.value)


def test_witness_parse_caps_and_label_are_malformed():
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    approval = {"key_id_hex": "22" * 32, "signature_hex": "33" * 29792}
    keys = "anchor_hash, anchoring, append, checkpoint, consistency, digests, pq_signature, schema"
    roster_cap = "witness.witness_status legacy_oversized_roster holds exactly when the roster exceeds the cap of 16"
    malformed = [
        # v9 without the witness key.
        (
            {k: v for k, v in _v9_bundle(None).items() if k != "witness"},
            f"bundle must have exactly the keys {keys}, witness; got {keys}",
        ),
        (
            _v9_bundle({**_witness(), "extra": 1}),
            "witness must have exactly the keys approvals, roster, threshold, witness_status",
        ),
        (
            _v9_bundle(_witness(threshold=2)),
            "witness.threshold must be a canonical decimal string",
        ),
        (
            _v9_bundle(_witness(threshold="1")),
            "witness.threshold must satisfy 2 <= threshold <= 2^32 - 1",
        ),
        (
            _v9_bundle(_witness(threshold="3")),
            "witness.threshold must not exceed the roster size",
        ),
        (
            _v9_bundle(_witness(roster=["11" * 64, "00" * 64])),
            "witness.roster must be sorted and deduplicated",
        ),
        (
            _v9_bundle(_witness(roster=["00" * 64, "00" * 64])),
            "witness.roster must be sorted and deduplicated",
        ),
        (
            _v9_bundle(_witness(roster=["00" * 64])),
            "witness.threshold must not exceed the roster size",
        ),
        (
            _v9_bundle(_witness(approvals=[approval] * 3)),
            "witness.approvals must not outnumber roster members",
        ),
        (
            _v9_bundle(_witness(witness_status="off")),
            "witness.witness_status must be",
        ),
        (
            _v9_bundle(_witness(witness_status="legacy_oversized_roster")),
            roster_cap,
        ),
        (
            _v9_bundle(
                _witness(
                    roster=[f"{i:02x}" * 64 for i in range(17)],
                    witness_status="unsatisfied",
                )
            ),
            roster_cap,
        ),
        (
            _v9_bundle(_witness(roster=[], witness_status="satisfied")),
            "an empty witness roster appears only with unsatisfied and no approvals",
        ),
        (
            _v9_bundle(_witness(roster=[], approvals=[approval])),
            "witness.approvals must not outnumber roster members",
        ),
        (
            # Past Python's int() digit limit: refused by length, not a
            # ValueError traceback.
            _v9_bundle(_witness(threshold="9" * 4301)),
            "witness.threshold must be a canonical decimal string",
        ),
    ]
    for bundle, reason in malformed:
        with pytest.raises(MalformedBundle, match=re.escape(reason)):
            verify_bundle(bundle, pinned, openssl="/nonexistent/openssl")


def test_roster_pin_id_binds_threshold_and_roster():
    a, b = bytes([1]) * 64, bytes([2]) * 64
    assert roster_pin_id(2, [a, b]) == roster_pin_id(2, [b, a, a])
    assert roster_pin_id(2, [a, b]) != roster_pin_id(3, [a, b])
    assert roster_pin_id(2, [a, b]) != roster_pin_id(2, [a])
    assert len(roster_pin_id(2, [a, b])) == 64


def test_witness_pin_file_fails_closed():
    assert parse_witness_pin_json('{"witnesses": ["' + "ab" * 64 + '"]}') == [
        bytes.fromhex("ab" * 64)
    ]
    hex_rule = "witnesses[0] must be 128 lowercase hexadecimal characters"
    for text, reason in (
        ('{"witnesses": []}', "witness pin witnesses must be a non-empty list"),
        ('{"witnesses": ["AB' + "ab" * 63 + '"]}', hex_rule),
        ('{"witnesses": ["ab"]}', hex_rule),
        (
            '{"witnesses": [], "extra": 1}',
            "witness pin must have exactly the keys witnesses",
        ),
        (
            '{"witnesses": ["' + "ab" * 64 + '"], "witnesses": []}',
            'duplicate JSON object key "witnesses"',
        ),
        ("not json", "Expecting value"),
    ):
        with pytest.raises(MalformedBundle, match=re.escape(reason)):
            parse_witness_pin_json(text)


def test_cli_witness_pin_malformed_exits_2(tmp_path, capsys):
    from olympus_manifest.cli import main

    pin = tmp_path / "witnesses.json"
    pin.write_text('{"witnesses": []}', encoding="utf-8")
    assert (
        main(
            [
                "verify-checkpoint",
                "--bundle",
                str(tmp_path / "missing.json"),
                "--pq-public-key",
                "ab" * 64,
                "--witness-pin",
                str(pin),
                "--require-witness",
                "--openssl",
                "/usr/bin/openssl",
            ]
        )
        == 2
    )
    assert "witness pin witnesses must be a non-empty list" in capsys.readouterr().err


def test_cli_witness_pin_not_utf8_exits_2(tmp_path, capsys):
    from olympus_manifest.cli import main

    pin = tmp_path / "witnesses.json"
    pin.write_bytes(b'{"witnesses": ["\xff"]}')
    assert (
        main(
            [
                "verify-checkpoint",
                "--bundle",
                str(tmp_path / "missing.json"),
                "--pq-public-key",
                "ab" * 64,
                "--witness-pin",
                str(pin),
                "--openssl",
                "/usr/bin/openssl",
            ]
        )
        == 2
    )
    assert "cannot read witness pin" in capsys.readouterr().err


def test_consistency_nodes_are_capped_at_two_per_level():
    # 64 nodes (2 * SNAPSHOT_DEPTH) get past the count check; 65 are
    # malformed before any signature work, so this half needs no OpenSSL.
    case = FIXTURES["cases"][0]
    pinned = bytes.fromhex(FIXTURES["pq_public_key"])
    pin = parse_anchor_pin(case["anchor_pin"])

    def with_nodes(n):
        bundle = copy.deepcopy(case["bundle"])
        bundle["consistency"]["nodes"] = [case["bundle"]["consistency"]["nodes"][0]] * n
        return bundle

    with pytest.raises(MalformedBundle, match="at most 64 entries"):
        verify_bundle(with_nodes(65), pinned, pin, openssl="unused")
    openssl = os.environ.get("OLYMPUS_TEST_OPENSSL")
    if openssl:
        try:
            verify_bundle(with_nodes(64), pinned, pin, openssl=openssl)
        except (InvalidBundle, MalformedBundle) as err:
            assert "at most" not in str(err)


def test_witness_pin_omission_is_distinct_from_empty():
    fixtures = FIXTURES
    case = next(c for c in fixtures["cases"] if c["expect_verdict"] == "VALID_WITNESSED")
    key = bytes.fromhex(fixtures["pq_public_key"])
    anchor = parse_anchor_pin(case["anchor_pin"])
    for required in (False, True):
        kwargs = {"require_witness": required, "openssl": _openssl()}
        with pytest.raises(ValueError, match="non-empty"):
            verify_bundle(case["bundle"], key, anchor, witness_pin=[], **kwargs)
        result = verify_bundle(case["bundle"], key, anchor, **kwargs)
        assert result.verdict == ("WITNESS_UNSATISFIED" if required else "VALID")
        assert result.reason == ("witness_required_no_pin" if required else None)
        if required:
            assert result.reason in result.lines[-1]


@pytest.mark.parametrize("pin_file", [False, True])
def test_cli_input_byte_limits(tmp_path, capsys, pin_file):
    from olympus_manifest.cli import main

    path = tmp_path / "input.json"
    limit = 64 * 1024 if pin_file else 2 * 1024 * 1024
    path.write_bytes('{"doc":"é"}'.encode().ljust(limit + 1))
    args = [
        "verify-checkpoint", "--bundle", str(path), "--pq-public-key", "ab" * 64,
        "--openssl", str(tmp_path / "unused"),
    ]
    if pin_file:
        args.extend(["--witness-pin", str(path)])
    assert main(args) == 2
    assert f"{limit}-byte" in capsys.readouterr().err


def test_wire_text_and_bit_types():
    for block, field in (
        ("digests", "doc"), ("pq_signature", "doc"),
        ("anchor_hash", "recompute_doc"),
    ):
        bundle = _v9_bundle(None)
        bundle[block][field] = None
        with pytest.raises(MalformedBundle, match=re.escape(f"{block}.{field}")):
            verify_bundle(bundle, bytes(64), openssl="/unused")
    for token in ("0.0", "1e0", "-0"):
        raw = json.dumps(_v9_bundle(None))
        changed = re.sub(r'"append_bits": \[[01]', f'"append_bits": [{token}', raw)
        assert changed != raw
        with pytest.raises(MalformedBundle, match="append_bits"):
            verify_bundle(parse_bundle_json(changed), bytes(64), openssl="/unused")
