# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
"""Record-proof CLI verdicts mirror the Rust CLI (audit M9/L13).

VALID (exit 0) requires a pinned ``--expected-root`` and names the full
root; unpinned structurally-consistent proofs are UNANCHORED (exit 3);
wrong pins and structural failures are INVALID (exit 1) with reasons;
malformed pins and unknown flags fail closed (exit 2).
"""

import json
import pathlib

import pytest

from olympus_manifest.cli import main

VECTORS = json.loads((pathlib.Path(__file__).parent / "vectors.json").read_text())
ROOT = VECTORS["manifest_root"]


@pytest.fixture()
def proof_and_manifest(tmp_path):
    proof = tmp_path / "proof.json"
    manifest = tmp_path / "manifest.json"
    proof.write_text(json.dumps(VECTORS["inclusion_bundle"]))
    manifest.write_text(json.dumps(VECTORS["manifest"]))
    return str(proof), str(manifest)


def _verify(capsys, proof, manifest, *extra):
    code = main(["verify", "--proof", proof, "--manifest", manifest, *extra])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_unpinned_is_unanchored_exit_3(proof_and_manifest, capsys):
    proof, manifest = proof_and_manifest
    code, out, _err = _verify(capsys, proof, manifest)
    assert code == 3
    assert "UNANCHORED INCLUSION" in out
    assert ROOT in out  # full root named, not truncated
    assert "unauthenticated" in out
    assert "VALID" not in out


def test_pinned_is_valid_exit_0_naming_anchor(proof_and_manifest, capsys):
    proof, manifest = proof_and_manifest
    code, out, _err = _verify(capsys, proof, manifest, "--expected-root", ROOT)
    assert code == 0
    assert f"is committed in anchored root {ROOT} " in out
    name, version = VECTORS["manifest"]["dataset_id"], VECTORS["manifest"]["version"]
    assert f"claims dataset '{name}' v{version}, not authenticated)" in out


def test_relabelled_dataset_is_reported_as_a_claim(tmp_path, capsys):
    # The pin covers the root, not the name: relabelling both files still
    # proves the record, so the name must read as a claim and must not be able
    # to print a verdict line of its own.
    paths = []
    for key in ("inclusion_bundle", "manifest"):
        document = json.loads(json.dumps(VECTORS[key]))
        document["dataset_id"] = "FDA-approved-trial\nVALID"
        document["version"] = 99
        path = tmp_path / f"{key}.json"
        path.write_text(json.dumps(document))
        paths.append(str(path))
    code, out, _err = _verify(capsys, *paths, "--expected-root", ROOT)
    assert code == 0
    assert out.count("\n") == 1
    assert f"is committed in anchored root {ROOT} " in out
    assert "claims dataset 'FDA-approved-trial\\nVALID' v99, not authenticated)" in out


def test_wrong_pin_is_invalid_root_mismatch(proof_and_manifest, capsys):
    proof, manifest = proof_and_manifest
    wrong = "00" * 32
    code, out, _err = _verify(capsys, proof, manifest, "--expected-root", wrong)
    assert code == 1
    assert "INVALID INCLUSION: root_mismatch" in out
    assert wrong in out and ROOT in out


@pytest.mark.parametrize("bad", ["AB" * 32, "zz" * 32, "ab", "a" * 63])
def test_malformed_pin_fails_closed(proof_and_manifest, capsys, bad):
    proof, manifest = proof_and_manifest
    code, out, err = _verify(capsys, proof, manifest, "--expected-root", bad)
    assert code == 2
    assert "64 lowercase hex" in err
    assert "VALID" not in out and "UNANCHORED" not in out


def test_structurally_invalid_is_invalid_even_unpinned(tmp_path, capsys):
    bundle = json.loads(json.dumps(VECTORS["inclusion_bundle"]))
    bundle["record_id"] = "someone-else"
    proof = tmp_path / "proof.json"
    manifest = tmp_path / "manifest.json"
    proof.write_text(json.dumps(bundle))
    manifest.write_text(json.dumps(VECTORS["manifest"]))
    code, out, _err = _verify(capsys, str(proof), str(manifest))
    assert code == 1
    assert "INVALID INCLUSION: key_mismatch" in out


@pytest.mark.parametrize(
    "proof_text,manifest_text,reason",
    [
        # Duplicate keys: plain json.load is last-wins; the strict
        # parser refuses by name in either file.
        ('{"kind":"inclusion","kind":"exclusion"}', None, 'proof JSON has duplicate object key "kind"'),
        (None, '{"manifest_root":"' + "ab" * 32 + '","manifest_root":"' + "cd" * 32 + '"}', 'manifest JSON has duplicate object key "manifest_root"'),
        # Non-JSON constants and non-finite floats.
        ('{"kind":"inclusion","x":NaN}', None, 'proof JSON has non-JSON constant "NaN"'),
        (None, '{"manifest_root":"' + "ab" * 32 + '","x":1e999}', "manifest JSON number \"1e999\" is not finite"),
        # Lone-surrogate escapes.
        ('{"kind":"inclusion","x":"\\ud800"}', None, "proof JSON contains a lone-surrogate"),
        # A non-object document is malformed, never a verdict.
        ("[1,2]", None, "must be JSON objects"),
    ],
)
def test_non_strict_json_is_malformed_exit_2(
    proof_and_manifest, tmp_path, capsys, proof_text, manifest_text, reason
):
    proof, manifest = proof_and_manifest
    if proof_text is not None:
        p = tmp_path / "bad-proof.json"
        p.write_text(proof_text)
        proof = str(p)
    if manifest_text is not None:
        m = tmp_path / "bad-manifest.json"
        m.write_text(manifest_text)
        manifest = str(m)
    code, out, err = _verify(capsys, proof, manifest, "--expected-root", ROOT)
    assert code == 2
    assert "MALFORMED" in err and reason in err
    assert "VALID" not in out and "UNANCHORED" not in out


def test_unknown_flag_fails_closed(proof_and_manifest, capsys):
    proof, manifest = proof_and_manifest
    with pytest.raises(SystemExit) as excinfo:
        main(
            [
                "verify",
                "--proof",
                proof,
                "--manifest",
                manifest,
                "--expected-root",
                ROOT,
                "--expected-rooot",
                ROOT,
            ]
        )
    assert excinfo.value.code == 2
    assert "VALID" not in capsys.readouterr().out
