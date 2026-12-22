# olympus-manifest (Python SDK)

A pip-installable client for **Olympus dataset manifests** (ADR-0027). Verify
record **inclusion / exclusion** proofs offline, hash shards, build a record
index, and talk to an Olympus node — from inside a Python data pipeline.

The cryptographic commitment (`manifest_root`) is produced by the Rust
`olympus` CLI / `olympus-manifest` crate — the source of truth. This package
**re-verifies** it byte-for-byte (the same verify-only split as the JavaScript
verifier); `tests/test_parity.py` pins every primitive and a real proof bundle
against vectors generated from the Rust crate.

**Scope.** This SDK verifies **ADR-0027** manifest proofs. The RFC-0000
content-addressed format has no Python verifier yet — only the Rust
`olympus_manifest::content` exact P1 core — and this package does not claim to
verify it.

## Install

This package is not published to PyPI yet. Install it from a checkout of the
repository:

```bash
pip install ./clients/python            # verification + local hashing
pip install './clients/python[http]'    # + commit/fetch against a node
```

## Verify a proof (the auditor path)

```python
import json
from olympus_manifest import verify

bundle   = json.load(open("proof.json"))     # produced by `olympus prove`
manifest = json.load(open("manifest.json"))  # the anchored manifest document

verdict = verify(bundle, bytes.fromhex(manifest["manifest_root"]))
assert verdict.is_valid, verdict.value
print(bundle["kind"], "verified for", bundle["record_id"])
```

`verify` re-derives the tree key from the bundle's `(shard_id, record_id,
version)` and checks it against the proof — so a valid proof for one record
cannot be relabelled as another — then folds the SMT path to `manifest_root`.
Returned `Verdict` values: `VALID`, `ROOT_MISMATCH`, `KEY_MISMATCH`,
`CONTENT_MISMATCH`, `KIND_MISMATCH`, `SMT_INVALID`.

### Bind the manifest blob first (offline)

`verify` trusts a `manifest_root` you already hold. To establish it from a
record's fetched ledger evidence plus the manifest bytes — the same check as
`olympus verify <evidence> --manifest <blob> --pq-public-key <hex>` — use `bind_manifest`:

```python
from olympus_manifest import bind_manifest

ledger = json.load(open("ledger-evidence.json"))  # from `olympus fetch`
blob   = open("manifest.json", "rb").read()    # raw bytes, not re-serialized
root   = bind_manifest(ledger, blob)           # raises BindingError on a mismatch
```

The snapshot path and the checkpoint's SLH-DSA signature are checked by
`olympus verify`; this helper is the blob-to-`contentHash` half that makes
`root` trustworthy.

## Verify an SLH-DSA signature

The optional desktop verifier uses a locally installed OpenSSL 3.5+ executable
and requires no extra Python packages. Pass the absolute path of a trusted
OpenSSL binary, a public key resolved from a trusted source, and the expected
nonempty message and context:

```python
from olympus_manifest.slh_dsa import verify_slh_dsa_sha2_256s

valid = verify_slh_dsa_sha2_256s(
    trusted_public_key,
    expected_signing_message,
    signature,
    b"OLY:SIGNATURE-ENVELOPE:V3",
    openssl=absolute_openssl_path,
)
```

For an Olympus hybrid envelope, use the envelope signing message and verify the
Ed25519 leg separately. Malformed arguments raise `ValueError`. Executable or
configuration failures raise `OpenSSLVerificationError`. The live conformance
tests run when `OLYMPUS_TEST_OPENSSL` points to the OpenSSL executable.

## Build an index / commit / pull (the pipeline path)

```python
from olympus_manifest import scan, OlympusClient

# Hash a dataset directory into a record index (round-trips with the Rust CLI).
index = scan("./dataset", shard_from_subdir=True)

# `OlympusClient.commit()` uploads the full canonical manifest JSON blob
# (dataset/version metadata + manifest_root) to the node, which stores that
# committed blob and anchors it. It returns the blob's `content_hash`;
# `OlympusClient.fetch_proof()` then requests the ledger proof keyed by that
# content_hash using the signed inclusion endpoint (HTTP 503 while a
# committed record is still awaiting a signed checkpoint). Fetch transports
# evidence; use the Rust CLI or Audit Proof to authenticate the checkpoint
# signature with a separately pinned public key.
client = OlympusClient("https://node.example", api_key="…")  # needs [http]
resp = client.commit("manifest.json", shard="files")
proof = client.fetch_proof(resp["content_hash"])
```

> Producing the `manifest_root` itself is done by the Rust `olympus build`
> (the path-compressed SMT builder lives there). Hand the resulting
> `manifest.json` to this SDK to verify, or use `scan()` to prepare the index
> the Rust CLI seals.

## Command line

```bash
olympus-py verify --proof proof.json --manifest manifest.json --expected-root <64-hex manifest_root>
olympus-py hash file.bin
olympus-py scan --data ./dataset --shard-from-subdir --out index.json
olympus-py fetch  --server https://node.example --hash <content_hash>   # [http]
olympus-py commit --manifest manifest.json --server https://node.example  # [http]
```

Record-proof `verify` mirrors the Rust CLI: `VALID` (exit 0, naming the full
root) requires `--expected-root <64hex>` pinned out of band, because the
supplied manifest is unauthenticated. The pin does not cover the dataset name
and version, so they are printed as what the file claims. Without a pin a
structurally consistent proof is `UNANCHORED` (exit 3); a wrong pin is
`INVALID …: root_mismatch` (exit 1).

## Develop / test

```bash
# Regenerate parity vectors from the Rust source of truth after any crypto change:
cargo run -p olympus-manifest --example gen_python_vectors > clients/python/tests/vectors.json

cd clients/python
pip install -e '.[dev]'
pytest -q
```

`tests/test_cli_parity.py` runs the real `olympus verify --manifest` against
`clients/cli/tests/fixtures/` and compares it with `bind_manifest`. It skips
unless a binary is built (`cargo build` in `clients/cli`) or `OLYMPUS_CLI`
points at one.

### Optional native backend (`native/`)

`native/` is a PyO3 extension (`olympus_manifest_native`, built with
[maturin](https://www.maturin.rs/)) that wraps the Rust `olympus-crypto` /
`olympus-manifest` crates. It is **not** a replacement for this package: the
pure-Python code is an independent re-implementation, and a binding agrees with
the Rust producer by construction. `tests/test_native_parity.py` cross-checks
the two backends (primitives, field-binding mutations and tampered bundles) and
skips when the extension is not built:

```bash
pip install maturin
cd clients/python/native
maturin develop          # inside a virtualenv
cd .. && pytest -q        # native parity tests now run instead of skipping
```

`native/` is its own Cargo workspace with its own `Cargo.lock`. Keep its
`unicode-normalization` pinned to the root `Cargo.lock`'s version:
`olympus-manifest` checks the Unicode version at compile time.

See ADR-0027 (`docs/adr/ADR-0027-dataset-manifest-commitments.md`) for the
design and the Rust `clients/cli/README.md` for the full builder.
