// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Deterministic generator for the Layer B (JavaScript bundle CLI) and
// Layer C (Rust format-3 evidence CLI) raw-byte differential fixtures.
// See README.md in this directory; manifest.json is the machine-readable
// expectation record. Test keys only: the checkpoint signature/key come
// from the committed shared vectors (deterministic test seeds). The
// bundle is schema v9 (no `ed25519` block); superseded-schema and
// injected-`ed25519` fixtures carry the old block sealed with the
// published test secret fill(9).
//
// P5 is a SUBSTITUTE bundle assembled from vectors, not producer-captured
// from a running node (none was available). Labelled as such in the manifest.
//
// Usage: node generate_raw_corpus.js [output-dir]
//   default output: ./generated/corpus_raw/ (the generated corpus is
//   ~5.4 MB across 71 files and is not committed; per-fixture SHA-256
//   values are pinned in manifest.json).
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const JS_DIR = path.resolve(__dirname, "../../javascript");
const { ed25519 } = require(path.join(JS_DIR, "node_modules/@noble/curves/ed25519.js")); // superseded/injected fixtures only

const REPO = path.resolve(__dirname, "../../..");
const OUT = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(__dirname, "generated", "corpus_raw");
const v6 = require(path.join(JS_DIR, "checkpoint_v6.js"));

const vectors = JSON.parse(
  fs.readFileSync(path.join(REPO, "verifiers/test_vectors/checkpoint_v6_vectors.json"), "utf8"),
);
const evidenceFixture = JSON.parse(
  fs.readFileSync(
    path.join(REPO, "verifiers/test_vectors/canonicalization_checkpoint_v6_evidence.json"),
    "utf8",
  ),
);
const base = vectors.base;
const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hx = (u) => Buffer.from(u).toString("hex");
const flipHex = (h, i = 0) => {
  const x = b(h);
  x[i] ^= 0x01;
  return hx(x);
};
const edSecret = new Uint8Array(32).fill(9);

function sealAnchor(bundle) {
  const c = bundle.checkpoint;
  const anchor = v6.anchorHash(
    {
      shardId: c.shard_id,
      snapshotRoot: b(c.snapshot_root),
      size: BigInt(c.size),
      signedAtUnix: BigInt(c.signed_at_unix),
      priorRoot: b(c.prior_root),
      blake3SmtRoot: b(c.blake3_smt_root),
    },
    b(bundle.pq_signature.key_id_hex),
    b(bundle.pq_signature.signature_hex),
  );
  bundle.anchor_hash.value_hex = hx(anchor);
  if (bundle.ed25519) {
    bundle.ed25519.message_hex = hx(anchor);
    bundle.ed25519.signature_hex = hx(ed25519.sign(anchor, edSecret));
  }
  return bundle;
}

// Mirror of test_verify_checkpoint.js bundle assembly (producer field names).
const validBundle = sealAnchor({
  schema: "olympus-checkpoint-bundle/v9",
  anchoring: "unanchored",
  checkpoint: {
    id: "00000000-0000-4000-8000-000000000001",
    format_version: "3",
    checkpoint_scope: "shard",
    shard_id: base.shard_id,
    snapshot_root: base.snapshot_root,
    size: String(base.size),
    signed_at_unix: String(base.signed_at_unix),
    prior_root: base.prior_root,
    blake3_smt_root: base.blake3_smt_root,
  },
  append: {
    append_leaf: base.append_leaf,
    append_siblings: base.append_siblings,
    append_bits: base.append_bits,
  },
  digests: {
    statement: vectors.digests.statement,
    transition: vectors.digests.transition,
    smt_root: vectors.digests.smt_root,
    doc: "documentation only",
  },
  pq_signature: {
    suite: "slh-dsa-sha2-256s",
    key_id_hex: base.key_id,
    signature_hex: base.signature,
    doc: "documentation only",
  },
  anchor_hash: {
    algorithm: "BLAKE3",
    domain: "OLY:CHECKPOINT_ANCHOR:V3",
    value_hex: "",
    recompute_doc: "documentation only",
  },
  consistency: null,
  witness: null,
});
// The superseded v8 shape: validBundle plus the old ed25519 block,
// sealed over the anchor. Refused by name, never verified.
function supersededBundle(schema) {
  const t = structuredClone(validBundle);
  t.schema = schema;
  if (schema === "olympus-checkpoint-bundle/v6") {
    delete t.anchoring;
    delete t.consistency;
    delete t.witness;
  }
  if (schema === "olympus-checkpoint-bundle/v7") delete t.witness;
  t.ed25519 = {
    scheme: "Ed25519 (RFC 8032)",
    pubkey_hex: hx(ed25519.getPublicKey(edSecret)),
    signature_hex: hx(ed25519.sign(b(t.anchor_hash.value_hex), edSecret)),
    message_hex: t.anchor_hash.value_hex,
    message_doc: "documentation only",
  };
  return t;
}
if (validBundle.anchor_hash.value_hex !== vectors.digests.anchor_hash) {
  throw new Error("anchor mismatch vs vectors; refusing to generate");
}
const validEvidence = evidenceFixture.evidence;
const BUNDLE_PIN = base.trusted_public_key;
const EVIDENCE_PIN = evidenceFixture.public_key_hex;

const fixtures = [];
function add(id, layer, slug, bytes, expect, expectDetail, note, pinHex) {
  const cls = id.replace(/[a-z]$/, "");
  fixtures.push({
    id,
    class: cls,
    layer,
    runtime: layer === "B" ? "javascript-cli" : "rust-cli",
    slug,
    bytes: Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, "utf8"),
    expect,
    expect_detail: expectDetail,
    note,
    pin_hex: pinHex || (layer === "B" ? BUNDLE_PIN : EVIDENCE_PIN),
  });
}
const bundleBytes = (mutate) => {
  const t = structuredClone(validBundle);
  if (mutate) mutate(t);
  return JSON.stringify(t);
};
const evidenceBytes = (mutate) => {
  const t = structuredClone(validEvidence);
  if (mutate) mutate(t);
  return JSON.stringify(t);
};
const rawBundle = bundleBytes(null);
const rawEvidence = evidenceBytes(null);
function mustReplace(s, from, to) {
  if (!s.includes(from)) throw new Error(`surgery anchor not found: ${from.slice(0, 60)}`);
  return s.replace(from, to);
}

// ---- Positives / pin encoding (P5, P6, P7) ----
add("P5", "B", "substitute-bundle-from-vectors", rawBundle, "UNANCHORED",
  "exit 3, v9 bundle without a consistency proof is UNANCHORED (no_consistency_proof)", "SUBSTITUTE for producer-captured bundle: assembled from checkpoint_v6_vectors.json base exactly as test_verify_checkpoint.js; NOT captured from a running node.");
add("P6", "C", "valid-format3-evidence", rawEvidence, "ACCEPT",
  "exit 0 per plan; see note",
  "Valid format-3 evidence from canonicalization_checkpoint_v6_evidence.json. KNOWN CLI BLOCKER: verify-canonicalization is a composite (RISC Zero receipt + evidence); the only committed receipt fixture's canonical_digest != leaf value_hash 0xAA*32, so the CLI cannot ACCEPT this evidence with any available receipt and is expected to REJECT at the value_hash step for receipt reasons, not evidence reasons. Library-level accept is covered by the repo unit test inclusion_under_signed_root_accepts_the_committed_digest.");
add("P7a", "B", "bundle-uppercase-pin", rawBundle, "MALFORMED",
  "exit 2, --pq-public-key must be 128 lowercase hex",
  "Encoding case: valid bundle bytes (identical file content to P5), pinned key supplied uppercase; CLI arg validation must refuse.", BUNDLE_PIN.toUpperCase());
add("P7b", "C", "evidence-uppercase-pin", rawEvidence, "MALFORMED",
  "exit 2, --pq-public-key must be exactly 128 lowercase hex",
  "Encoding case: valid evidence bytes (identical file content to P6), pinned key supplied uppercase; CLI arg validation must refuse before reading files.", EVIDENCE_PIN.toUpperCase());

// ---- N22 digest / anchor swaps (bundle) ----
add("N22a", "B", "digests-transition-smtroot-swapped",
  bundleBytes((t) => { [t.digests.transition, t.digests.smt_root] = [t.digests.smt_root, t.digests.transition]; }),
  "REJECT", "exit 1, [1/5 digests] digests.transition", "transition and smt_root swapped in digests convenience block; signed fields intact.");
add("N22b", "B", "anchor-value-is-pq-message",
  bundleBytes((t) => { t.anchor_hash.value_hex = vectors.digests.pq_message; }),
  "REJECT", "exit 1, [3/5 anchor]", "anchor_hash.value_hex replaced by pq_message digest (anchor/pq-message cross-context swap).");

// ---- N24 schema ----
add("N24a", "B", "schema-v5", bundleBytes((t) => { t.schema = "olympus-checkpoint-bundle/v5"; }),
  "MALFORMED", "exit 2, predates the BLAKE3 snapshot tree", "Schema v5.");
add("N24b", "B", "schema-v7-superseded", JSON.stringify(supersededBundle("olympus-checkpoint-bundle/v7")),
  "UNANCHORED", "exit 3, superseded_schema_v7 refused by name, never VALID", "Superseded schema v7 with its ed25519 block intact.");
add("N24c", "B", "schema-missing", bundleBytes((t) => { delete t.schema; }),
  "MALFORMED", "exit 2, unsupported bundle schema", "Schema field deleted.");
add("N24d", "B", "schema-v8-superseded", JSON.stringify(supersededBundle("olympus-checkpoint-bundle/v8")),
  "UNANCHORED", "exit 3, superseded_schema_v8 refused by name, never VALID", "Superseded schema v8 with its ed25519 block intact.");
add("N24e", "B", "schema-v6-superseded", JSON.stringify(supersededBundle("olympus-checkpoint-bundle/v6")),
  "UNANCHORED", "exit 3, superseded_schema_v6 refused by name, never VALID", "Superseded schema v6 with its ed25519 block intact.");

// ---- N25 unknown / missing fields ----
add("N25a", "B", "bundle-extra-top-field", bundleBytes((t) => { t.extra_field = 1; }),
  "MALFORMED", "exit 2, exactly the keys", "Unknown extra top-level bundle field.");
add("N25b", "B", "bundle-missing-pq-signature", bundleBytes((t) => { delete t.pq_signature; }),
  "MALFORMED", "exit 2, exactly the keys", "Required pq_signature block deleted.");
add("N25c", "B", "bundle-missing-checkpoint-size", bundleBytes((t) => { delete t.checkpoint.size; }),
  "MALFORMED", "exit 2, checkpoint exactly the keys", "Required checkpoint.size deleted.");
add("N25d", "C", "evidence-extra-checkpoint-field",
  evidenceBytes((t) => { t.checkpoint.extraField = 1; }),
  "MALFORMED", "exit 2, unknown field", "Unknown extra field inside evidence checkpoint (deny_unknown_fields).");
add("N25e", "C", "evidence-missing-checkpoint-size",
  evidenceBytes((t) => { delete t.checkpoint.size; }),
  "MALFORMED", "exit 2, missing field size", "Required checkpoint.size deleted from evidence.");
add("N25f", "C", "evidence-extra-top-field", evidenceBytes((t) => { t.extraField = 1; }),
  "MALFORMED", "exit 2 per plan N25",
  "Unknown extra TOP-LEVEL evidence field. Note: top-level Evidence struct has no deny_unknown_fields and the served body already carries ignored fields (checkpointId/contentHash/serverReportsValid), so parser acceptance here may be by design; flagged either way.");

// ---- N26 hex encoding ----
add("N26a", "B", "bundle-uppercase-snapshot-root",
  bundleBytes((t) => { t.checkpoint.snapshot_root = t.checkpoint.snapshot_root.toUpperCase(); }),
  "MALFORMED", "exit 2, checkpoint.snapshot_root lowercase hex", "Uppercase hex root.");
add("N26b", "B", "bundle-odd-length-root",
  bundleBytes((t) => { t.checkpoint.snapshot_root = t.checkpoint.snapshot_root.slice(1); }),
  "MALFORMED", "exit 2, checkpoint.snapshot_root 64 chars", "Odd-length (63-char) hex root.");
add("N26c", "B", "bundle-0x-root",
  bundleBytes((t) => { t.checkpoint.snapshot_root = "0x" + t.checkpoint.snapshot_root; }),
  "MALFORMED", "exit 2, checkpoint.snapshot_root 64 chars", "0x-prefixed hex root.");
add("N26d", "B", "bundle-nonhex-root",
  bundleBytes((t) => { t.checkpoint.snapshot_root = "zz" + t.checkpoint.snapshot_root.slice(2); }),
  "MALFORMED", "exit 2, checkpoint.snapshot_root lowercase hex", "Non-hex characters in root, correct length.");
add("N26e", "C", "evidence-uppercase-keyid",
  evidenceBytes((t) => { t.checkpoint.keyIdHex = t.checkpoint.keyIdHex.toUpperCase(); }),
  "MALFORMED", "exit 2, checkpoint.keyIdHex lowercase hex", "Uppercase hex keyIdHex.");
add("N26f", "C", "evidence-odd-length-signature",
  evidenceBytes((t) => { t.checkpoint.signatureHex = t.checkpoint.signatureHex.slice(1); }),
  "MALFORMED", "exit 2, checkpoint.signatureHex length", "Odd-length (59583-char) signatureHex.");
add("N26g", "C", "evidence-0x-top-root",
  evidenceBytes((t) => { t.blake3SmtRoot = "0x" + t.blake3SmtRoot; }),
  "MALFORMED", "exit 2, blake3SmtRoot lowercase hex", "0x-prefixed top-level blake3SmtRoot.");
add("N26h", "C", "evidence-nonhex-snapshot-root",
  evidenceBytes((t) => { t.checkpoint.snapshotRoot = "zz" + t.checkpoint.snapshotRoot.slice(2); }),
  "MALFORMED", "exit 2, checkpoint.snapshotRoot lowercase hex", "Non-hex characters in snapshotRoot, correct length.");

// ---- N27 non-canonical u64 strings ----
const u64Cases = [
  ["leading-zero", "05"], ["plus", "+5"], ["space", " 5"], ["decimal-point", "5.0"],
  ["exponent", "1e3"], ["empty", ""], ["over-u64-max", "18446744073709551616"],
];
u64Cases.forEach(([slug, val], i) => {
  add(`N27${"abcdefg"[i]}`, "B", `bundle-size-${slug}`,
    bundleBytes((t) => { t.checkpoint.size = val; }),
    "MALFORMED", "exit 2, checkpoint.size canonical u64 string", `checkpoint.size = ${JSON.stringify(val)}.`);
});
add("N27h", "B", "bundle-signed-at-leading-zero",
  bundleBytes((t) => { t.checkpoint.signed_at_unix = "0" + t.checkpoint.signed_at_unix; }),
  "MALFORMED", "exit 2, checkpoint.signed_at_unix canonical u64 string", "signed_at_unix with leading zero.");
add("N27i", "B", "bundle-signed-at-plus",
  bundleBytes((t) => { t.checkpoint.signed_at_unix = "+" + t.checkpoint.signed_at_unix; }),
  "MALFORMED", "exit 2, checkpoint.signed_at_unix canonical u64 string", "signed_at_unix with + prefix.");
const evU64 = [
  ["leading-zero", "09"], ["plus", "+9"], ["decimal-point", "9.0"],
  ["exponent", "1e3"], ["empty", ""], ["over-u64-max", "18446744073709551616"],
];
evU64.forEach(([slug, val], i) => {
  add(`N27${"jklmno"[i]}`, "C", `evidence-size-${slug}`,
    evidenceBytes((t) => { t.checkpoint.size = val; }),
    "MALFORMED", "exit 2, checkpoint.size canonical decimal u64 string", `checkpoint.size = ${JSON.stringify(val)}.`);
});
add("N27p", "C", "evidence-signed-at-leading-zero",
  evidenceBytes((t) => { t.checkpoint.signedAtUnix = "0" + t.checkpoint.signedAtUnix; }),
  "MALFORMED", "exit 2, checkpoint.signedAtUnix canonical decimal u64 string", "signedAtUnix with leading zero.");

// ---- N28 raw-byte JSON faults (literal bytes; expect MALFORMED, current
// behaviour unknown per plan; unanimous/single-runtime accept of a negative
// is a spec-bug candidate, not agreement) ----
const dupNote = "Duplicate JSON keys, literal bytes. Plan N28: expect MALFORMED, current behaviour unknown; accept = spec-bug candidate (single-runtime here).";
add("N28a", "B", "bundle-dup-schema-v9-then-v5",
  mustReplace(rawBundle, '"schema":"olympus-checkpoint-bundle/v9"',
    '"schema":"olympus-checkpoint-bundle/v9","schema":"olympus-checkpoint-bundle/v5"'),
  "MALFORMED", "exit 2", dupNote + " File order v9 then v5 (last-wins parser sees v5).");
add("N28b", "B", "bundle-dup-schema-v5-then-v9",
  mustReplace(rawBundle, '"schema":"olympus-checkpoint-bundle/v9"',
    '"schema":"olympus-checkpoint-bundle/v5","schema":"olympus-checkpoint-bundle/v9"'),
  "MALFORMED", "exit 2", dupNote + " File order v5 then v9 (last-wins parser sees valid v9 and may ACCEPT).");
add("N28c", "B", "bundle-dup-nested-size-5-then-6",
  mustReplace(rawBundle, '"size":"5"', '"size":"5","size":"6"'),
  "MALFORMED", "exit 2", dupNote + " Nested checkpoint.size duplicated 5 then 6.");
add("N28d", "B", "bundle-dup-nested-size-6-then-5",
  mustReplace(rawBundle, '"size":"5"', '"size":"6","size":"5"'),
  "MALFORMED", "exit 2", dupNote + " Nested checkpoint.size duplicated 6 then 5 (last-wins parser sees valid 5 and may ACCEPT).");
add("N28e", "B", "bundle-trailing-bytes", rawBundle + "\n{}",
  "MALFORMED", "exit 2", "Trailing bytes (second JSON value) after bundle object.");
add("N28f", "B", "bundle-trailing-comma", rawBundle.slice(0, -1) + ",}",
  "MALFORMED", "exit 2", "Trailing comma in bundle object.");
add("N28g", "B", "bundle-bom", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(rawBundle)]),
  "MALFORMED", "exit 2", "UTF-8 BOM prefix before bundle JSON.");
add("N28h", "C", "evidence-dup-formatversion-3-then-2",
  mustReplace(rawEvidence, '"formatVersion":"3"', '"formatVersion":"3","formatVersion":"2"'),
  "MALFORMED", "exit 2", dupNote + " checkpoint.formatVersion duplicated 3 then 2.");
add("N28i", "C", "evidence-dup-formatversion-2-then-3",
  mustReplace(rawEvidence, '"formatVersion":"3"', '"formatVersion":"2","formatVersion":"3"'),
  "MALFORMED", "exit 2", dupNote + " checkpoint.formatVersion duplicated 2 then 3 (last-wins parser sees valid 3).");
add("N28j", "C", "evidence-dup-top-shardid-valid-then-other",
  rawEvidence.slice(0, -1) + ',"shardId":"other"}',
  "MALFORMED", "exit 2", dupNote + " Top-level shardId duplicated, valid then other.");
add("N28k", "C", "evidence-dup-top-shardid-other-then-valid",
  '{"shardId":"other",' + rawEvidence.slice(1),
  "MALFORMED", "exit 2", dupNote + " Top-level shardId duplicated, other then valid (last-wins parser sees valid).");
add("N28l", "C", "evidence-dup-nested-size-9-then-10",
  mustReplace(rawEvidence, '"size":"9"', '"size":"9","size":"10"'),
  "MALFORMED", "exit 2", dupNote + " Nested checkpoint.size duplicated 9 then 10.");
add("N28m", "C", "evidence-trailing-bytes", rawEvidence + "\n{}",
  "MALFORMED", "exit 2", "Trailing bytes (second JSON value) after evidence object.");
add("N28n", "C", "evidence-trailing-comma", rawEvidence.slice(0, -1) + ",}",
  "MALFORMED", "exit 2", "Trailing comma in evidence object.");
add("N28o", "C", "evidence-bom", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(rawEvidence)]),
  "MALFORMED", "exit 2", "UTF-8 BOM prefix before evidence JSON.");

// ---- N29 digests / anchor tamper + injected ed25519 block (bundle) ----
add("N29a", "B", "digests-statement-mutated",
  bundleBytes((t) => { t.digests.statement = flipHex(t.digests.statement); }),
  "REJECT", "exit 1, [1/5 digests] digests.statement", "Digests block statement mutated, signed fields intact.");
add("N29b", "B", "anchor-mutated",
  bundleBytes((t) => { t.anchor_hash.value_hex = flipHex(t.anchor_hash.value_hex); }),
  "REJECT", "exit 1, [3/5 anchor]", "Anchor value mutated.");
const injectedEd = (mutate) => bundleBytes((t) => {
  t.ed25519 = {
    scheme: "Ed25519 (RFC 8032)",
    pubkey_hex: hx(ed25519.getPublicKey(edSecret)),
    signature_hex: hx(ed25519.sign(b(t.anchor_hash.value_hex), edSecret)),
    message_hex: t.anchor_hash.value_hex,
    message_doc: "documentation only",
  };
  if (mutate) mutate(t);
});
add("N29c", "B", "ed25519-block-injected",
  injectedEd(null),
  "MALFORMED", "exit 2, exactly the keys (ed25519 is an unknown field in v9)",
  "A well-formed ed25519 block injected into a v9 bundle: unknown field, refused before any signature check.");
add("N29d", "B", "ed25519-block-injected-wrong-pubkey",
  injectedEd((t) => { t.ed25519.pubkey_hex = hx(ed25519.getPublicKey(new Uint8Array(32).fill(7))); }),
  "MALFORMED", "exit 2, exactly the keys (ed25519 is an unknown field in v9)",
  "Injected ed25519 block with another test key (fill(7)): still an unknown field, never verified.");
add("N29e", "B", "ed25519-block-injected-sig-truncated",
  injectedEd((t) => { t.ed25519.signature_hex = t.ed25519.signature_hex.slice(0, 126); }),
  "MALFORMED", "exit 2, exactly the keys (ed25519 is an unknown field in v9)",
  "Injected ed25519 block with a truncated signature: unknown field at parse, so MALFORMED not REJECT.");
add("N29f", "B", "ed25519-block-injected-message-mutated",
  injectedEd((t) => { t.ed25519.message_hex = flipHex(t.ed25519.message_hex); }),
  "MALFORMED", "exit 2, exactly the keys (ed25519 is an unknown field in v9)",
  "Injected ed25519 block whose message_hex is not the anchor: unknown field, never verified.");

// ---- N30 format-3 evidence faults ----
add("N30a", "C", "evidence-formatversion-2",
  evidenceBytes((t) => { t.checkpoint.formatVersion = "2"; }),
  "MALFORMED", "exit 2, only format 3 supported", "formatVersion \"2\".");
add("N30b", "C", "evidence-formatversion-4",
  evidenceBytes((t) => { t.checkpoint.formatVersion = "4"; }),
  "MALFORMED", "exit 2, only format 3 supported", "formatVersion \"4\" (unknown future).");
add("N30c", "C", "evidence-pqsuite-wrong",
  evidenceBytes((t) => { t.checkpoint.pqSuite = "slh-dsa-sha2-192s"; }),
  "MALFORMED", "exit 2, checkpoint.pqSuite must be slh-dsa-sha2-256s", "pqSuite mutated.");
add("N30d", "C", "evidence-top-shardid-mismatch",
  evidenceBytes((t) => { t.shardId = "other"; }),
  "MALFORMED", "exit 2, shardId differs from checkpoint.shardId", "Top-level shardId != checkpoint.shardId.");
add("N30e", "C", "evidence-top-root-mismatch",
  evidenceBytes((t) => { t.blake3SmtRoot = flipHex(t.blake3SmtRoot); }),
  "MALFORMED", "exit 2, blake3SmtRoot differs from checkpoint.blake3SmtRoot", "Top-level blake3SmtRoot != checkpoint's.");
add("N30f", "C", "evidence-size-zero",
  evidenceBytes((t) => { t.checkpoint.size = "0"; }),
  "REJECT", "exit 1, checkpoint covers no records (size 0)", "Checkpoint size 0 (canonical string, so reaches crypto check).");
add("N30g", "C", "evidence-sibling-flip",
  evidenceBytes((t) => { t.proof.siblings[0][0] ^= 0x01; }),
  "REJECT", "exit 1, SMT inclusion proof does not fold to the signed shard root", "First proof sibling byte flipped.");
add("N30h", "C", "evidence-value-hash-mismatch",
  evidenceBytes((t) => { t.proof.value_hash[0] ^= 0x01; }),
  "REJECT", "exit 1, value_hash is not the receipt's canonical_digest",
  "Leaf value_hash flipped. MASKED at CLI level: unmutated evidence also fails this step against the only committed receipt (see P6 note), so CLI verdict cannot isolate this mutation; order of checks (membership before value_hash) means the flip may instead surface as membership reject if leaf hash binds value_hash.");
add("N30i", "C", "evidence-checkpoint-sig-tamper",
  evidenceBytes((t) => { t.checkpoint.signatureHex = flipHex(t.checkpoint.signatureHex, 100); }),
  "REJECT", "exit 1, checkpoint does not verify: signature:invalid_signature", "Checkpoint SLH-DSA signature byte flipped.");
add("N30j", "C", "evidence-checkpoint-sig-truncate",
  evidenceBytes((t) => { t.checkpoint.signatureHex = t.checkpoint.signatureHex.slice(0, -2); }),
  "MALFORMED", "exit 2, checkpoint.signatureHex length",
  "Checkpoint signature truncated by 1 byte: malformed length at parse, so MALFORMED not REJECT.");
add("N30k", "C", "evidence-signed-size-altered",
  evidenceBytes((t) => { t.checkpoint.size = "10"; }),
  "REJECT", "exit 1, checkpoint does not verify: signature:invalid_signature", "Signed field size altered 9 -> 10, signature unchanged.");

// ---- Write corpus + manifest ----
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });
const manifest = {
  description:
    "Layer B (JS bundle CLI) + Layer C (Rust format-3 evidence CLI) raw-byte fixtures. " +
    "Generated by generate_raw_corpus.js from committed test vectors; test keys only. " +
    "P5 is a substitute bundle assembled from vectors, not producer-captured.",
  generator: "node verifiers/test_vectors/checkpoint_v6_differential/generate_raw_corpus.js [output-dir]",
  fixtures: [],
};
for (const f of fixtures) {
  const file = `${f.id}__${f.slug}.json`;
  fs.writeFileSync(path.join(OUT, file), f.bytes);
  manifest.fixtures.push({
    id: f.id,
    class: f.class,
    layer: f.layer,
    runtime: f.runtime,
    file,
    sha256: crypto.createHash("sha256").update(f.bytes).digest("hex"),
    bytes: f.bytes.length,
    expect: f.expect,
    expect_detail: f.expect_detail,
    pin_hex: f.pin_hex,
    note: f.note,
  });
}
fs.writeFileSync(path.join(OUT, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(`wrote ${fixtures.length} fixtures to ${OUT}`);
const byClass = {};
for (const f of fixtures) byClass[f.class] = (byClass[f.class] || 0) + 1;
console.log(JSON.stringify(byClass));
