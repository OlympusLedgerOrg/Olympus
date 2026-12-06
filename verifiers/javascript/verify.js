#!/usr/bin/env node
/**
 * Verify an Olympus checkpoint bundle v5 using an out-of-band SHA2-256s key.
 * The result uses a static, present-time pin.
 */
"use strict";

const fs = require("fs");
const { verifyCheckpointPq } = require("./slh_dsa.js");
const { blake3 } = require("@noble/hashes/blake3.js");
const { ed25519 } = require("@noble/curves/ed25519.js");
const { buildEddsa, buildPoseidon, bjjInPrimeSubgroup } = require("./circom_compat.js");
const { snapshotPathMatchesIndex } = require("./verifier.js");

// ── small helpers ─────────────────────────────────────────────────────────────

function die(code, msg) {
  console.error(msg);
  process.exit(code);
}

function fromHex(hex) {
  if (typeof hex !== "string" || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error(`not a hex string: ${JSON.stringify(hex).slice(0, 60)}`);
  }
  if (hex.length % 2 !== 0) throw new Error(`odd-length hex: len=${hex.length}`);
  const buf = new Uint8Array(hex.length / 2);
  for (let i = 0; i < buf.length; i++) {
    buf[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return buf;
}

function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

function i64ToBE8(n) {
  // Two's-complement i64 big-endian, matching Rust `i64::to_be_bytes`.
  const buf = new Uint8Array(8);
  let v = BigInt.asIntN(64, BigInt(n));
  // Encode as unsigned then re-interpret.
  let u = v < 0n ? (1n << 64n) + v : v;
  for (let i = 7; i >= 0; i--) {
    buf[i] = Number(u & 0xffn);
    u >>= 8n;
  }
  return buf;
}

function u32ToBE4(n) {
  if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) {
    throw new Error(`value is not a u32: ${n}`);
  }
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function lp(bytes) {
  return concatBytes(u32ToBE4(bytes.length), bytes);
}

function littleEndianBigInt(bytes) {
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i]);
  return value;
}

function bigEndianBigInt(bytes) {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

function bigIntToBE32(value) {
  let n = BigInt(value);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  if (n !== 0n) throw new Error("value does not fit in 32 bytes");
  return out;
}

const BN254_SCALAR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const BABYJUBJUB_SUBGROUP_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;
const I64_MAX = 9223372036854775807n;
const FORMAT_VERSION = 2;
const STATEMENT_DOMAIN = new TextEncoder().encode("OLY:CHECKPOINT:STATEMENT:V2");

function requireObject(value, name) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${name} must be an object`);
  }
  return value;
}

function requireCanonicalUnsignedDecimal(value, name, maxInclusive) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxInclusive.toString().length ||
    !/^(0|[1-9][0-9]*)$/.test(value)
  ) {
    throw new Error(`${name} is not a canonical unsigned decimal`);
  }
  const parsed = BigInt(value);
  if (parsed > maxInclusive) {
    throw new Error(`${name} is out of range`);
  }
  return parsed;
}

function requireCanonicalFr(value, name) {
  return requireCanonicalUnsignedDecimal(value, name, BN254_SCALAR_MODULUS - 1n);
}

function requireLowerHex(value, name, length) {
  if (typeof value !== "string" || value.length !== length || !/^[0-9a-f]+$/.test(value)) {
    throw new Error(`${name} must be exactly ${length} lowercase hexadecimal characters`);
  }
}

function validateBundleEncoding(bundle) {
  requireObject(bundle, "bundle");
  const pq = requireObject(bundle.pq_signature, "bundle.pq_signature");
  requireLowerHex(pq.key_id_hex, "bundle.pq_signature.key_id_hex", 64);
  requireLowerHex(pq.signature_hex, "bundle.pq_signature.signature_hex", 59_584);
  if ("groth16" in bundle) throw new Error("v5 bundles do not carry a Groth16 block");
  const checkpoint = requireObject(bundle.checkpoint, "bundle.checkpoint");
  const bjj = requireObject(bundle.bjj_eddsa_poseidon, "bundle.bjj_eddsa_poseidon");
  const pubkey = requireObject(bjj.pubkey, "bundle.bjj_eddsa_poseidon.pubkey");
  const signature = requireObject(bjj.signature, "bundle.bjj_eddsa_poseidon.signature");
  const ed25519Block = requireObject(bundle.ed25519, "bundle.ed25519");
  const anchor = requireObject(bundle.anchor_hash, "bundle.anchor_hash");
  const transition = requireObject(bundle.append_transition, "bundle.append_transition");
  const transitionSig = requireObject(transition.signature, "bundle.append_transition.signature");
  const smtRoot = requireObject(bundle.smt_root_attestation, "bundle.smt_root_attestation");
  const smtRootSig = requireObject(smtRoot.signature, "bundle.smt_root_attestation.signature");

  if (
    checkpoint.format_version !== "2" ||
    checkpoint.checkpoint_scope !== "shard" ||
    typeof checkpoint.shard_id !== "string" ||
    !/^[A-Za-z0-9:._-]{1,128}$/.test(checkpoint.shard_id)
  ) {
    throw new Error("bundle checkpoint is not a valid explicitly shard-scoped format-v2 statement");
  }
  requireCanonicalFr(checkpoint.ledger_root, "bundle.checkpoint.ledger_root");
  requireCanonicalUnsignedDecimal(checkpoint.tree_size, "bundle.checkpoint.tree_size", I64_MAX);
  requireCanonicalUnsignedDecimal(
    checkpoint.checkpoint_timestamp,
    "bundle.checkpoint.checkpoint_timestamp",
    I64_MAX,
  );
  requireCanonicalFr(checkpoint.authority_pubkey_hash, "bundle.checkpoint.authority_pubkey_hash");

  if (bjj.scheme !== "BabyJubJub-EdDSA-Poseidon") {
    throw new Error(`unsupported BJJ signature scheme: ${JSON.stringify(bjj.scheme)}`);
  }
  requireCanonicalFr(pubkey.x, "bundle.bjj_eddsa_poseidon.pubkey.x");
  requireCanonicalFr(pubkey.y, "bundle.bjj_eddsa_poseidon.pubkey.y");
  requireCanonicalFr(signature.r8x, "bundle.bjj_eddsa_poseidon.signature.r8x");
  requireCanonicalFr(signature.r8y, "bundle.bjj_eddsa_poseidon.signature.r8y");
  requireCanonicalUnsignedDecimal(
    signature.s,
    "bundle.bjj_eddsa_poseidon.signature.s",
    BABYJUBJUB_SUBGROUP_ORDER - 1n,
  );
  requireCanonicalFr(bjj.message, "bundle.bjj_eddsa_poseidon.message");

  if (ed25519Block.scheme !== "Ed25519 (RFC 8032)") {
    throw new Error(`unsupported Ed25519 scheme: ${JSON.stringify(ed25519Block.scheme)}`);
  }
  requireLowerHex(ed25519Block.pubkey_hex, "bundle.ed25519.pubkey_hex", 64);
  requireLowerHex(ed25519Block.signature_hex, "bundle.ed25519.signature_hex", 128);
  requireLowerHex(ed25519Block.message_hex, "bundle.ed25519.message_hex", 64);
  requireLowerHex(anchor.value_hex, "bundle.anchor_hash.value_hex", 64);
  if (transition.scheme !== "Poseidon-one-leaf-append + BabyJubJub-EdDSA") {
    throw new Error(`unsupported append transition scheme: ${JSON.stringify(transition.scheme)}`);
  }
  requireLowerHex(transition.previous_root_hex, "bundle.append_transition.previous_root_hex", 64);
  requireLowerHex(transition.appended_leaf_hex, "bundle.append_transition.appended_leaf_hex", 64);
  requireCanonicalFr(transition.current_root, "bundle.append_transition.current_root");
  requireCanonicalUnsignedDecimal(
    transition.previous_tree_size,
    "bundle.append_transition.previous_tree_size",
    I64_MAX,
  );
  requireCanonicalUnsignedDecimal(
    transition.current_tree_size,
    "bundle.append_transition.current_tree_size",
    I64_MAX,
  );
  requireCanonicalFr(transitionSig.r8x, "bundle.append_transition.signature.r8x");
  requireCanonicalFr(transitionSig.r8y, "bundle.append_transition.signature.r8y");
  requireCanonicalUnsignedDecimal(
    transitionSig.s,
    "bundle.append_transition.signature.s",
    BABYJUBJUB_SUBGROUP_ORDER - 1n,
  );
  requireCanonicalFr(transition.message, "bundle.append_transition.message");
  const transitionPath = requireObject(transition.path, "bundle.append_transition.path");
  if (
    !Array.isArray(transitionPath.path_elements) ||
    !Array.isArray(transitionPath.path_indices) ||
    transitionPath.path_elements.length !== 20 ||
    transitionPath.path_indices.length !== 20
  ) {
    throw new Error("bundle append transition must carry a depth-20 path");
  }
  transitionPath.path_elements.forEach((value, index) =>
    requireLowerHex(value, `bundle.append_transition.path.path_elements[${index}]`, 64),
  );
  if (!transitionPath.path_indices.every((value) => value === 0 || value === 1)) {
    throw new Error("bundle append transition path indices must be binary");
  }

  if (smtRoot.scheme !== "BLAKE3-CD-HS-ST-root + BabyJubJub-EdDSA") {
    throw new Error(`unsupported SMT root attestation scheme: ${JSON.stringify(smtRoot.scheme)}`);
  }
  requireLowerHex(
    smtRoot.blake3_smt_root_hex,
    "bundle.smt_root_attestation.blake3_smt_root_hex",
    64,
  );
  requireCanonicalFr(smtRootSig.r8x, "bundle.smt_root_attestation.signature.r8x");
  requireCanonicalFr(smtRootSig.r8y, "bundle.smt_root_attestation.signature.r8y");
  requireCanonicalUnsignedDecimal(
    smtRootSig.s,
    "bundle.smt_root_attestation.signature.s",
    BABYJUBJUB_SUBGROUP_ORDER - 1n,
  );
  requireCanonicalFr(smtRoot.message, "bundle.smt_root_attestation.message");
}

function checkpointStatementDigest(checkpoint) {
  const enc = new TextEncoder();
  return blake3(
    concatBytes(
      STATEMENT_DOMAIN,
      new Uint8Array([FORMAT_VERSION]),
      lp(enc.encode(checkpoint.checkpoint_scope)),
      lp(enc.encode(checkpoint.shard_id)),
      lp(enc.encode(checkpoint.ledger_root)),
      i64ToBE8(checkpoint.tree_size),
      i64ToBE8(checkpoint.checkpoint_timestamp),
      lp(enc.encode(checkpoint.authority_pubkey_hash)),
    ),
  );
}

function checkpointSigningMessage(checkpoint) {
  return littleEndianBigInt(checkpointStatementDigest(checkpoint)) % BN254_SCALAR_MODULUS;
}

// ── check #1: anchor digest reconstruction ────────────────────────────────────

const ANCHOR_DOMAIN = new TextEncoder().encode("OLY:CHECKPOINT_ANCHOR:V2");

function reconstructAnchorHash(checkpoint, bjjSig) {
  // Bytes must match src-tauri/src/anchoring/mod.rs::checkpoint_anchor_hash_v2.
  // Empty Optional<&str> serialises as an empty length-prefixed value; tree_size
  // and checkpoint_timestamp are i64 big-endian; all field elements are
  // UTF-8 of their decimal Fr representation.
  const enc = new TextEncoder();
  const parts = [
    ANCHOR_DOMAIN,
    new Uint8Array([FORMAT_VERSION]),
    lp(enc.encode(checkpoint.checkpoint_scope)),
    lp(enc.encode(checkpoint.shard_id)),
    lp(enc.encode(checkpoint.ledger_root)),
    i64ToBE8(checkpoint.tree_size),
    i64ToBE8(checkpoint.checkpoint_timestamp),
    lp(enc.encode(checkpoint.authority_pubkey_hash)),
    lp(enc.encode(bjjSig.signature.r8x)),
    lp(enc.encode(bjjSig.signature.r8y)),
    lp(enc.encode(bjjSig.signature.s)),
  ];
  return blake3(concatBytes(...parts));
}

// ── check #2: Ed25519 ─────────────────────────────────────────────────────────

function verifyEd25519(block, anchorHashHex) {
  if (block.message_hex !== anchorHashHex) {
    return {
      ok: false,
      detail: `bundle.ed25519.message_hex (${block.message_hex}) does not match anchor_hash.value_hex (${anchorHashHex})`,
    };
  }
  const pubkey = fromHex(block.pubkey_hex);
  const sig = fromHex(block.signature_hex);
  const msg = fromHex(block.message_hex);
  let ok;
  try {
    // Strict RFC 8032 (FIPS 186-5) acceptance — `zip215: false` disables the
    // @noble/curves default cofactored/ZIP-215 batch rule so this matches the
    // Rust desktop's `verify_strict`. A signature accepted here is accepted
    // there and vice versa; otherwise a non-canonical encoding could pass one
    // side and fail the other.
    ok = ed25519.verify(sig, msg, pubkey, { zip215: false });
  } catch (e) {
    return { ok: false, detail: `RFC 8032 verify threw: ${e.message}` };
  }
  return ok ? { ok: true } : { ok: false, detail: "RFC 8032 verify returned false" };
}

// ── check #3: BJJ-EdDSA-Poseidon ──────────────────────────────────────────────

/** Normalize a decimal string into the BN254 field wrapper used by the verifier. */
function fieldFromString(F, decimal) {
  return F.e(BigInt(decimal));
}

async function verifyBjjEdDSAPoseidon(block, checkpoint) {
  const expectedMessage = checkpointSigningMessage(checkpoint).toString();
  if (block.message !== expectedMessage) {
    return {
      ok: false,
      detail: `bundle.bjj_eddsa_poseidon.message (${block.message}) does not match the reconstructed v2 checkpoint statement (${expectedMessage})`,
    };
  }
  const eddsa = await buildEddsa();
  const F = eddsa.F;

  // A = (Ax, Ay) on Baby Jubjub. verifyPoseidon checks curve membership and
  // the iden3 EdDSA equation.
  const A = [fieldFromString(F, block.pubkey.x), fieldFromString(F, block.pubkey.y)];
  const sig = {
    R8: [fieldFromString(F, block.signature.r8x), fieldFromString(F, block.signature.r8y)],
    S: BigInt(block.signature.s),
  };
  if (!bjjInPrimeSubgroup(A)) {
    return { ok: false, detail: "BJJ public key is not in the prime-order subgroup" };
  }
  if (!bjjInPrimeSubgroup(sig.R8)) {
    return { ok: false, detail: "BJJ signature R8 is not in the prime-order subgroup" };
  }
  const msg = fieldFromString(F, block.message);

  const ok = eddsa.verifyPoseidon(msg, sig, A);
  return ok ? { ok: true } : { ok: false, detail: "8·S·B != 8·R + 8·Poseidon(R,A,M)·A" };
}

async function verifyAuthorityPubkeyHash(bjjBlock, checkpointHash) {
  // authority_pubkey_hash = Poseidon(Ax, Ay). Re-derive from the
  // bundle's published (Ax, Ay) and check it matches the checkpoint
  // row's stored hash — defence against a tampered bundle that
  // substitutes a different signing key.
  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const Ax = F.e(BigInt(bjjBlock.pubkey.x));
  const Ay = F.e(BigInt(bjjBlock.pubkey.y));
  const hash = poseidon([Ax, Ay]);
  const hashDecimal = F.toObject(hash).toString();
  if (hashDecimal !== checkpointHash) {
    return {
      ok: false,
      detail: `Poseidon(Ax,Ay) = ${hashDecimal} does not match checkpoint.authority_pubkey_hash = ${checkpointHash}`,
    };
  }
  return { ok: true };
}

async function verifyAppendTransition(block, checkpoint, pubkey) {
  const previousSize = BigInt(block.previous_tree_size);
  const currentSize = BigInt(block.current_tree_size);
  if (
    block.current_root !== checkpoint.ledger_root ||
    block.current_tree_size !== checkpoint.tree_size ||
    previousSize + 1n !== currentSize
  ) {
    return { ok: false, detail: "append transition does not match checkpoint root/size" };
  }

  if (!snapshotPathMatchesIndex(block.path.path_indices, previousSize, currentSize)) {
    return { ok: false, detail: "append transition path index does not match current_size - 1" };
  }

  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const fold = (initial) => {
    let current = F.e(initial);
    for (let i = 0; i < block.path.path_elements.length; i++) {
      const sibling = F.e(bigEndianBigInt(fromHex(block.path.path_elements[i])));
      const left = block.path.path_indices[i] === 0 ? current : sibling;
      const right = block.path.path_indices[i] === 0 ? sibling : current;
      current = poseidon([poseidon([F.e(2n), left]), right]);
    }
    return F.toObject(current);
  };
  const previous = fold(0n);
  const current = fold(bigEndianBigInt(fromHex(block.appended_leaf_hex)));
  if (previous !== bigEndianBigInt(fromHex(block.previous_root_hex))) {
    return { ok: false, detail: "append path does not reconstruct previous root" };
  }
  if (current.toString() !== block.current_root) {
    return { ok: false, detail: "append path does not reconstruct current root" };
  }

  const digest = blake3(
    concatBytes(
      new TextEncoder().encode("OLY:SNAPSHOT:PERSIST:V1"),
      lp(fromHex(block.previous_root_hex)),
      lp(bigIntToBE32(block.current_root)),
      lp(i64ToBE8(block.current_tree_size)),
    ),
  );
  const message = bigEndianBigInt(digest) % BABYJUBJUB_SUBGROUP_ORDER;
  if (message.toString() !== block.message) {
    return { ok: false, detail: "append transition message does not match reconstructed digest" };
  }
  const eddsa = await buildEddsa();
  const A = [eddsa.F.e(BigInt(pubkey.x)), eddsa.F.e(BigInt(pubkey.y))];
  const sig = {
    R8: [eddsa.F.e(BigInt(block.signature.r8x)), eddsa.F.e(BigInt(block.signature.r8y))],
    S: BigInt(block.signature.s),
  };
  if (!bjjInPrimeSubgroup(sig.R8) || !eddsa.verifyPoseidon(eddsa.F.e(message), sig, A)) {
    return { ok: false, detail: "append transition BJJ signature is invalid" };
  }
  return { ok: true, digest };
}

// ── check #5: BLAKE3 SMT root attestation (ADR-0044) ──────────────────────────

async function verifySmtRootAttestation(block, checkpoint, pubkey) {
  const enc = new TextEncoder();
  const digest = blake3(
    concatBytes(
      enc.encode("OLY:SMT:ROOT:V1"),
      lp(enc.encode(checkpoint.shard_id)),
      lp(bigIntToBE32(checkpoint.ledger_root)),
      lp(i64ToBE8(checkpoint.tree_size)),
      lp(fromHex(block.blake3_smt_root_hex)),
    ),
  );
  const message = bigEndianBigInt(digest) % BABYJUBJUB_SUBGROUP_ORDER;
  if (message.toString() !== block.message) {
    return {
      ok: false,
      detail: "SMT root attestation message does not match reconstructed digest",
    };
  }
  const eddsa = await buildEddsa();
  const A = [eddsa.F.e(BigInt(pubkey.x)), eddsa.F.e(BigInt(pubkey.y))];
  const sig = {
    R8: [eddsa.F.e(BigInt(block.signature.r8x)), eddsa.F.e(BigInt(block.signature.r8y))],
    S: BigInt(block.signature.s),
  };
  if (!bjjInPrimeSubgroup(sig.R8) || !eddsa.verifyPoseidon(eddsa.F.e(message), sig, A)) {
    return { ok: false, detail: "SMT root attestation BJJ signature is invalid" };
  }
  return { ok: true, digest };
}

// ── CLI ───────────────────────────────────────────────────────────────────────

function parseArgs(argv) {
  // Minimal: extract `--bundle <path>` from `verify-checkpoint` subcommand.
  if (argv[0] !== "verify-checkpoint") {
    die(
      2,
      `usage: node verify.js verify-checkpoint --bundle <bundle.json> --pq-public-key <64-byte hex>\n` +
        `unknown subcommand: ${argv[0] || "(none)"}`,
    );
  }
  let bundlePath = null;
  let pqPublicKey = null;
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === "--bundle") {
      bundlePath = argv[++i];
    } else if (argv[i] === "--pq-public-key") {
      pqPublicKey = argv[++i];
    } else {
      die(2, `unknown argument: ${argv[i]}`);
    }
  }
  if (!bundlePath) die(2, "missing required --bundle <path>");
  if (!pqPublicKey || !/^[0-9a-f]{128}$/.test(pqPublicKey)) {
    die(2, "required --pq-public-key must be 128 lowercase hex characters");
  }
  return { bundlePath, pqPublicKey: fromHex(pqPublicKey) };
}

async function main() {
  const { bundlePath, pqPublicKey } = parseArgs(process.argv.slice(2));
  let bundle;
  try {
    bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
  } catch (e) {
    die(2, `failed to read/parse bundle ${bundlePath}: ${e.message}`);
  }

  // Schema gate — refuse mixed versions.
  if (bundle.schema !== "olympus-checkpoint-bundle/v5") {
    die(2, `unsupported bundle schema: ${bundle.schema}`);
  }
  if (
    bundle.anchor_hash?.algorithm !== "BLAKE3" ||
    bundle.anchor_hash?.domain !== "OLY:CHECKPOINT_ANCHOR:V2"
  ) {
    die(2, "bundle anchor hash algorithm/domain is not the pinned v2 scheme");
  }
  try {
    validateBundleEncoding(bundle);
  } catch (e) {
    die(2, `malformed bundle encoding: ${e.message}`);
  }

  // ── Check 1: anchor hash reconstruction ──────────────────────────────────
  let anchorHash;
  try {
    anchorHash = reconstructAnchorHash(bundle.checkpoint, bundle.bjj_eddsa_poseidon);
  } catch (e) {
    die(2, `anchor hash reconstruction failed: ${e.message}`);
  }
  const anchorHex = toHex(anchorHash);
  if (anchorHex !== bundle.anchor_hash.value_hex) {
    console.error(
      `FAIL [1/6 anchor digest]: reconstructed ${anchorHex} != stored ${bundle.anchor_hash.value_hex}`,
    );
    process.exit(1);
  }
  console.log(`OK   [1/6 anchor digest]   BLAKE3 = ${anchorHex}`);

  // ── Check 2: Ed25519 over anchor_hash ────────────────────────────────────
  const ed = verifyEd25519(bundle.ed25519, anchorHex);
  if (!ed.ok) {
    console.error(`FAIL [2/6 Ed25519]: ${ed.detail}`);
    process.exit(1);
  }
  console.log(`OK   [2/6 Ed25519]         pubkey=${bundle.ed25519.pubkey_hex.slice(0, 16)}…`);

  // ── Check 3a: authority_pubkey_hash matches Poseidon(Ax,Ay) ──────────────
  const authCheck = await verifyAuthorityPubkeyHash(
    bundle.bjj_eddsa_poseidon,
    bundle.checkpoint.authority_pubkey_hash,
  );
  if (!authCheck.ok) {
    console.error(`FAIL [3a/6 authority pubkey hash]: ${authCheck.detail}`);
    process.exit(1);
  }
  console.log(
    `OK   [3a/6 authority hash] Poseidon(Ax,Ay) matches checkpoint.authority_pubkey_hash`,
  );

  // ── Check 3b: BJJ-EdDSA-Poseidon verify ──────────────────────────────────
  const bjj = await verifyBjjEdDSAPoseidon(bundle.bjj_eddsa_poseidon, bundle.checkpoint);
  if (!bjj.ok) {
    console.error(`FAIL [3b/6 BJJ-EdDSA-Poseidon]: ${bjj.detail}`);
    process.exit(1);
  }
  console.log(`OK   [3b/6 BJJ-EdDSA]      scoped checkpoint statement accepted`);

  const transition = await verifyAppendTransition(
    bundle.append_transition,
    bundle.checkpoint,
    bundle.bjj_eddsa_poseidon.pubkey,
  );
  if (!transition.ok) {
    console.error(`FAIL [4/6 append consistency]: ${transition.detail}`);
    process.exit(1);
  }
  console.log(`OK   [4/6 append consistency] previous and current roots reconstructed + signed`);

  // ── Check 5: BLAKE3 SMT root attestation (ADR-0044) ──────────────────────
  const smtRootCheck = await verifySmtRootAttestation(
    bundle.smt_root_attestation,
    bundle.checkpoint,
    bundle.bjj_eddsa_poseidon.pubkey,
  );
  if (!smtRootCheck.ok) {
    console.error(`FAIL [5/6 SMT root attestation]: ${smtRootCheck.detail}`);
    process.exit(1);
  }
  console.log(
    `OK   [5/6 SMT root attestation] BLAKE3 CD-HS-ST subtree root reconstructed + signed`,
  );

  if (
    !verifyCheckpointPq(
      pqPublicKey,
      {
        statement: checkpointStatementDigest(bundle.checkpoint),
        transition: transition.digest,
        smtRoot: smtRootCheck.digest,
      },
      fromHex(bundle.pq_signature.key_id_hex),
      fromHex(bundle.pq_signature.signature_hex),
    )
  ) {
    die(1, "FAIL [6/6 SLH-DSA]: checkpoint signature or trusted key ID did not verify");
  }
  console.log("OK   [6/6 SLH-DSA] pinned-key, present-time verification");
}

main().catch((e) => {
  console.error(`ERROR: ${e.stack || e.message || e}`);
  process.exit(2);
});
