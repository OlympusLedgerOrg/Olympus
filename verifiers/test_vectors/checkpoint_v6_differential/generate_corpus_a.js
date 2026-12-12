// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Deterministic generator for the Layer A (three-runtime, library-level)
// checkpoint v6 differential corpus. See README.md in this directory for
// provenance, layers and the not-run classes; manifest.json is the
// machine-readable expectation record (this generator's expect_* fields are
// a convenience copy, superseded by the manifest where they differ).
//
// Fixed published test seeds only (see provenance below); no real keys.
// Usage: node generate_corpus_a.js [output-path]
//   default output: ./generated/corpus_a.json (git-ignored by convention;
//   the generated corpus is ~4.4 MB and is not committed -- its SHA-256 is
//   pinned in manifest.json and checked by the JavaScript runner test).
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
// Repo-relative: this script lives in verifiers/test_vectors/checkpoint_v6_differential/.
// Dependencies are the JavaScript verifier's pinned node_modules (npm ci there first).
const JS_DIR = path.resolve(__dirname, "../../javascript");
const { blake3 } = require(path.join(JS_DIR, "node_modules/@noble/hashes/blake3.js"));
const { slh_dsa_sha2_256s } = require(path.join(JS_DIR, "node_modules/@noble/post-quantum/slh-dsa.js"));
const tree = require(path.join(JS_DIR, "snapshot_tree.js"));
const v6 = require(path.join(JS_DIR, "checkpoint_v6.js"));

const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hx = (u) => Buffer.from(u).toString("hex");
const utf8 = (s) => new TextEncoder().encode(s);
const concat = (...ps) => { const o = new Uint8Array(ps.reduce((n,p)=>n+p.length,0)); let f=0; for (const p of ps){o.set(p,f);f+=p.length;} return o; };
const lp = (bytes) => { const l=new Uint8Array(4); new DataView(l.buffer).setUint32(0,bytes.length,false); return concat(l,bytes); };
const H = (label) => blake3(utf8(label));

const srcBytes = fs.readFileSync(path.resolve(__dirname, "../checkpoint_v6_vectors.json"));
const v = JSON.parse(srcBytes.toString("utf8"));
const base = v.base;

const seed = Buffer.concat([Buffer.alloc(32,1),Buffer.alloc(32,2),Buffer.alloc(32,3)]);
const kp = slh_dsa_sha2_256s.keygen(seed);
if (hx(kp.publicKey) !== base.trusted_public_key) throw new Error("seed pk != base pk");
const otherKp = slh_dsa_sha2_256s.keygen(Buffer.concat([Buffer.alloc(32,5),Buffer.alloc(32,6),Buffer.alloc(32,7)]));
const CTX = utf8("OLY:CHECKPOINT:PQ:V1");
const sign = (msg, ctx=CTX, key=kp) =>
  hx(slh_dsa_sha2_256s.sign(msg, key.secretKey, { context: ctx, extraEntropy: Buffer.alloc(32,4) }));

// --- snapshot tree construction (verifier depth, 32 since ADR-0050; empty-leaf padding) ---
const DEPTH = tree.SNAPSHOT_DEPTH;
const empty = tree.emptyHashes();
const leaf = (i) => tree.leafHash(H(`content-${i}`), H(`original-${i}`));
function levels(leaves) {
  let cur = leaves.slice();
  const all = [cur];
  for (let d = 0; d < DEPTH; d++) {
    const nxt = [];
    for (let i = 0; i < Math.max(1, Math.ceil(cur.length/2)); i++)
      nxt.push(tree.nodeHash(cur[2*i] ?? empty[d], cur[2*i+1] ?? empty[d]));
    all.push(nxt); cur = nxt;
  }
  return all;
}
const rootOf = (leaves) => levels(leaves)[DEPTH][0];
function pathOf(leaves, index) {
  const all = levels(leaves); const sibs = [], bits = [];
  let idx = index;
  for (let d = 0; d < DEPTH; d++) {
    bits.push(idx % 2);
    sibs.push(hx(all[d][idx ^ 1] ?? empty[d]));
    idx = Math.floor(idx/2);
  }
  return { siblings: sibs, bits };
}
// sanity: reproduce base size-5 tree
{
  const ls = [0,1,2,3,4].map(leaf);
  if (hx(rootOf(ls)) !== base.snapshot_root) throw new Error("tree root != base snapshot_root");
  if (hx(rootOf(ls.slice(0,4))) !== base.prior_root) throw new Error("prior root mismatch");
  const p = pathOf(ls,4);
  if (JSON.stringify(p.siblings)!==JSON.stringify(base.append_siblings) || JSON.stringify(p.bits)!==JSON.stringify(base.append_bits))
    throw new Error("append path mismatch");
  const r = pathOf(ls,1);
  if (JSON.stringify(r.siblings)!==JSON.stringify(base.record_siblings)) throw new Error("record path mismatch");
}

function makeCheckpoint(n, signedAt = 1765000000) {
  const ls = Array.from({length:n},(_,i)=>leaf(i));
  const cp = {
    shardId: "files", snapshotRoot: rootOf(ls), size: BigInt(n),
    signedAtUnix: BigInt(signedAt), priorRoot: rootOf(ls.slice(0,n-1)),
    blake3SmtRoot: H("blake3-smt-subtree-root"),
  };
  const d = v6.digests(cp);
  const kid = v6.keyId(kp.publicKey);
  const sig = sign(v6.pqMessage(kid, d));
  const ap = pathOf(ls, n-1);
  const fields = {
    shard_id: "files", snapshot_root: hx(cp.snapshotRoot), size: String(n),
    signed_at_unix: String(signedAt), prior_root: hx(cp.priorRoot),
    blake3_smt_root: hx(cp.blake3SmtRoot), key_id: hx(kid), signature: sig,
    trusted_public_key: hx(kp.publicKey),
    append_leaf: hx(ls[n-1]), append_siblings: ap.siblings, append_bits: ap.bits,
    record_leaf: hx(ls[0]), record_siblings: pathOf(ls,0).siblings,
    record_bits: pathOf(ls,0).bits, record_index: "0",
  };
  return fields;
}
function withRecord(fields, n, index) {
  const ls = Array.from({length:n},(_,i)=>leaf(i));
  const p = pathOf(ls, index);
  return { ...fields, record_leaf: hx(ls[index]), record_siblings: p.siblings,
           record_bits: p.bits, record_index: String(index) };
}
const baseF = () => ({ ...base, size: String(base.size),
  signed_at_unix: String(base.signed_at_unix), record_index: String(base.record_index) });
const flip = (fields, field, byte) => { const x=b(fields[field]); x[byte]^=1; return {...fields,[field]:hx(x)}; };
const set = (fields, field, value) => ({...fields,[field]:value});

const fixtures = [];
const add = (id, cls, kind, expect_valid, expect_error, fields, note) =>
  fixtures.push({ id, class: cls, layer: "A", kind, expect_valid, expect_error, note, fields });

// Positives
add("P1","P1","checkpoint",true,null,baseF(),"valid checkpoint (existing base)");
add("P2","P2","record",true,null,baseF(),"valid record at index 1 (existing base)");
const cpBySize = {};
for (const n of [1,2,3,4,7,8,9]) {
  cpBySize[n] = makeCheckpoint(n);
  add(`P3-size${n}`,"P3","checkpoint",true,null,cpBySize[n],`valid checkpoint size ${n}`);
}
add("P4-index0","P4","record",true,null,withRecord(baseF(),5,0),"valid record index 0 of 5");
add("P4-index4","P4","record",true,null,withRecord(baseF(),5,4),"valid record index size-1=4 of 5");
// P7: pin supplied in native form is inherent in Layer A adapters (bytes in
// all three); no distinct fixture. Recorded in results inventory.

// Signature and key negatives
add("N1","N1","checkpoint",false,"signature:malformed_signature",
  set(baseF(),"signature",base.signature.slice(0,2*29791)),"signature truncated 1 byte");
add("N2-oversized","N2","checkpoint",false,"signature:malformed_signature",
  set(baseF(),"signature",base.signature+"00"),"signature 29793 bytes");
add("N2-empty","N2","checkpoint",false,"signature:malformed_signature",
  set(baseF(),"signature",""),"empty signature");
for (const [tag,byte] of [["start",0],["middle",14896],["end",29791]])
  add(`N3-flip-${tag}`,"N3","checkpoint",false,"signature:invalid_signature",
    flip(baseF(),"signature",byte),`signature byte ${byte} flipped`);
add("N4-other-key","N4","checkpoint",false,"signature:key_id_mismatch",
  set(baseF(),"trusted_public_key",hx(otherKp.publicKey)),"pinned key is a different keypair");
add("N4-flipped-key","N4","checkpoint",false,"signature:key_id_mismatch",
  flip(baseF(),"trusted_public_key",0),"pinned key byte flipped (existing case)");
add("N5-keyid-flip","N5","checkpoint",false,"signature:key_id_mismatch",
  flip(baseF(),"key_id",0),"signer key ID mutated");
add("N5-keyid-short","N5","checkpoint",false,null,
  set(baseF(),"key_id",base.key_id.slice(0,62)),"signer key ID 31 bytes (shape fault, code proposed)");
add("N6-pk63","N6","checkpoint",false,"signature:malformed_public_key",
  set(baseF(),"trusted_public_key",base.trusted_public_key.slice(0,126)),"pinned key 63 bytes");
add("N6-pk65","N6","checkpoint",false,"signature:malformed_public_key",
  set(baseF(),"trusted_public_key",base.trusted_public_key+"00"),"pinned key 65 bytes");
add("N6-pk-empty","N6","checkpoint",false,"signature:malformed_public_key",
  set(baseF(),"trusted_public_key",""),"pinned key empty");
{ // N7 wrong suite in signed message
  const cp = { shardId: base.shard_id, snapshotRoot: b(base.snapshot_root), size: BigInt(base.size),
    signedAtUnix: BigInt(base.signed_at_unix), priorRoot: b(base.prior_root), blake3SmtRoot: b(base.blake3_smt_root) };
  const d = v6.digests(cp);
  const msg = blake3(concat(utf8("OLY:CHECKPOINT:PQ:V1"), lp(utf8("slh-dsa-sha2-192s")),
    b(base.key_id), d.statement, d.transition, d.smtRoot));
  add("N7","N7","checkpoint",false,"signature:invalid_signature",
    set(baseF(),"signature",sign(msg)),"re-signed with suite string slh-dsa-sha2-192s in PQ message");
  // N22 A-analogue: transition/smt_root swapped in PQ message, re-signed
  const msgSwap = blake3(concat(utf8("OLY:CHECKPOINT:PQ:V1"), lp(utf8("slh-dsa-sha2-256s")),
    b(base.key_id), d.statement, d.smtRoot, d.transition));
  add("N22a-swap-digests","N22","checkpoint",false,"signature:invalid_signature",
    set(baseF(),"signature",sign(msgSwap)),"re-signed PQ message with transition/smt_root swapped");
  // N23 domain mutated in PQ message, re-signed, correct FIPS context
  for (const [tag,dom] of [["v2","OLY:CHECKPOINT:PQ:V2"],["lower","oly:checkpoint:pq:v1"]]) {
    const m = blake3(concat(utf8(dom), lp(utf8("slh-dsa-sha2-256s")),
      b(base.key_id), d.statement, d.transition, d.smtRoot));
    add(`N23-${tag}`,"N23","checkpoint",false,"signature:invalid_signature",
      set(baseF(),"signature",sign(m)),`re-signed PQ message with domain ${dom}`);
  }
  const mNul = blake3(concat(utf8("OLY:CHECKPOINT:PQ:V1\0"), lp(utf8("slh-dsa-sha2-256s")),
    b(base.key_id), d.statement, d.transition, d.smtRoot));
  add("N23-nul","N23","checkpoint",false,"signature:invalid_signature",
    set(baseF(),"signature",sign(mNul)),"re-signed PQ message with trailing-NUL domain");
}
add("N8-sbt-context","N8","checkpoint",false,"signature:invalid_signature",
  set(baseF(),"signature",sign(b(v.digests.pq_message), utf8("OLY:SBT:PQ:ISSUE:V1"))),
  "signed with FIPS context OLY:SBT:PQ:ISSUE:V1");
add("N8-empty-context","N8","checkpoint",false,"signature:invalid_signature",
  set(baseF(),"signature",sign(b(v.digests.pq_message), new Uint8Array(0))),
  "signed with empty FIPS context");
add("N9-zero-sig","N9","checkpoint",false,"signature:invalid_signature",
  set(baseF(),"signature","00".repeat(29792)),"all-zero signature, correct length");
{ const zeroPk = new Uint8Array(64);
  add("N9-zero-key","N9","checkpoint",false,"signature:invalid_signature",
    { ...baseF(), trusted_public_key: hx(zeroPk), key_id: hx(v6.keyId(zeroPk)) },
    "all-zero pinned key with matching recomputed key ID"); }

// Checkpoint fields / tree
add("N10","N10","checkpoint",false,"empty_checkpoint",set(baseF(),"size","0"),"size 0");
add("N11","N11","checkpoint",false,"append:root_mismatch",flip(baseF(),"snapshot_root",0),"snapshot root mutated");
add("N12","N12","checkpoint",false,"append:prior_root_mismatch",flip(baseF(),"prior_root",31),"prior root mutated");
add("N13-size6","N13","checkpoint",false,"append:index_mismatch",set(baseF(),"size","6"),"size 6, size-5 append path");
add("N13-size-u64max","N13","checkpoint",false,null,set(baseF(),"size","18446744073709551615"),"size u64 max, append path for 4");
add("N13-size-2pow63","N13","checkpoint",false,null,set(baseF(),"size","9223372036854775808"),"size 2^63, append path for 4");
add("N13-size-capacity-plus1-record","N13","record",false,"record:size_too_large",set(baseF(),"size",String(tree.SNAPSHOT_CAPACITY + 1)),"record under size capacity+1");
add("N13-size-u64max-record","N13","record",false,null,set(baseF(),"size","18446744073709551615"),"record under size u64 max");
add("N13-size-negative","N13","checkpoint",false,null,set(baseF(),"size","-1"),"size -1 (decimal string)");
add("N13-size-over-u64","N13","checkpoint",false,null,set(baseF(),"size","18446744073709551616"),"size 2^64 (decimal string)");
add("N14-shard-mutated","N14","checkpoint",false,"signature:invalid_signature",set(baseF(),"shard_id","filez"),"shard ID mutated");
add("N14-shard-empty","N14","checkpoint",false,"signature:invalid_signature",set(baseF(),"shard_id",""),"shard ID empty (unsigned)");
add("N14-shard-long","N14","checkpoint",false,"signature:invalid_signature",set(baseF(),"shard_id","f".repeat(10000)),"shard ID 10000 chars (unsigned)");
add("N15-signed-mutated","N15","checkpoint",false,"signature:invalid_signature",set(baseF(),"signed_at_unix","1765000001"),"signed-at mutated");
add("N15-signed-zero","N15","checkpoint",false,"signature:invalid_signature",set(baseF(),"signed_at_unix","0"),"signed-at 0 (unsigned)");
add("N15-signed-negative","N15","checkpoint",false,null,set(baseF(),"signed_at_unix","-1"),"signed-at -1");
add("N15-signed-over-i64","N15","checkpoint",false,"signature:invalid_signature",set(baseF(),"signed_at_unix","9223372036854775808"),"signed-at i64 max + 1 (unsigned)");
add("N15-signed-u64max","N15","checkpoint",false,"signature:invalid_signature",set(baseF(),"signed_at_unix","18446744073709551615"),"signed-at u64 max (unsigned)");
add("N16","N16","checkpoint",false,"signature:invalid_signature",flip(baseF(),"blake3_smt_root",0),"SMT root mutated");
add("N17-leaf-flip","N17","checkpoint",false,"append:root_mismatch",flip(baseF(),"append_leaf",0),"append leaf mutated");
for (const lvl of [0,DEPTH-1]) {
  const f = baseF(); const sibs=[...f.append_siblings]; const x=b(sibs[lvl]); x[0]^=1; sibs[lvl]=hx(x);
  add(`N17-sibling-flip-${lvl}`,"N17","checkpoint",false,"append:non_canonical_padding",
    {...f,append_siblings:sibs},`append sibling level ${lvl} mutated (canonical-padding check fires first; Phase 0)`);
}
add(`N17-siblings-${DEPTH-1}`,"N17","checkpoint",false,"append:path_length",
  {...baseF(),append_siblings:base.append_siblings.slice(0,DEPTH-1),append_bits:base.append_bits.slice(0,DEPTH-1)},`${DEPTH-1} siblings/bits`);
add(`N17-siblings-${DEPTH+1}`,"N17","checkpoint",false,"append:path_length",
  {...baseF(),append_siblings:[...base.append_siblings,base.append_siblings[0]],append_bits:[...base.append_bits,0]},`${DEPTH+1} siblings/bits`);
add(`N17-bits-${DEPTH-1}`,"N17","checkpoint",false,"append:path_length",
  {...baseF(),append_bits:base.append_bits.slice(0,DEPTH-1)},`${DEPTH} siblings, ${DEPTH-1} bits`);
{ const bits=[...base.append_bits]; bits[0]=2;
  add("N17-bit-2","N17","checkpoint",false,"append:invalid_direction_bit",
    {...baseF(),append_bits:bits},"direction bit value 2 at level 0"); }
add("N17-leaf-short","N17","checkpoint",false,null,
  set(baseF(),"append_leaf",base.append_leaf.slice(0,62)),"append leaf 31 bytes (shape fault)");
{ const sibs=[...base.append_siblings]; sibs[0]=sibs[0].slice(0,62);
  add("N17-sibling-short","N17","checkpoint",false,null,
    {...baseF(),append_siblings:sibs},"append sibling 31 bytes (shape fault)"); }
add("N18-wrong-index","N18","record",false,"record:index_mismatch",set(baseF(),"record_index","2"),"claimed index 2, path for 1");
add("N18-other-leaf","N18","record",false,"record:root_mismatch",
  set(baseF(),"record_leaf",hx(leaf(2))),"another record's leaf");
add("N18-index-out-of-range","N18","record",false,"record:index_out_of_range",set(baseF(),"size","1"),"index 1 beyond signed size 1");
add("N18-index4-path0","N18","record",false,"record:index_mismatch",
  set(withRecord(baseF(),5,0),"record_index","4"),"claimed index size-1=4, path for index 0");
add("N18-index-u64max","N18","record",false,null,set(baseF(),"record_index","18446744073709551615"),"record index u64 max, path for 1");
add("N19","N19","record",false,"record:root_mismatch",
  { ...cpBySize[9], record_leaf: base.record_leaf, record_siblings: base.record_siblings,
    record_bits: base.record_bits, record_index: "1" },
  "genuine size-5 record proof replayed under signed size-9 checkpoint");

// Cross-context replay
{ // N20: SBT issue signature presented as checkpoint signature.
  // sbt_pq.rs: issue digest = BLAKE3("OLY:SBT:PQ:ISSUE:V1" || lp(suite) ||
  // key_id_sbt || commit_id), key_id_sbt = BLAKE3("OLY:SBT:PQ:KEY:V1" || pk);
  // FIPS context is the domain. commit_id: synthetic test value.
  const sbtKeyId = blake3(concat(utf8("OLY:SBT:PQ:KEY:V1"), kp.publicKey));
  const commitId = H("differential-test-commit-id");
  const issueDigest = blake3(concat(utf8("OLY:SBT:PQ:ISSUE:V1"), lp(utf8("slh-dsa-sha2-256s")), sbtKeyId, commitId));
  add("N20-sbt-as-checkpoint","N20","checkpoint",false,"signature:invalid_signature",
    set(baseF(),"signature",sign(issueDigest, utf8("OLY:SBT:PQ:ISSUE:V1"))),
    "genuine SBT issue signature (synthetic commit_id) presented as checkpoint signature");
}
{ // N21: trust-list genesis approval signature (ADR-0041 amendment #2077 A1.3:
  // SLH-DSA over 32-byte BLAKE3 digest of genesis message, domain as context;
  // synthetic snapshot body/policy bytes, labelled as such)
  const snapDigest = H("differential-test-snapshot-digest");
  const genesisMsg = concat(utf8("OLY:TRUST:GENESIS:V2"), lp(snapDigest),
    lp(utf8("synthetic-canonical-snapshot-body")), lp(utf8("synthetic-genesis-policy")));
  const digest = blake3(genesisMsg);
  add("N21","N21","checkpoint",false,"signature:invalid_signature",
    set(baseF(),"signature",sign(digest, utf8("OLY:TRUST:GENESIS:V2"))),
    "trust-list genesis approval signature (synthetic body/policy) presented as checkpoint signature");
}

const out = {
  description: "Layer A differential corpus: classes P1-P4, N1-N23 (subcases). Single materialised source fed byte-identically (decoded fields) to the Rust, JavaScript and Python verify_checkpoint/verify_record surfaces. Integers are decimal strings. Expectations of record are in ../checkpoint_v6_differential/manifest.json.",
  source_vectors_sha256: crypto.createHash("sha256").update(srcBytes).digest("hex"),
  suite: v.suite,
  provenance: "Fixed test seeds [1;32][2;32][3;32], randomizer [4;32] (producer generator); other key seeds [5;32][6;32][7;32]; leaves leaf_hash(blake3(content-i),blake3(original-i)); tree construction asserted against base roots/paths before generation.",
  fixtures,
};
const outPath = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(__dirname, "generated", "corpus_a.json");
fs.mkdirSync(path.dirname(outPath), { recursive: true });
const bytes = Buffer.from(JSON.stringify(out, null, 2) + "\n", "utf8");
fs.writeFileSync(outPath, bytes);
console.log("fixtures", fixtures.length);
console.log("wrote", outPath, bytes.length, "bytes");
console.log("corpus_a sha256", crypto.createHash("sha256").update(bytes).digest("hex"));
