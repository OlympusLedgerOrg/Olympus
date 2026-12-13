// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Independent reader for verifiers/test_vectors/checkpoint_quorum_v3_vectors.json
// (OLY:CHECKPOINT:QUORUM:V3): rebuilds the approval message from its framing,
// verifies every approval with @noble/post-quantum, and reaches each case's
// verdict (approval count, or the pinned error code) after applying the
// case's mutations to the base.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { blake3 } = require("@noble/hashes/blake3.js");
const v6 = require("./checkpoint_v6.js");
const q = require("./checkpoint_quorum_v3.js");

const v = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, "../test_vectors/checkpoint_quorum_v3_vectors.json"),
    "utf8",
  ),
);
const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hx = (u) => Buffer.from(u).toString("hex");

assert.strictEqual(v.suite, v6.PQ_SUITE);
assert.strictEqual(v.domain, "OLY:CHECKPOINT:QUORUM:V3");
assert.strictEqual(new TextDecoder().decode(q.QUORUM_DOMAIN_V3), v.domain);

// The mutation language of the generator: set / flip / truncate / copy on
// dotted paths into the base object.
function slot(root, dotted) {
  const keys = dotted.split(".");
  const last = keys.pop();
  let parent = root;
  for (const k of keys) parent = parent[k];
  return { parent, last };
}

function apply(base, mutations) {
  const out = structuredClone(base);
  for (const m of mutations) {
    if ("set" in m) {
      const s = slot(out, m.set);
      s.parent[s.last] = structuredClone(m.value);
    } else if ("flip" in m) {
      const s = slot(out, m.flip);
      const bytes = b(s.parent[s.last]);
      bytes[m.byte] ^= 1;
      s.parent[s.last] = hx(bytes);
    } else if ("truncate" in m) {
      const s = slot(out, m.truncate);
      s.parent[s.last] = hx(b(s.parent[s.last]).subarray(0, m.bytes));
    } else if ("copy" in m) {
      const from = slot(out, m.copy);
      const to = slot(out, m.to);
      to.parent[to.last] = structuredClone(from.parent[from.last]);
    } else {
      throw new Error(`unknown mutation ${JSON.stringify(m)}`);
    }
  }
  return out;
}

function checkpointOf(f) {
  return {
    shardId: f.shard_id,
    snapshotRoot: b(f.snapshot_root),
    size: f.size,
    signedAtUnix: f.signed_at_unix,
    priorRoot: b(f.prior_root),
    blake3SmtRoot: b(f.blake3_smt_root),
  };
}

function run(f, mode) {
  const approvals = f.approvals.map((a) => ({ keyId: b(a.key_id), signature: b(a.signature) }));
  const trusted = (f.trusted_witnesses || []).map(b);
  if (mode === "federation") {
    return q.verifyQuorumV3Federation(
      checkpointOf(f),
      b(f.origin_key_id),
      f.threshold,
      f.roster.map(b),
      approvals,
      trusted,
      f.pinned_roster.map(b),
    );
  }
  return q.verifyQuorumV3(
    checkpointOf(f),
    b(f.origin_key_id),
    f.threshold,
    f.roster.map(b),
    approvals,
    trusted,
  );
}

// The base approval message, rebuilt here from the framing (not through
// quorumV3Message) so the reader checks the layout, not only agreement.
const base = v.base;
const roster = base.roster.map(b).sort((x, y) => Buffer.compare(x, y));
const lp = (u) => {
  const n = Buffer.alloc(4);
  n.writeUInt32BE(u.length);
  return Buffer.concat([n, Buffer.from(u)]);
};
const u32 = (n) => {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n);
  return out;
};
const preimage = Buffer.concat([
  Buffer.from(v.domain),
  v6.pqMessage(b(base.origin_key_id), v6.digests(checkpointOf(base))),
  u32(base.threshold),
  u32(roster.length),
  ...roster.map((k) => Buffer.concat([lp(Buffer.from(v.suite)), lp(k)])),
]);
assert.strictEqual(hx(blake3(preimage)), base.approval_digest);
assert.strictEqual(
  hx(q.quorumV3Message(checkpointOf(base), b(base.origin_key_id), base.threshold, roster)),
  base.approval_digest,
);
// Approvers name their keys by the checkpoint key ID.
for (const a of base.approvals) {
  assert.ok(
    roster.some((k) => hx(v6.keyId(k)) === a.key_id),
    `${a.key_id} is a roster member`,
  );
}

let n = 0;
for (const c of v.cases) {
  const f = apply(base, c.mutations);
  if (c.expect_error) {
    assert.throws(
      () => run(f, c.mode),
      (e) => e instanceof q.CheckpointQuorumV3Error && e.code === c.expect_error,
      `${c.name}: expected ${c.expect_error} (${c.why})`,
    );
  } else {
    const out = run(f, c.mode);
    assert.strictEqual(out.validApprovals, c.expect_valid_approvals, `${c.name}: ${c.why}`);
    assert.strictEqual(out.thresholdMet, c.expect_satisfied, `${c.name}: ${c.why}`);
    assert.strictEqual(out.originApproved, c.expect_origin_approved, c.name);
    assert.strictEqual(out.trustedCounted, c.expect_trusted_counted, c.name);
    assert.strictEqual(out.anchored, c.expect_anchored, c.name);
    assert.strictEqual(out.accepts, c.expect_accepts, c.name);
    assert.strictEqual(out.rejection, c.expect_rejection, c.name);
    assert.strictEqual(out.duplicateApprovals, c.expect_duplicate_approvals, c.name);
    assert.strictEqual(out.notChecked, c.expect_not_checked, c.name);
    assert.strictEqual(out.threshold, f.threshold, c.name);
  }
  n += 1;
}
assert.ok(n >= 32, "every case ran");

// An approval is not a checkpoint signature: the origin's own approval does
// not verify as its checkpoint signature (checkpoint message, checkpoint
// context), and does verify as an approval, so only the domain separates them.
const { slh_dsa_sha2_256s } = require("@noble/post-quantum/slh-dsa.js");
const originKey = roster.find((k) => hx(v6.keyId(k)) === base.origin_key_id);
const originApproval = b(base.approvals.find((a) => a.key_id === base.origin_key_id).signature);
const checkpointMessage = v6.pqMessage(b(base.origin_key_id), v6.digests(checkpointOf(base)));
assert.strictEqual(
  slh_dsa_sha2_256s.verify(originApproval, checkpointMessage, originKey, {
    context: new TextEncoder().encode("OLY:CHECKPOINT:PQ:V1"),
  }),
  false,
);
assert.strictEqual(
  slh_dsa_sha2_256s.verify(originApproval, b(base.approval_digest), originKey, {
    context: q.QUORUM_DOMAIN_V3,
  }),
  true,
);

// The bare count is named unanchored and carries no anchor verdict.
const bare = q.countQuorumV3ApprovalsUnanchored(
  checkpointOf(base),
  b(base.origin_key_id),
  base.threshold,
  roster,
  base.approvals.map((a) => ({ keyId: b(a.key_id), signature: b(a.signature) })),
);
assert.strictEqual(bare.thresholdMet, true);
assert.strictEqual("anchored" in bare, false);

console.log(`checkpoint quorum V3 vectors: ${n} cases passed`);
