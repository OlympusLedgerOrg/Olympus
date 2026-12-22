// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// The JavaScript snapshot-tree verifier must reproduce every hash in the
// shared ADR-0048 step 4 vectors and reject each negative for its pinned reason.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const tree = require("./snapshot_tree.js");

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../test_vectors/snapshot_tree_vectors.json"), "utf8"),
);
const b = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const hx = (u) => Buffer.from(u).toString("hex");

assert.deepStrictEqual(tree.emptyHashes().map(hx), v.empty_hashes);
for (const c of v.leaf_cases) {
  assert.strictEqual(hx(tree.leafHash(b(c.content_hash), b(c.original_root))), c.leaf);
}
for (const c of v.node_cases) {
  assert.strictEqual(hx(tree.nodeHash(b(c.left), b(c.right))), c.node);
}
for (const c of v.root_statement_cases) {
  const got = tree.rootStatement(c.shard_id, b(c.snapshot_root), c.size, c.signed_at_unix);
  assert.strictEqual(hx(got), c.statement);
}
{
  // `TextEncoder` would write a lone surrogate as U+FFFD, so two different
  // shard names would share one signed statement.
  const h = new Uint8Array(32);
  assert.throws(() => tree.rootStatement("\ud800", h, 1, 0), /lone surrogate/);
  assert.throws(() => tree.consistencyDigest("\ud800", 1, h, 1, h, []), /lone surrogate/);
}

let paths = 0;
for (const t of v.trees) {
  for (const p of t.paths) {
    const leaf = tree.leafHash(b(p.content_hash), b(p.original_root));
    assert.strictEqual(hx(leaf), p.leaf);
    tree.verifyInclusion(leaf, p.siblings.map(b), p.bits, p.index, t.size, b(t.root));
    paths++;
  }
}

function check(c, run) {
  if (c.expect_error === null) {
    run();
    return;
  }
  assert.throws(
    run,
    (e) => e instanceof tree.SnapshotTreeError && e.code === c.expect_error,
    `${c.note}: expected ${c.expect_error}`,
  );
}

for (const c of v.inclusion_cases) {
  check(c, () =>
    tree.verifyInclusion(b(c.leaf), c.siblings.map(b), c.bits, c.index, c.size, b(c.root)),
  );
}
for (const c of v.append_cases) {
  check(c, () =>
    tree.verifyAppend(
      b(c.leaf),
      c.siblings.map(b),
      c.bits,
      c.index,
      c.size,
      b(c.prior_root),
      b(c.root),
    ),
  );
}

for (const c of v.consistency_cases) {
  check(c, () =>
    tree.verifyConsistency(
      c.shard_id,
      c.prior_size,
      b(c.prior_root),
      c.size,
      b(c.root),
      c.nodes.map(b),
      b(c.digest),
    ),
  );
}

// Exhaustive m <= n <= 64 against brute-force roots. Generation helpers
// here are test-local; the shipped surface is verify + digest only.
{
  const { blake3 } = require("@noble/hashes/blake3.js");
  const leaves = Array.from({ length: 64 }, (_, i) =>
    tree.leafHash(
      blake3(new TextEncoder().encode(`content-${i}`)),
      blake3(new TextEncoder().encode(`original-${i}`)),
    ),
  );
  const empty = tree.emptyHashes();
  const rootOf = (ls) => {
    let level = ls.slice();
    for (let d = 0; d < tree.SNAPSHOT_DEPTH; d++) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        next.push(tree.nodeHash(level[i], level[i + 1] || empty[d]));
      }
      level = next.length ? next : [empty[d + 1]];
    }
    return level[0];
  };
  const cover = (a, end) => {
    const out = [];
    let pos = a;
    while (pos < end) {
      let h = pos === 0 ? tree.SNAPSHOT_DEPTH : Math.log2(pos & -pos);
      while (pos + 2 ** h > end) h--;
      out.push([pos, h]);
      pos += 2 ** h;
    }
    return out;
  };
  const subtree = (start, h) => {
    let level = leaves.slice(start, start + 2 ** h);
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) next.push(tree.nodeHash(level[i], level[i + 1]));
      level = next;
    }
    return level[0];
  };
  let checked = 0;
  for (let n = 0; n <= 64; n++) {
    for (let m = 0; m <= n; m++) {
      const priorRoot = rootOf(leaves.slice(0, m));
      const root = rootOf(leaves.slice(0, n));
      const nodes =
        m === n
          ? []
          : cover(0, m)
              .concat(cover(m, n))
              .map(([start, h]) => subtree(start, h));
      assert.ok(nodes.length <= 2 * tree.SNAPSHOT_DEPTH, `m=${m} n=${n}`);
      const digest = tree.consistencyDigest("files", m, priorRoot, n, root, nodes);
      tree.verifyConsistency("files", m, priorRoot, n, root, nodes, digest);
      checked++;
    }
  }
  console.log(`consistency exhaustive: ${checked} (m, n) pairs OK`);
}

console.log(
  `snapshot tree: ${paths} paths, ${v.inclusion_cases.length} inclusion, ${v.append_cases.length} append and ${v.consistency_cases.length} consistency cases OK`,
);
