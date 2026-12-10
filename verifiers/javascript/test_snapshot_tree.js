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

console.log(
  `snapshot tree: ${paths} paths, ${v.inclusion_cases.length} inclusion and ${v.append_cases.length} append cases OK`,
);
