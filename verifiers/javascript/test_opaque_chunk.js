// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// The JavaScript opaque-chunk port must reproduce every chunk range, chunk
// digest and root in the shared ADR-0048 step 4 vectors.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const oc = require("./opaque_chunk.js");

const v = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../test_vectors/opaque_chunk_vectors.json"), "utf8"),
);
const hx = (u) => Buffer.from(u).toString("hex");

assert.strictEqual(v.chunk_count, oc.OPAQUE_CHUNK_COUNT);
assert.ok(v.cases.length > 0);
for (const c of v.cases) {
  const file = Uint8Array.from(Buffer.from(c.file_hex, "hex"));
  assert.strictEqual(file.length, c.len, c.note);
  const ranges = [];
  for (let i = 0; i < oc.OPAQUE_CHUNK_COUNT; i++) {
    ranges.push(oc.chunkRange(file.length, i).join(".."));
  }
  assert.strictEqual(ranges.join(" "), c.chunk_ranges, c.note);
  const tree = oc.opaqueChunkTree(file);
  assert.deepStrictEqual(tree.chunks.map(hx), c.chunks, c.note);
  assert.strictEqual(hx(tree.root), c.root, c.note);
}
assert.throws(() => oc.opaqueChunkTree(new Uint8Array(0)), RangeError);

console.log(`opaque chunk vectors: ${v.cases.length} cases ok`);
