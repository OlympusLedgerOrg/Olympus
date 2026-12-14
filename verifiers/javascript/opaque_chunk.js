// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// ADR-0048 step 4: the BLAKE3 commitment over an opaque file's 16 chunks, an
// independent port of `olympus_crypto::opaque_chunk`. Ingest stores the root
// as `original_root` when it cannot segment a file.
//
//   size    = ceil(len / 16)
//   bytes_i = file[min(i*size, len) .. min((i+1)*size, len)]
//   chunk_i = BLAKE3("OLY:CHUNK:LEAF:V1" || u32be(i) || lp(bytes_i))
//   root    = BLAKE3("OLY:CHUNK:ROOT:V1" || u64be(len) || u32be(16) || chunk_0..chunk_15)
"use strict";

const { blake3 } = require("@noble/hashes/blake3.js");

const OPAQUE_CHUNK_COUNT = 16;
const utf8 = (s) => new TextEncoder().encode(s);
const LEAF_DOMAIN = utf8("OLY:CHUNK:LEAF:V1");
const ROOT_DOMAIN = utf8("OLY:CHUNK:ROOT:V1");

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u32be(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function u64be(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function chunkRange(len, index) {
  const size = Math.ceil(len / OPAQUE_CHUNK_COUNT);
  const start = Math.min(index * size, len);
  return [start, Math.min(start + size, len)];
}

function chunkHash(index, bytes) {
  return blake3(concat(LEAF_DOMAIN, u32be(index), u32be(bytes.length), bytes));
}

function chunkRoot(len, chunks) {
  if (chunks.length !== OPAQUE_CHUNK_COUNT) {
    throw new RangeError(`expected ${OPAQUE_CHUNK_COUNT} chunk digests, got ${chunks.length}`);
  }
  return blake3(concat(ROOT_DOMAIN, u64be(len), u32be(OPAQUE_CHUNK_COUNT), ...chunks));
}

function opaqueChunkTree(file) {
  if (!(file instanceof Uint8Array) || file.length === 0) {
    throw new RangeError("an empty file has no chunk commitment");
  }
  const chunks = [];
  for (let i = 0; i < OPAQUE_CHUNK_COUNT; i++) {
    const [start, end] = chunkRange(file.length, i);
    chunks.push(chunkHash(i, file.subarray(start, end)));
  }
  return { chunks, root: chunkRoot(file.length, chunks) };
}

module.exports = {
  OPAQUE_CHUNK_COUNT,
  chunkRange,
  chunkHash,
  chunkRoot,
  opaqueChunkTree,
};
