// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const CLAIM_HEX = [
  "4f4c5943414e3032",
  "000000000000002d",
  "000000000000001f",
  "293b0323fbf994db8e9e206fbe4af7dfba0ad3cbab75b11c309f0a0652c95354",
  "6711dafbab9471037d55b746ffc7c810af1d5d9f384972498431044f166ddfed",
  "01000000000000000724fedf608434f53e81dec2e449171dbe2cd93fffc2d0dde82ae4c89f065d85",
].join("");

function u64be(bytes) {
  return bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);
}

function decodeClaim(bytes) {
  assert.strictEqual(bytes.length, 128, "OLYCAN02 claim width");
  assert.strictEqual(bytes.subarray(0, 8).toString("ascii"), "OLYCAN02", "claim magic");
  const sourceLen = u64be(bytes.subarray(8, 16));
  const canonicalLen = u64be(bytes.subarray(16, 24));
  assert(sourceLen > 0n && sourceLen <= 1024n * 1024n, "bounded non-empty source");
  assert(canonicalLen > 0n && canonicalLen <= 1024n * 1024n, "bounded canonical output");
  assert.strictEqual(bytes[88], 1, "one-section receipt recipe");
  assert(
    bytes.subarray(89, 96).every((byte) => byte === 0),
    "reserved bytes are zero",
  );
  return {
    sourceLen,
    canonicalLen,
    sourceCommitment: bytes.subarray(24, 56),
    canonicalDigest: bytes.subarray(56, 88),
    contentHash: bytes.subarray(96, 128),
  };
}

async function main() {
  const fixture = JSON.parse(
    fs.readFileSync(
      path.join(
        __dirname,
        "..",
        "..",
        "proofs",
        "zkvm",
        "canonicalization",
        "receipt-fixture.json",
      ),
      "utf8",
    ),
  );
  assert.strictEqual(fixture.format, "olympus-canonicalization-receipt-fixture");
  assert.strictEqual(fixture.version, 1);
  assert.strictEqual(
    fixture.image_id,
    "2a3aeef5974ccf1e090db01f78cd86dbf4b4804e201fe6b5dc4a6bd42101b510",
  );
  assert.strictEqual(fixture.journal_hex, CLAIM_HEX);

  const claim = decodeClaim(Buffer.from(fixture.journal_hex, "hex"));
  assert.strictEqual(claim.sourceLen, 45n);
  assert.strictEqual(claim.canonicalLen, 31n);
  assert.strictEqual(
    claim.sourceCommitment.toString("hex"),
    "293b0323fbf994db8e9e206fbe4af7dfba0ad3cbab75b11c309f0a0652c95354",
  );
  assert.strictEqual(
    claim.contentHash.toString("hex"),
    "0724fedf608434f53e81dec2e449171dbe2cd93fffc2d0dde82ae4c89f065d85",
  );

  assert.strictEqual(
    claim.canonicalDigest.toString("hex"),
    "6711dafbab9471037d55b746ffc7c810af1d5d9f384972498431044f166ddfed",
  );

  const malformed = Buffer.from(CLAIM_HEX, "hex");
  malformed[95] = 1;
  assert.throws(() => decodeClaim(malformed), /reserved bytes/);

  console.log("PASS  OLYCAN02 journal decode cross-language vector");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
