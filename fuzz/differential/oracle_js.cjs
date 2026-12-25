// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
"use strict";

/**
 * JavaScript side of the canonical-JSON differential harness: `canonicalJsonEncodeBytes`
 * behind the front end `test_canonical_json.js` uses (fatal `TextDecoder`, `JSON.parse`).
 * Needs `npm ci` in `verifiers/javascript`. Protocol: a hex input per stdin line,
 * answered `ok <hex>` or `err <reason>` (the encoder's message, or the error class).
 */

const path = require("path");
const readline = require("readline");

const { canonicalJsonEncodeBytes } = require(
  path.join(__dirname, "..", "..", "verifiers", "javascript", "verifier.js"),
);

function reason(err) {
  const msg = String((err && err.message) || err);
  // "canonicalJsonEncode: unsafe integer not allowed: 1e+21" -> "unsafe integer not allowed"
  const m = /^canonicalJsonEncode: ([^:]+)/.exec(msg);
  if (m) return m[1].replace(/ at index \d+$/, "").replace(/\s+/g, "-");
  return (err && err.name) || "Error";
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const out = [];
const flush = () => {
  if (out.length) process.stdout.write(out.splice(0).join("\n") + "\n");
};
rl.on("line", (line) => {
  const hex = line.trim();
  if (!/^(?:[0-9a-f]{2})*$/i.test(hex)) {
    out.push("bad-hex");
    return;
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(hex, "hex"));
    const bytes = canonicalJsonEncodeBytes(JSON.parse(text));
    out.push("ok " + Buffer.from(bytes).toString("hex"));
  } catch (err) {
    out.push("err " + reason(err));
  }
  // The driver keeps this process open and waits for each batch's answers.
  setImmediate(flush);
});
rl.on("close", flush);
