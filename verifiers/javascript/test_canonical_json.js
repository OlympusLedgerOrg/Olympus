/**
 * Cross-language canonical JSON conformance tests for the JavaScript verifier.
 *
 * Validates that ``canonicalJsonEncode()`` + ``computeBlake3()`` produce
 * byte-for-byte identical output to the Python reference encoder for every
 * positive vector in ``verifiers/test_vectors/canonicalizer_vectors.tsv``.
 *
 * The TSV columns are:
 *   group_id \t input_hex \t canonical_hex \t hash_hex
 *
 * For each row we:
 *  1. Decode ``input_hex`` to bytes, parse as UTF-8 JSON.
 *  2. Run through ``canonicalJsonEncode()`` to reproduce the canonical form.
 *  3. Assert the UTF-8 bytes of the result match ``canonical_hex`` exactly
 *     (encoding round-trip parity with Python).
 *  4. Assert that BLAKE3(canonical_bytes) matches ``hash_hex`` (hash parity).
 *
 * KNOWN BEHAVIORAL DIFFERENCE — float rejection:
 *   Python ``canonical_json_encode()`` rejects native Python ``float`` objects
 *   (callers must use ``decimal.Decimal`` instead).  JavaScript has no
 *   ``Decimal`` type, so ``canonicalJsonEncode()`` accepts finite JS numbers.
 *   ``NaN`` and ``±Infinity`` are rejected in both implementations.
 *   All TSV positive vectors were generated using ``Decimal`` inputs in Python.
 *   Exactly 32 of the 780 vectors carry the unsafe integer ``1e20``
 *   (100000000000000000000), which the exact-decimal Rust/Python encoders keep
 *   but a JS double cannot represent distinctly; since audit M7 this encoder
 *   rejects those vectors with an unsafe-integer error instead of colliding
 *   them, and the round-trip test pins that count.  The explicit rejection
 *   tests below document the boundary.
 */

"use strict";

const fs = require("fs");
const path = require("path");
const {
  canonicalJsonEncode,
  canonicalJsonEncodeBytes,
  computeBlake3,
  toHex,
} = require("./verifier");

// Minimum number of vectors expected in the TSV file.
// Fail fast if the file is truncated or regenerated with fewer entries.
const MIN_EXPECTED_VECTORS = 500;

// Vectors carrying the unsafe integer 1e20, which canonicalJsonEncode must
// reject by name (audit M7) rather than reproduce. Pinned exactly: a change
// in this count means the vector set or the encoder's number domain moved
// and needs review, not a silent re-baseline.
const EXPECTED_UNSAFE_INTEGER_VECTORS = 32;

const VECTORS_PATH = path.join(__dirname, "..", "test_vectors", "canonicalizer_vectors.tsv");

function assert(condition, message) {
  if (!condition) {
    throw new Error("Assertion failed: " + message);
  }
}

// Negative tests assert the rejection reason, not just that something threw.
function assertThrows(fn, pattern, label) {
  let err;
  try {
    fn();
  } catch (e) {
    err = e;
  }
  assert(err !== undefined, `${label}: expected a throw matching ${pattern}, got no throw`);
  assert(
    pattern.test(err.message),
    `${label}: expected error matching ${pattern}, got: ${err.message}`,
  );
}

// ---------------------------------------------------------------------------
// Load TSV vectors
// ---------------------------------------------------------------------------

function loadTsvVectors(filePath) {
  const lines = fs.readFileSync(filePath, "utf8").split("\n");
  const vectors = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const parts = trimmed.split("\t");
    if (parts.length !== 4) {
      throw new Error(`Malformed TSV vector (expected 4 fields, got ${parts.length}): ${trimmed}`);
    }
    vectors.push({
      groupId: parts[0],
      inputHex: parts[1],
      canonicalHex: parts[2],
      hashHex: parts[3],
    });
  }
  return vectors;
}

// ---------------------------------------------------------------------------
// Round-trip conformance: input_hex → parse JSON → canonicalJsonEncode → canonical_hex
// ---------------------------------------------------------------------------

function testCanonicalJsonRoundTrip() {
  console.log("Testing canonical JSON round-trip against TSV vectors...");

  if (!fs.existsSync(VECTORS_PATH)) {
    console.log("  (skipped: canonicalizer_vectors.tsv not found)");
    return;
  }

  const vectors = loadTsvVectors(VECTORS_PATH);
  assert(vectors.length >= MIN_EXPECTED_VECTORS, `Too few vectors: ${vectors.length}`);

  let passed = 0;
  let parseSkipped = 0;
  let encoderSkipped = 0;
  let unsafeIntegerRejected = 0;
  const failures = [];

  for (const vec of vectors) {
    const inputBytes = Buffer.from(vec.inputHex, "hex");
    const expectedCanonicalBytes = Buffer.from(vec.canonicalHex, "hex");
    const expectedHashHex = vec.hashHex;

    // Parse the input JSON
    let obj;
    try {
      // Use fatal UTF-8 decoder to reject malformed byte sequences instead of
      // silently replacing them with U+FFFD.
      const inputUtf8 = new TextDecoder("utf-8", { fatal: true }).decode(inputBytes);
      obj = JSON.parse(inputUtf8);
    } catch (_) {
      // Malformed UTF-8 or invalid JSON — skip (same policy as Python test)
      parseSkipped++;
      continue;
    }

    // Encode via JS canonical encoder. Audit M-1: a vector that PARSES as JSON
    // but the encoder cannot reproduce is a real cross-language divergence, not
    // a benign skip — record it as a failure so the gap can never hide behind a
    // green suite (it previously incremented a silent `skipped` counter).
    // The one named exception is audit M7: vectors carrying the unsafe
    // integer 1e20 must reject with the unsafe-integer reason (the exact
    // canonical form pins the value), and their count is pinned below.
    let encoded;
    try {
      encoded = canonicalJsonEncodeBytes(obj);
    } catch (e) {
      if (
        /unsafe integer not allowed/.test(e.message) &&
        expectedCanonicalBytes.toString("utf8").includes("100000000000000000000")
      ) {
        unsafeIntegerRejected++;
        continue;
      }
      encoderSkipped++;
      failures.push(
        `Vector ${vec.groupId}: encoder rejected a parseable vector (cross-language ` +
          `divergence — see canonicalJsonEncode M-1 note): ${e.message}`,
      );
      continue;
    }

    // 1. Encoding must match the golden canonical bytes
    if (!Buffer.from(encoded).equals(expectedCanonicalBytes)) {
      failures.push(
        `Vector ${vec.groupId}: encoding mismatch\n` +
          `  expected: ${vec.canonicalHex}\n` +
          `  got:      ${toHex(encoded)}`,
      );
      continue;
    }

    // 2. BLAKE3(canonical bytes) must match hash_hex
    const gotHash = toHex(computeBlake3(encoded));
    if (gotHash !== expectedHashHex) {
      failures.push(
        `Vector ${vec.groupId}: hash mismatch\n` +
          `  expected: ${expectedHashHex}\n` +
          `  got:      ${gotHash}`,
      );
      continue;
    }

    passed++;
  }

  if (failures.length > 0) {
    const preview = failures.slice(0, 10).join("\n");
    throw new Error(`${failures.length} vector(s) failed:\n${preview}`);
  }

  // Audit M-1: every vector that parses must be reproduced exactly. Only
  // genuinely unparseable inputs may be skipped — plus the pinned M7
  // unsafe-integer vectors, which must reject with that exact reason.
  assert(
    encoderSkipped === 0,
    `${encoderSkipped} parseable vector(s) were rejected by the encoder (cross-language gap)`,
  );
  assert(
    unsafeIntegerRejected === EXPECTED_UNSAFE_INTEGER_VECTORS,
    `expected exactly ${EXPECTED_UNSAFE_INTEGER_VECTORS} unsafe-integer vector rejections, ` +
      `got ${unsafeIntegerRejected}`,
  );

  console.log(
    `  ✓ canonical JSON round-trip: ${passed} passed, ${parseSkipped} skipped (unparseable), ` +
      `${unsafeIntegerRejected} rejected (unsafe integer, audit M7)`,
  );
}

// ---------------------------------------------------------------------------
// Spot-check a handful of known values for quick sanity
// ---------------------------------------------------------------------------

function testKnownValues() {
  console.log("Testing canonical JSON known values...");

  assert(canonicalJsonEncode(null) === "null", "null");
  assert(canonicalJsonEncode(true) === "true", "true");
  assert(canonicalJsonEncode(false) === "false", "false");
  assert(canonicalJsonEncode(0) === "0", "zero");
  assert(canonicalJsonEncode(42) === "42", "42");
  assert(canonicalJsonEncode(-7) === "-7", "-7");
  assert(canonicalJsonEncode("hello") === '"hello"', "ascii string");
  assert(canonicalJsonEncode([]) === "[]", "empty array");
  assert(canonicalJsonEncode({}) === "{}", "empty object");

  // Key sort order must be by UTF-16 code units (default JS sort)
  assert(canonicalJsonEncode({ z: 1, a: 2, m: 3 }) === '{"a":2,"m":3,"z":1}', "key sort order");

  // Non-ASCII string: raw UTF-8, not \\uXXXX
  assert(canonicalJsonEncode("café") === '"café"', "non-ASCII raw UTF-8");

  // NFC normalization: e + combining acute → precomposed é (U+00E9)
  const decomposed = "e\u0301"; // NFD form
  const result = canonicalJsonEncode(decomposed);
  assert(result === '"é"', `NFC normalization: got ${result}`);

  // Emoji: raw UTF-8 (not surrogate-pair \\uXXXX escapes)
  assert(canonicalJsonEncode("\u{1F600}") === '"\u{1F600}"', "emoji raw UTF-8");

  // UTF-16 surrogate-pair key ordering: BMP private-use (U+E000) sorts
  // after emoji (U+1F600) because U+1F600 decomposes to two UTF-16 code
  // units (D83D DE00) which are both less than E000.
  const emojiKeyObj = { "\uE000": 1, "\u{1F600}": 2 };
  assert(
    canonicalJsonEncode(emojiKeyObj) === '{"\u{1F600}":2,"\uE000":1}',
    "UTF-16 surrogate-pair key ordering",
  );

  console.log("  ✓ known values");
}

// ---------------------------------------------------------------------------
// Float rejection behaviour
//
// KNOWN BEHAVIORAL DIFFERENCE from the Python encoder:
//   - Python: native float objects (e.g. 3.14, float('nan')) are rejected
//             with ValueError; callers must use decimal.Decimal.
//   - JavaScript: finite JS numbers are accepted; NaN and ±Infinity are
//                 rejected with an Error.
// This difference does not affect the TSV golden vectors because all numeric
// values in those vectors were produced from Decimal inputs in Python.
// ---------------------------------------------------------------------------

function testFloatRejection() {
  console.log("Testing NaN / Infinity rejection (float rejection documentation)...");

  assertThrows(
    () => canonicalJsonEncode(NaN),
    /non-finite number not allowed: NaN/,
    "NaN rejected",
  );
  assertThrows(
    () => canonicalJsonEncode(Infinity),
    /non-finite number not allowed: Infinity/,
    "Infinity rejected",
  );
  assertThrows(
    () => canonicalJsonEncode(-Infinity),
    /non-finite number not allowed: -Infinity/,
    "-Infinity rejected",
  );

  // Finite floats ARE accepted in JS (unlike Python which requires Decimal).
  // The result matches JSON.stringify behaviour for those values.
  assert(canonicalJsonEncode(3.14) === "3.14", "finite float accepted in JS");
  // -0 encodes as 0, matching the Rust exact-decimal encoder.
  assert(canonicalJsonEncode(-0) === "0", "-0 encodes as 0");

  console.log("  ✓ NaN / Infinity rejected; finite floats accepted (documented Python difference)");
}

// ---------------------------------------------------------------------------
// Strictness (audit M7): values with no faithful JSON form must reject with a
// named reason instead of silently colliding with a different document.
// ---------------------------------------------------------------------------

function testStrictRejection() {
  console.log("Testing strict rejection of non-JSON-shaped values (audit M7)...");

  // Unsafe integers: 9007199254740992 and the literal 9007199254740993 are
  // the same double, so neither may encode. Safe-integer bounds are the
  // positive control.
  assert(
    canonicalJsonEncode(Number.MAX_SAFE_INTEGER) === "9007199254740991",
    "MAX_SAFE_INTEGER encodes",
  );
  assert(
    canonicalJsonEncode(Number.MIN_SAFE_INTEGER) === "-9007199254740991",
    "MIN_SAFE_INTEGER encodes",
  );
  assertThrows(
    () => canonicalJsonEncode(9007199254740992),
    /unsafe integer not allowed: 9007199254740992/,
    "unsafe integer rejected",
  );
  assertThrows(
    () => canonicalJsonEncode(-9007199254740992),
    /unsafe integer not allowed: -9007199254740992/,
    "negative unsafe integer rejected",
  );
  assertThrows(
    () => canonicalJsonEncode(1e20),
    /unsafe integer not allowed/,
    "1e20 rejected as unsafe integer",
  );
  assertThrows(
    () => canonicalJsonEncode({ nested: [9007199254740992] }),
    /unsafe integer not allowed/,
    "nested unsafe integer rejected",
  );

  // Non-plain objects previously encoded as "{}" (or as their own enumerable
  // properties), colliding with plain documents.
  class Widget {
    constructor() {
      this.a = 1;
    }
  }
  const nonPlain = [
    ["Date", new Date(0), /non-plain object not allowed: Date/],
    ["Map", new Map([["a", 1]]), /non-plain object not allowed: Map/],
    ["Set", new Set([1]), /non-plain object not allowed: Set/],
    ["RegExp", /x/, /non-plain object not allowed: RegExp/],
    ["Promise", Promise.resolve(1), /non-plain object not allowed: Promise/],
    ["Error", new Error("x"), /non-plain object not allowed: Error/],
    ["boxed Number", new Number(1), /non-plain object not allowed: Number/],
    ["boxed String", new String("x"), /non-plain object not allowed: String/],
    ["boxed Boolean", new Boolean(true), /non-plain object not allowed: Boolean/],
    ["Uint8Array", new Uint8Array([1]), /non-plain object not allowed: Uint8Array/],
    ["class instance", new Widget(), /non-plain object not allowed/],
    ["nested Date", { when: new Date(0) }, /non-plain object not allowed: Date/],
  ];
  for (const [label, value, pattern] of nonPlain) {
    assertThrows(() => canonicalJsonEncode(value), pattern, `${label} rejected`);
  }
  class WidgetList extends Array {}
  assertThrows(
    () => canonicalJsonEncode(new WidgetList(1, 2)),
    /non-plain array not allowed/,
    "Array subclass rejected",
  );

  // Positive controls: plain and null-prototype objects encode identically,
  // including unicode and emoji keys.
  assert(canonicalJsonEncode({ a: 1 }) === '{"a":1}', "plain object encodes");
  const nullProto = Object.create(null);
  nullProto.a = 1;
  assert(canonicalJsonEncode(nullProto) === '{"a":1}', "null-prototype object encodes");
  assert(
    canonicalJsonEncode({ café: 1, "\u{1F600}": 2 }) === '{"café":1,"\u{1F600}":2}',
    "unicode and emoji keys encode",
  );

  // Lone surrogates in keys and values, including a trailing lone high
  // surrogate (the bounds case charCodeAt/NaN comparisons used to miss).
  assertThrows(
    () => canonicalJsonEncode({ ["\ud800"]: 1 }),
    /lone high surrogate in object key at index 0/,
    "lone high surrogate key rejected",
  );
  assertThrows(
    () => canonicalJsonEncode({ ["\udc00"]: 1 }),
    /lone low surrogate in object key at index 0/,
    "lone low surrogate key rejected",
  );
  assertThrows(
    () => canonicalJsonEncode({ ["x\ud800"]: 1 }),
    /lone high surrogate in object key at index 1/,
    "trailing lone high surrogate key rejected",
  );
  assertThrows(
    () => canonicalJsonEncode("x\ud800"),
    /lone high surrogate in string at index 1/,
    "trailing lone high surrogate value rejected",
  );
  assertThrows(
    () => canonicalJsonEncode("x\ud800y"),
    /lone high surrogate in string at index 1/,
    "mid-string lone high surrogate rejected",
  );
  assertThrows(
    () => canonicalJsonEncode("x\udc00y"),
    /lone low surrogate in string at index 1/,
    "lone low surrogate value rejected",
  );

  // Properties the canonical form cannot represent must not be dropped.
  const symbolKeyed = { a: 1 };
  symbolKeyed[Symbol("s")] = 2;
  assertThrows(
    () => canonicalJsonEncode(symbolKeyed),
    /symbol-keyed properties are not allowed/,
    "symbol-keyed property rejected",
  );
  const nonEnumerable = { a: 1 };
  Object.defineProperty(nonEnumerable, "b", { value: 2, enumerable: false });
  assertThrows(
    () => canonicalJsonEncode(nonEnumerable),
    /non-enumerable property is not allowed: "b"/,
    "non-enumerable property rejected",
  );
  const arrayExtra = [1, 2];
  arrayExtra.extra = 3;
  assertThrows(
    () => canonicalJsonEncode(arrayExtra),
    /extra array property is not allowed: "extra"/,
    "extra array property rejected",
  );
  const arraySymbol = [1];
  arraySymbol[Symbol("s")] = 2;
  assertThrows(
    () => canonicalJsonEncode(arraySymbol),
    /symbol-keyed properties are not allowed/,
    "symbol-keyed array property rejected",
  );
  const arrayNonEnumerable = [1];
  Object.defineProperty(arrayNonEnumerable, "0", { value: 1, enumerable: false });
  assertThrows(
    () => canonicalJsonEncode(arrayNonEnumerable),
    /non-enumerable property is not allowed: "0"/,
    "non-enumerable array element rejected",
  );

  // Sparse arrays previously emitted invalid JSON ("[1,,3]") or collided
  // with "[]".
  assertThrows(
    () => canonicalJsonEncode([1, , 3]),
    /sparse array hole at index 1/,
    "sparse array hole rejected",
  );
  assertThrows(
    () => canonicalJsonEncode([,]),
    /sparse array hole at index 0/,
    "single-hole array rejected",
  );
  assert(canonicalJsonEncode([1, 2, 3]) === "[1,2,3]", "dense array encodes");

  // Unsupported primitive types keep rejecting by name.
  assertThrows(
    () => canonicalJsonEncode(undefined),
    /unsupported type: undefined/,
    "undefined rejected",
  );
  assertThrows(() => canonicalJsonEncode(1n), /unsupported type: bigint/, "bigint rejected");
  assertThrows(
    () => canonicalJsonEncode(Symbol("s")),
    /unsupported type: symbol/,
    "symbol value rejected",
  );
  assertThrows(
    () => canonicalJsonEncode(() => 1),
    /unsupported type: function/,
    "function rejected",
  );

  console.log("  ✓ strict rejection (audit M7)");
}

// ---------------------------------------------------------------------------
// Unicode version
// ---------------------------------------------------------------------------

/**
 * The Rust encoder pins Unicode 17, this one uses the runtime's version. Each
 * `nfc` is what the Rust encoder emits, so both strings match only on a
 * Unicode 17 runtime. On any other one a mismatch is the documented limit (see
 * `canonicalJsonEncode`), and finding none means these strings stopped telling
 * the versions apart.
 */
function testUnicodeVersion() {
  const version = process.versions.unicode;
  const pinned = Number.parseInt(version, 10) === 17;
  const differing = [
    ["a\u1add\u0301", "\u00e1\u1add", "U+1ADD, a combining mark from Unicode 17 on"],
    ["a\u05c8\u0301", "a\u05c8\u0301", "U+05C8, unassigned until Unicode 18"],
  ].filter(([text, nfc]) => canonicalJsonEncode(text) !== JSON.stringify(nfc));
  if ((differing.length === 0) !== pinned) {
    const labels = differing.map(([, , label]) => label).join("; ") || "none";
    throw new Error(`Unicode ${version} runtime, strings that differ from Rust: ${labels}`);
  }
  console.log(
    pinned
      ? "  ✓ runtime normalizes with the pinned Unicode version"
      : `  ✓ Unicode ${version} runtime differs from the pinned 17, as documented`,
  );
}

// ---------------------------------------------------------------------------
// Run all tests
// ---------------------------------------------------------------------------

function run() {
  console.log("Running canonical JSON cross-language conformance tests\n");
  testKnownValues();
  testFloatRejection();
  testStrictRejection();
  testCanonicalJsonRoundTrip();
  testUnicodeVersion();
  console.log("\n✓ All canonical JSON conformance tests passed!");
}

run();
