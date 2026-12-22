/**
 * Conformance tests for the Olympus JavaScript verifier.
 *
 * Validates that this implementation produces outputs matching the committed
 * test vectors in verifiers/test_vectors/vectors.json (generated from the
 * canonical Rust implementation).
 */

const path = require("path");
const fs = require("fs");
const {
  computeBlake3,
  toHex,
  fromHex,
  merkleLeafHash,
  merkleParentHash,
  computeMerkleRoot,
  verifyMerkleProof,
  computeLedgerEntryHash,
  SMT_EMPTY_LEAF_HEX,
  getSmtEmptyLeaf,
  smtLeafHash,
  verifySmtInclusion,
  verifySmtNonInclusion,
  verifySmtInclusionAgainstShardRoot,
  verifySmtNonInclusionAgainstShardRoot,
  canonicalJsonEncodeBytes,
} = require("./verifier");

const VECTORS_PATH = path.join(__dirname, "..", "test_vectors", "vectors.json");
const CANONICALIZER_VECTORS_PATH = path.join(
  __dirname,
  "..",
  "test_vectors",
  "canonicalizer_vectors.tsv",
);

function assert(condition, message) {
  if (!condition) {
    throw new Error("Assertion failed: " + message);
  }
}

function loadVectors() {
  return JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));
}

function loadCanonicalizerVectors() {
  return fs
    .readFileSync(CANONICALIZER_VECTORS_PATH, "utf8")
    .split("\n")
    .map((line) => line.replace(/\r$/, "")) // handle CRLF line endings (Windows / git autocrlf)
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const [groupId, inputHex, canonicalHex, hash] = line.split("\t");
      return {
        groupId,
        inputHex,
        canonicalBytes: Buffer.from(canonicalHex, "hex"),
        hash,
      };
    });
}

function testBlake3Raw(vectors) {
  console.log("Testing conformance: blake3_raw...");
  for (const vec of vectors.blake3_raw) {
    const data = new TextEncoder().encode(vec.input_utf8);
    const got = toHex(computeBlake3(data));
    assert(
      got === vec.hash,
      `blake3_raw(${JSON.stringify(vec.input_utf8)}): got ${got}, want ${vec.hash}`,
    );
  }
  console.log(`  ✓ blake3_raw: ${vectors.blake3_raw.length} vectors`);
}

/**
 * Cross-library agreement test: verify that blake3-wasm (the browser WASM
 * library) and @noble/hashes/blake3 (used by the Node verifier) produce
 * byte-identical digests for every blake3_raw test vector.
 *
 * Rationale: the browser UI commits hashes via blake3-wasm while
 * verifier.js uses @noble/hashes. Without this test, a silent divergence
 * between the two libraries could go unnoticed and cause verification failures
 * for real documents.
 *
 * The test skips gracefully with a loud warning when blake3-wasm is not
 * installed (run `npm install` in verifiers/javascript to enable it).
 */
function testCrossLibraryBlake3(vectors) {
  console.log("Testing cross-library: blake3-wasm vs @noble/hashes/blake3...");
  // First check if blake3-wasm is genuinely not installed via require.resolve
  try {
    require.resolve("blake3-wasm");
  } catch (err) {
    if (err?.code === "MODULE_NOT_FOUND") {
      console.warn(
        "\n  ⚠️  WARNING: blake3-wasm not installed — cross-library BLAKE3 " +
          "agreement test SKIPPED.\n" +
          "  Run `npm install` in verifiers/javascript to enable this test.\n" +
          "  Without this test, blake3-wasm (browser) and @noble/hashes (Node/verifier)\n" +
          "  agreement is UNVERIFIED for your environment.\n",
      );
      return;
    }
    // Resolution failed for other reasons; propagate the error
    throw err;
  }
  // Package is installed, now attempt to load it
  let blake3WasmMod;
  try {
    blake3WasmMod = require("blake3-wasm");
  } catch (err) {
    // Package exists but failed to load (corrupted install, WASM incompatibility, etc.)
    // This is a hard error, not a skip
    throw err;
  }

  // blake3-wasm's default export for Node.js exposes a `hash` function.
  const wasmHash = blake3WasmMod.hash ?? blake3WasmMod.default?.hash;
  if (typeof wasmHash !== "function") {
    throw new Error(
      "blake3-wasm is installed but did not export a `hash` function. " +
        "This indicates an API incompatibility between the installed version and what the test expects. " +
        "Cross-library blake3 agreement is unverified — update blake3-wasm or fix this test.",
    );
  }

  let passed = 0;
  for (const vec of vectors.blake3_raw) {
    const data = new TextEncoder().encode(vec.input_utf8);
    const nobleResult = toHex(computeBlake3(data));
    const wasmResult = toHex(wasmHash(data));
    assert(
      nobleResult === wasmResult,
      `cross-library blake3_raw(${JSON.stringify(vec.input_utf8)}): ` +
        `@noble/hashes=${nobleResult}, blake3-wasm=${wasmResult}`,
    );
    assert(
      nobleResult === vec.hash,
      `cross-library: both libraries agree but differ from golden vector: ` +
        `got ${nobleResult}, want ${vec.hash}`,
    );
    passed++;
  }
  console.log(
    `  ✓ cross-library blake3_raw: ${passed} vectors agree between @noble/hashes and blake3-wasm`,
  );
}

function testMerkleLeafHash(vectors) {
  console.log("Testing conformance: merkle_leaf_hash...");
  for (const vec of vectors.merkle_leaf_hash) {
    const data = new TextEncoder().encode(vec.input_utf8);
    const got = toHex(merkleLeafHash(data));
    assert(
      got === vec.hash,
      `merkle_leaf_hash(${JSON.stringify(vec.input_utf8)}): got ${got}, want ${vec.hash}`,
    );
  }
  console.log(`  ✓ merkle_leaf_hash: ${vectors.merkle_leaf_hash.length} vectors`);
}

function testMerkleParentHash(vectors) {
  console.log("Testing conformance: merkle_parent_hash...");
  for (const vec of vectors.merkle_parent_hash) {
    const left = fromHex(vec.left_hash);
    const right = fromHex(vec.right_hash);
    const got = toHex(merkleParentHash(left, right));
    assert(got === vec.parent_hash, `merkle_parent_hash: got ${got}, want ${vec.parent_hash}`);
  }
  console.log(`  ✓ merkle_parent_hash: ${vectors.merkle_parent_hash.length} vectors`);
}

function testMerkleRoot(vectors) {
  console.log("Testing conformance: merkle_root...");
  for (const vec of vectors.merkle_root) {
    const leaves = vec.leaves_utf8.map((s) => new TextEncoder().encode(s));
    const got = computeMerkleRoot(leaves);
    assert(
      got === vec.root,
      `merkle_root(${JSON.stringify(vec.leaves_utf8)}): got ${got}, want ${vec.root}`,
    );
  }
  console.log(`  ✓ merkle_root: ${vectors.merkle_root.length} vectors`);
}

function testMerkleProof(vectors) {
  console.log("Testing conformance: merkle_proof...");
  for (const vec of vectors.merkle_proof) {
    const proof = {
      leafHash: fromHex(vec.leaf_hash),
      siblings: vec.siblings.map((s) => ({ hash: s.hash, position: s.position })),
      rootHash: vec.root_hash,
    };
    const got = verifyMerkleProof(proof);
    assert(
      got === vec.expected_valid,
      `merkle_proof verify (${vec.description}): got ${got}, want ${vec.expected_valid}`,
    );
  }
  console.log(`  ✓ merkle_proof: ${vectors.merkle_proof.length} vectors`);
}

function testCanonicalizerHash(vectors) {
  console.log("Testing conformance: canonicalizer_hash...");
  assert(vectors.length >= 500, `canonicalizer_hash vector count too small: ${vectors.length}`);
  for (const vec of vectors) {
    const got = toHex(computeBlake3(vec.canonicalBytes));
    assert(got === vec.hash, `canonicalizer_hash(${vec.groupId}): got ${got}, want ${vec.hash}`);
  }
  console.log(`  ✓ canonicalizer_hash: ${vectors.length} vectors`);
}

function testLedgerEntryHash(vectors) {
  console.log("Testing conformance: ledger_entry_hash...");
  for (const vec of vectors.ledger_entry_hash) {
    const payloadBytes = Buffer.from(vec.canonical_payload_hex, "hex");
    const got = toHex(computeLedgerEntryHash(payloadBytes));
    assert(
      got === vec.entry_hash,
      `ledger_entry_hash(${JSON.stringify(vec.description)}): got ${got}, want ${vec.entry_hash}`,
    );
  }
  console.log(`  ✓ ledger_entry_hash: ${vectors.ledger_entry_hash.length} vectors`);
}

function testVerificationBundle(vectors) {
  console.log("Testing conformance: verification_bundle...");
  if (!vectors.verification_bundle) {
    console.log("  (skipped: no verification_bundle vectors)");
    return;
  }
  for (const vec of vectors.verification_bundle) {
    // 1. Verify leaf hashes from canonical events
    for (let i = 0; i < vec.canonical_events.length; i++) {
      const canonical = canonicalJsonBytes(vec.canonical_events[i]);
      const got = toHex(computeBlake3(canonical));
      assert(
        got === vec.leaf_hashes[i],
        `verification_bundle leaf[${i}]: got ${got}, want ${vec.leaf_hashes[i]}`,
      );
    }

    // 2. Verify Merkle root from leaf hashes
    const leaves = vec.leaf_hashes.map((h) => fromHex(h));
    const root = computeMerkleRoot(leaves);
    assert(
      root === vec.merkle_root,
      `verification_bundle merkle_root: got ${root}, want ${vec.merkle_root}`,
    );

    // 3. Verify each Merkle inclusion proof
    for (const mp of vec.merkle_proofs) {
      // Validate leaf_index bounds
      assert(
        Number.isInteger(mp.leaf_index) &&
          mp.leaf_index >= 0 &&
          mp.leaf_index < vec.leaf_hashes.length,
        `verification_bundle proof leaf_index ${mp.leaf_index} out of bounds (0..${vec.leaf_hashes.length})`,
      );
      // Proofs carry the domain-separated Merkle leaf node, while leaf_hashes
      // contains the raw event hashes passed to computeMerkleRoot.
      const expectedProofLeafHash = toHex(merkleLeafHash(fromHex(vec.leaf_hashes[mp.leaf_index])));
      assert(
        mp.leaf_hash === expectedProofLeafHash,
        `verification_bundle proof[${mp.leaf_index}]: leaf_hash mismatch\n` +
          `  expected: ${expectedProofLeafHash}\n` +
          `  got:      ${mp.leaf_hash}`,
      );
      // Assert the proof root equals the vector's merkle_root
      assert(
        mp.root_hash === vec.merkle_root,
        `verification_bundle proof[${mp.leaf_index}]: root_hash mismatch\n` +
          `  expected: ${vec.merkle_root}\n` +
          `  got:      ${mp.root_hash}`,
      );
      const siblings = mp.siblings.map((s) => {
        if (Array.isArray(s)) return { hash: s[0], position: s[1] };
        return s;
      });
      const valid = verifyMerkleProof({
        leafHash: fromHex(mp.leaf_hash),
        siblings: siblings,
        rootHash: mp.root_hash,
      });
      assert(valid, `verification_bundle proof[${mp.leaf_index}] failed`);
    }
  }
  console.log(`  ✓ verification_bundle: ${vectors.verification_bundle.length} vectors`);
}

/**
 * Produce canonical JSON bytes from an object using the shared verifier
 * canonical JSON implementation (JCS/RFC 8785 with NFC normalization).
 * Reuses canonicalJsonEncodeBytes from verifier.js to ensure consistent
 * encoding, especially for decomposed Unicode.
 */
function canonicalJsonBytes(obj) {
  return canonicalJsonEncodeBytes(obj);
}

function runConformanceTests() {
  console.log("Running JavaScript conformance tests against vectors.json\n");
  const vectors = loadVectors();
  const canonicalizerVectors = loadCanonicalizerVectors();
  testBlake3Raw(vectors);
  testCrossLibraryBlake3(vectors);
  testMerkleLeafHash(vectors);
  testMerkleParentHash(vectors);
  testMerkleRoot(vectors);
  testMerkleProof(vectors);
  testCanonicalizerHash(canonicalizerVectors);
  testLedgerEntryHash(vectors);
  testVerificationBundle(vectors);
  runSmtTests(vectors);
  console.log("\n✓ All JavaScript conformance tests passed!");
}

// ---------------------------------------------------------------------------
// SMT (SSMF) cross-language verifier conformance — ADR-0003
// Mirrors the Rust conformance tests against ssmf_existence_proof and
// ssmf_nonexistence_proof entries in vectors.json. Includes the same six
// negative cases.
// ---------------------------------------------------------------------------

function buildInclusionProof(vec) {
  return {
    key: fromHex(vec.key),
    valueHash: fromHex(vec.value_hash),
    shardId: vec.shard_id,
    parserId: vec.parser_id,
    canonicalParserVersion: vec.canonical_parser_version,
    modelHash: vec.model_hash,
    siblings: vec.siblings.map((s) => fromHex(s)),
    rootHash: fromHex(vec.root_hash),
  };
}

function buildNonInclusionProof(vec) {
  return {
    key: fromHex(vec.key),
    siblings: vec.siblings.map((s) => fromHex(s)),
    rootHash: fromHex(vec.root_hash),
  };
}

function testSmtEmptyLeafConstant() {
  console.log("Testing conformance: smt_empty_leaf...");
  const recomputed = computeBlake3(new TextEncoder().encode("OLY:EMPTY-LEAF:V1"));
  const recomputedHex = toHex(recomputed);
  const constantHex = toHex(getSmtEmptyLeaf());
  const expected = "0c51a9c6fd8dd8847ba1053a17f62943c59052f4e311ab4e93867c4280579f29";
  assert(
    constantHex === expected,
    `SMT_EMPTY_LEAF constant has drifted: got ${constantHex}, want ${expected}`,
  );
  assert(
    recomputedHex === expected,
    `BLAKE3(OLY:EMPTY-LEAF:V1) != ${expected}: got ${recomputedHex}`,
  );
  assert(
    SMT_EMPTY_LEAF_HEX === expected,
    `SMT_EMPTY_LEAF_HEX has drifted: got ${SMT_EMPTY_LEAF_HEX}, want ${expected}`,
  );
  console.log("  ✓ smt_empty_leaf: hardcoded constant matches BLAKE3(OLY:EMPTY-LEAF:V1)");
}

function testSmtExistenceProof(vectors) {
  console.log("Testing conformance: ssmf_existence_proof...");
  const cases = vectors.ssmf_existence_proof || [];
  assert(cases.length > 0, "no ssmf_existence_proof vectors found");
  for (const vec of cases) {
    const proof = buildInclusionProof(vec);
    const got = verifySmtInclusion(proof, vec.root_hash);
    assert(
      got === vec.expected_valid,
      `ssmf_existence_proof verify (${vec.description}): got ${got}, want ${vec.expected_valid}`,
    );
  }
  console.log(`  ✓ ssmf_existence_proof: ${cases.length} vectors`);
}

function testSmtNonExistenceProof(vectors) {
  console.log("Testing conformance: ssmf_nonexistence_proof...");
  const cases = vectors.ssmf_nonexistence_proof || [];
  assert(cases.length > 0, "no ssmf_nonexistence_proof vectors found");
  for (const vec of cases) {
    const proof = buildNonInclusionProof(vec);
    const got = verifySmtNonInclusion(proof, fromHex(vec.root_hash));
    assert(
      got === vec.expected_valid,
      `ssmf_nonexistence_proof verify (${vec.description}): got ${got}, want ${vec.expected_valid}`,
    );
  }
  console.log(`  ✓ ssmf_nonexistence_proof: ${cases.length} vectors`);
}

function testSmtNegatives(vectors) {
  console.log("Testing conformance: ssmf negative cases...");
  const baseExist = vectors.ssmf_existence_proof[0];
  const baseNonExist = vectors.ssmf_nonexistence_proof[0];

  // Pinned anchors come from the vector file, not the proof under test.
  const pinnedExist = fromHex(baseExist.root_hash);
  const pinnedNonExist = fromHex(baseNonExist.root_hash);

  // Sanity baselines (positive controls for every negative below)
  assert(
    verifySmtInclusion(buildInclusionProof(baseExist), pinnedExist),
    "baseline inclusion proof must verify against its pinned root",
  );
  assert(
    verifySmtNonInclusion(buildNonInclusionProof(baseNonExist), pinnedNonExist),
    "baseline non-inclusion proof must verify against its pinned root",
  );

  // 1) empty shard_id (ADR-0005)
  {
    const p = buildInclusionProof(baseExist);
    p.shardId = "";
    assert(verifySmtInclusion(p, pinnedExist) === false, "empty shard_id must fail");
  }
  // 2) tampered shard_id (ADR-0005): bound into the leaf prefix
  {
    const p = buildInclusionProof(baseExist);
    p.shardId = `${p.shardId}x`;
    assert(verifySmtInclusion(p, pinnedExist) === false, "tampered shard_id must fail");
  }
  // Text with a lone surrogate has no UTF-8 form. `TextEncoder` would write it
  // as U+FFFD, so it would share a leaf with a different string.
  for (const field of ["shardId", "parserId", "canonicalParserVersion", "modelHash"]) {
    const p = { ...buildInclusionProof(baseExist), [field]: "\ud800" };
    let reason = "accepted";
    try {
      verifySmtInclusion(p, pinnedExist);
    } catch (error) {
      reason = error.message;
    }
    assert(/lone surrogate/.test(reason), `${field}: ${reason}`);
  }
  // 3) empty parser_id
  {
    const p = buildInclusionProof(baseExist);
    p.parserId = "";
    assert(verifySmtInclusion(p, pinnedExist) === false, "empty parser_id must fail");
  }
  // 2) empty canonical_parser_version
  {
    const p = buildInclusionProof(baseExist);
    p.canonicalParserVersion = "";
    assert(
      verifySmtInclusion(p, pinnedExist) === false,
      "empty canonical_parser_version must fail",
    );
  }
  // 3) empty model_hash (ADR-0004)
  {
    const p = buildInclusionProof(baseExist);
    p.modelHash = "";
    assert(verifySmtInclusion(p, pinnedExist) === false, "empty model_hash must fail");
  }
  // 4) tampered model_hash (ADR-0004): bound into the leaf, so the root no longer reconstructs
  {
    const p = buildInclusionProof(baseExist);
    p.modelHash = `${p.modelHash}x`;
    assert(verifySmtInclusion(p, pinnedExist) === false, "tampered model_hash must fail");
  }
  // 5) tampered root
  {
    const p = buildInclusionProof(baseExist);
    p.rootHash = new Uint8Array(p.rootHash);
    p.rootHash[0] ^= 0x01;
    assert(
      verifySmtInclusion(p, pinnedExist) === false,
      "tampered rootHash != pinned expectedRoot must fail",
    );
  }
  // 4) wrong value_hash
  {
    const p = buildInclusionProof(baseExist);
    p.valueHash = new Uint8Array(p.valueHash);
    p.valueHash[31] ^= 0xff;
    assert(verifySmtInclusion(p, pinnedExist) === false, "wrong value_hash must fail");
  }
  // 7) wrong number of siblings (255 instead of 256)
  {
    const p = buildInclusionProof(baseExist);
    p.siblings = p.siblings.slice(0, 255);
    assert(verifySmtInclusion(p, pinnedExist) === false, "255 siblings must fail");
  }
  // 8) corrupted sibling[100]
  {
    const p = buildInclusionProof(baseExist);
    p.siblings[100] = new Uint8Array(p.siblings[100]);
    p.siblings[100][0] ^= 0x01;
    assert(verifySmtInclusion(p, pinnedExist) === false, "corrupted sibling[100] must fail");
  }

  // Parallel tampering for non-inclusion
  {
    const p = buildNonInclusionProof(baseNonExist);
    p.rootHash = new Uint8Array(p.rootHash);
    p.rootHash[0] ^= 0x01;
    assert(
      verifySmtNonInclusion(p, pinnedNonExist) === false,
      "tampered non-inclusion rootHash != pinned expectedRoot must fail",
    );
  }
  {
    const p = buildNonInclusionProof(baseNonExist);
    p.siblings = p.siblings.slice(0, 200);
    assert(verifySmtNonInclusion(p, pinnedNonExist) === false, "wrong sibling count must fail");
  }
  console.log("  ✓ ssmf negatives: 12 cases");
}

// Fold siblings leaf-to-root the way the verifier does, so a test can build
// a fully fabricated, internally consistent proof (attacker-chosen leaf and
// root) and prove it only verifies against its own root — never against a
// pinned one, and never with the anchor missing.
function foldSmtRoot(key, start, siblings) {
  let current = start;
  for (let i = 0; i < 256; i++) {
    const bitPos = 255 - i;
    const bit = (key[bitPos >> 3] >>> (7 - (bitPos & 7))) & 1;
    current =
      bit === 0 ? merkleParentHash(current, siblings[i]) : merkleParentHash(siblings[i], current);
  }
  return current;
}

function testSmtExpectedRootAnchoring(vectors) {
  console.log("Testing conformance: ssmf expected-root anchoring...");
  const baseExist = vectors.ssmf_existence_proof[0];
  const baseNonExist = vectors.ssmf_nonexistence_proof[0];
  const pinnedExist = fromHex(baseExist.root_hash);
  const pinnedNonExist = fromHex(baseNonExist.root_hash);
  let cases = 0;
  const check = (cond, reason) => {
    cases++;
    assert(cond, reason);
  };

  // Positive controls: genuine proofs verify against the pinned root in
  // both accepted forms (32 bytes; 64 hex chars, either case).
  check(
    verifySmtInclusion(buildInclusionProof(baseExist), pinnedExist) === true,
    "control: genuine inclusion proof vs pinned root (bytes) must verify",
  );
  check(
    verifySmtInclusion(buildInclusionProof(baseExist), baseExist.root_hash) === true,
    "control: genuine inclusion proof vs pinned root (lowercase hex) must verify",
  );
  check(
    verifySmtInclusion(buildInclusionProof(baseExist), baseExist.root_hash.toUpperCase()) === true,
    "control: genuine inclusion proof vs pinned root (uppercase hex) must verify",
  );
  check(
    verifySmtNonInclusion(buildNonInclusionProof(baseNonExist), pinnedNonExist) === true,
    "control: genuine non-inclusion proof vs pinned root (bytes) must verify",
  );

  // Fabricated inclusion proof: attacker-chosen value_hash, siblings kept,
  // root recomputed so the proof is internally consistent (self-anchoring).
  const fabricated = buildInclusionProof(baseExist);
  fabricated.valueHash = new Uint8Array(fabricated.valueHash);
  fabricated.valueHash[0] ^= 0xff;
  const fabricatedLeaf = smtLeafHash(
    fabricated.shardId,
    fabricated.key,
    fabricated.valueHash,
    fabricated.parserId,
    fabricated.canonicalParserVersion,
    fabricated.modelHash,
  );
  const attackerRoot = foldSmtRoot(fabricated.key, fabricatedLeaf, fabricated.siblings);
  fabricated.rootHash = attackerRoot;
  check(
    toHex(attackerRoot) !== baseExist.root_hash,
    "fabricated root must differ from the pinned root (test setup)",
  );
  check(
    verifySmtInclusion(fabricated, attackerRoot) === true,
    "control: fabricated inclusion proof is internally consistent vs its own root",
  );
  check(
    verifySmtInclusion(fabricated, pinnedExist) === false,
    "fabricated inclusion proof vs pinned root must fail (no self-anchoring)",
  );
  check(
    verifySmtInclusion(fabricated) === false,
    "fabricated inclusion proof with missing expectedRoot must fail closed",
  );

  // Fabricated non-inclusion proof: attacker-chosen sibling, root
  // recomputed so the proof is internally consistent. (Flipping the key's
  // low bit alone would not fabricate anything here: the deepest sibling
  // is the empty-leaf sentinel, so that fold still reaches the same root.)
  const fabricatedNon = buildNonInclusionProof(baseNonExist);
  fabricatedNon.siblings[0] = new Uint8Array(fabricatedNon.siblings[0]);
  fabricatedNon.siblings[0][0] ^= 0xff;
  const attackerNonRoot = foldSmtRoot(fabricatedNon.key, getSmtEmptyLeaf(), fabricatedNon.siblings);
  fabricatedNon.rootHash = attackerNonRoot;
  check(
    toHex(attackerNonRoot) !== baseNonExist.root_hash,
    "fabricated non-inclusion root must differ from the pinned root (test setup)",
  );
  check(
    verifySmtNonInclusion(fabricatedNon, attackerNonRoot) === true,
    "control: fabricated non-inclusion proof is internally consistent vs its own root",
  );
  check(
    verifySmtNonInclusion(fabricatedNon, pinnedNonExist) === false,
    "fabricated non-inclusion proof vs pinned root must fail (no self-anchoring)",
  );
  check(
    verifySmtNonInclusion(fabricatedNon) === false,
    "fabricated non-inclusion proof with missing expectedRoot must fail closed",
  );

  // Genuine proof, wrong pinned root. (All SMT vectors share one tree
  // root, so the wrong root is the pinned root with one bit flipped.)
  const wrongRoot = new Uint8Array(pinnedExist);
  wrongRoot[0] ^= 0x01;
  check(
    verifySmtInclusion(buildInclusionProof(baseExist), wrongRoot) === false,
    "genuine inclusion proof vs wrong pinned root must fail",
  );
  check(
    verifySmtNonInclusion(buildNonInclusionProof(baseNonExist), wrongRoot) === false,
    "genuine non-inclusion proof vs wrong pinned root must fail",
  );

  // Missing/malformed expectedRoot on a genuine proof: the anchor is the
  // only defect, so each false is attributable to the anchor check alone.
  const malformedRoots = [
    ["undefined", undefined],
    ["null", null],
    ["empty string", ""],
    ["non-hex 64-char string", "z".repeat(64)],
    ["63-char hex string", baseExist.root_hash.slice(0, 63)],
    ["65-char hex string", `${baseExist.root_hash}0`],
    ["0x-prefixed hex string", `0x${baseExist.root_hash}`],
    ["number", 42],
    ["plain object", {}],
    ["array of root bytes", Array.from(pinnedExist)],
    ["31-byte Uint8Array", new Uint8Array(31)],
    ["33-byte Uint8Array", new Uint8Array(33)],
  ];
  for (const [label, badRoot] of malformedRoots) {
    check(
      verifySmtInclusion(buildInclusionProof(baseExist), badRoot) === false,
      `genuine inclusion proof with malformed expectedRoot (${label}) must fail closed`,
    );
    check(
      verifySmtNonInclusion(buildNonInclusionProof(baseNonExist), badRoot) === false,
      `genuine non-inclusion proof with malformed expectedRoot (${label}) must fail closed`,
    );
  }
  console.log(`  \u2713 ssmf expected-root anchoring: ${cases} cases`);
}

// Shard-scoped proofs: the `shard_scoped_proof` block that
// crates/olympus-manifest/examples/gen_python_vectors.rs generates from the Rust
// SparseMerkleTree (a two-shard tree). The shard roots are Rust's.
function testSmtShardRoot() {
  console.log("Testing conformance: shard-scoped SMT proofs...");
  const file = path.join(__dirname, "..", "..", "clients", "python", "tests", "vectors.json");
  const v = JSON.parse(fs.readFileSync(file, "utf8")).shard_scoped_proof;
  const bytes = (list) => Uint8Array.from(list);
  const e = v.existence_proof;
  const exist = () => ({
    key: bytes(e.key),
    valueHash: bytes(e.value_hash),
    shardId: e.shard_id,
    parserId: e.parser_id,
    canonicalParserVersion: e.canonical_parser_version,
    modelHash: e.model_hash,
    siblings: e.siblings.map(bytes),
    rootHash: bytes(e.root_hash),
  });
  const n = v.nonexistence_proof;
  const absent = () => ({
    key: bytes(n.key),
    siblings: n.siblings.map(bytes),
    rootHash: bytes(n.root_hash),
  });
  const shard = v.existence_shard_id;
  const absentShard = v.nonexistence_shard_id;
  const rootA = v.shard_a_root;
  const rootB = v.shard_b_root;

  assert(verifySmtInclusionAgainstShardRoot(exist(), shard, rootA), "inclusion vs shard root");
  assert(
    verifySmtInclusionAgainstShardRoot(exist(), shard, fromHex(rootA)),
    "inclusion vs shard root bytes",
  );
  assert(!verifySmtInclusionAgainstShardRoot(exist(), shard, rootB), "another shard's root");
  assert(!verifySmtInclusionAgainstShardRoot(exist(), shard, v.global_root), "global root");
  assert(!verifySmtInclusionAgainstShardRoot(exist(), "shard-b", rootA), "relabelled shard");
  {
    const p = exist();
    p.valueHash[0] ^= 1;
    assert(!verifySmtInclusionAgainstShardRoot(p, shard, rootA), "altered value");
  }

  assert(
    verifySmtNonInclusionAgainstShardRoot(absent(), absentShard, rootA),
    "absence vs shard root",
  );
  assert(!verifySmtNonInclusionAgainstShardRoot(absent(), absentShard, rootB), "absence, root B");
  assert(
    !verifySmtNonInclusionAgainstShardRoot(absent(), absentShard, v.global_root),
    "absence, global root",
  );
  assert(!verifySmtNonInclusionAgainstShardRoot(absent(), "shard-b", rootA), "absence relabelled");
  assert(!verifySmtNonInclusionAgainstShardRoot(absent(), absentShard, "zz"), "malformed root");

  // Only the leaf-side 192 siblings are folded, for both kinds.
  for (const [build, verify, sid] of [
    [exist, verifySmtInclusionAgainstShardRoot, shard],
    [absent, verifySmtNonInclusionAgainstShardRoot, absentShard],
  ]) {
    const below = build();
    below.siblings[191][0] ^= 1;
    assert(!verify(below, sid, rootA), "sibling 191 is folded");
    const above = build();
    above.siblings[192][0] ^= 1;
    assert(verify(above, sid, rootA), "sibling 192 is not folded");
    const short = build();
    short.siblings.pop();
    assert(!verify(short, sid, rootA), "255 siblings");
  }
  console.log("  \u2713 shard-scoped SMT proofs");
}

function runSmtTests(vectors) {
  testSmtEmptyLeafConstant();
  testSmtExistenceProof(vectors);
  testSmtNonExistenceProof(vectors);
  testSmtNegatives(vectors);
  testSmtExpectedRootAnchoring(vectors);
  testSmtShardRoot();
}

runConformanceTests();
