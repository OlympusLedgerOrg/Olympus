/**
 * Simple test suite for Olympus JavaScript verifier
 */

const {
  verifyBlake3Hash,
  computeMerkleRoot,
  verifyMerkleProof,
  toHex,
  fromHex,
  merkleLeafHash,
  merkleParentHash,
} = require("./verifier");

function assert(condition, message) {
  if (!condition) {
    throw new Error("Assertion failed: " + message);
  }
}

function testBlake3Verification() {
  console.log("Testing BLAKE3 verification...");

  const data = new TextEncoder().encode("Hello, Olympus!");
  const hash = require("@noble/hashes/blake3.js").blake3(data);
  const hexHash = toHex(hash);

  assert(verifyBlake3Hash(data, hexHash), "BLAKE3 hash should verify");
  assert(!verifyBlake3Hash(data, "invalid"), "Invalid hash should not verify");

  console.log("  ✓ BLAKE3 verification works");
}

function testMerkleRoot() {
  console.log("Testing Merkle root computation...");

  const leaves = [new TextEncoder().encode("leaf1"), new TextEncoder().encode("leaf2")];

  const root = computeMerkleRoot(leaves);
  assert(root.length === 64, "Root should be 32 bytes (64 hex chars)");

  // Computing same root twice should give same result
  const root2 = computeMerkleRoot(leaves);
  assert(root === root2, "Merkle root should be deterministic");

  console.log("  ✓ Merkle root computation works");
}

function testMerkleProof() {
  console.log("Testing Merkle proof verification...");

  const leaves = [
    new TextEncoder().encode("alpha"),
    new TextEncoder().encode("beta"),
    new TextEncoder().encode("gamma"),
    new TextEncoder().encode("delta"),
  ];

  // Compute the root
  const root = computeMerkleRoot(leaves);

  // Build a valid proof for the first leaf (index 0) in a 4-leaf tree
  // Tree structure:
  //        root
  //       /    \
  //    h01      h23
  //    / \      / \
  //   L0 L1    L2 L3
  //
  // To prove L0, we need: L1 (right sibling) and h23 (right uncle)
  const leafHash = merkleLeafHash(leaves[0]);
  const leaf1Hash = merkleLeafHash(leaves[1]);
  const leaf2Hash = merkleLeafHash(leaves[2]);
  const leaf3Hash = merkleLeafHash(leaves[3]);
  const h23 = require("@noble/hashes/blake3.js").blake3(
    new Uint8Array([
      ...new TextEncoder().encode("OLY:NODE:V1"),
      ...new TextEncoder().encode("|"),
      ...leaf2Hash,
      ...new TextEncoder().encode("|"),
      ...leaf3Hash,
    ]),
  );

  // Valid proof for leaf 0
  const validProof = {
    leafHash: leafHash,
    siblings: [
      { hash: toHex(leaf1Hash), position: "right" },
      { hash: toHex(h23), position: "right" },
    ],
    rootHash: root,
  };

  const validResult = verifyMerkleProof(validProof);
  assert(validResult === true, "Valid proof must return true");

  // Invalid proof: tamper with the leaf hash
  const invalidProof = {
    leafHash: leaf1Hash, // wrong leaf
    siblings: [
      { hash: toHex(leafHash), position: "right" },
      { hash: toHex(h23), position: "right" },
    ],
    rootHash: root,
  };

  const invalidResult = verifyMerkleProof(invalidProof);
  assert(invalidResult === false, "Invalid proof must return false");

  console.log("  ✓ Merkle proof verification works");
}

function testLegacyMerkleHardening() {
  console.log("Testing legacy Merkle hardening...");

  // fromHex is strict: no silent zero/ff decoding, no odd lengths.
  for (const bad of ["zz", "-1", "0", "0g", " 00", 12, null]) {
    let threw = false;
    try {
      fromHex(bad);
    } catch {
      threw = true;
    }
    assert(threw, `fromHex(${JSON.stringify(bad)}) must throw`);
  }
  assert(toHex(fromHex("0aFF")) === "0aff", "fromHex accepts mixed-case hex");

  // Parent hash requires fixed-width 32-byte children (no `|` boundary alias).
  const h32 = new Uint8Array(32).fill(7);
  for (const [left, right] of [
    [new Uint8Array(31), h32],
    [h32, new Uint8Array(33)],
    ["ab".repeat(32), h32],
  ]) {
    let threw = false;
    try {
      merkleParentHash(left, right);
    } catch {
      threw = true;
    }
    assert(threw, "merkleParentHash must reject non-32-byte children");
  }

  const leafHash = merkleLeafHash(new TextEncoder().encode("alpha"));
  const sibling = { hash: toHex(h32), position: "right" };
  const rootHash = toHex(merkleParentHash(leafHash, h32));
  assert(
    verifyMerkleProof({ leafHash, siblings: [sibling], rootHash }) === true,
    "well-formed proof still verifies",
  );
  // Zero siblings: leaf == root must not verify for any claimed root.
  assert(
    verifyMerkleProof({ leafHash, siblings: [], rootHash: toHex(leafHash) }) === false,
    "zero-sibling proof must not verify",
  );
  // Uncapped siblings are refused before folding.
  assert(
    verifyMerkleProof({ leafHash, siblings: Array(257).fill(sibling), rootHash }) === false,
    "over-cap sibling count must not verify",
  );
  // Lax sibling/root encodings and shapes fail closed, never throw.
  for (const proof of [
    { leafHash, siblings: [{ hash: "zz".repeat(32), position: "right" }], rootHash },
    { leafHash, siblings: [{ hash: "ab".repeat(31), position: "right" }], rootHash },
    { leafHash, siblings: [{ hash: toHex(h32), position: "up" }], rootHash },
    { leafHash: new Uint8Array(31), siblings: [sibling], rootHash },
    { leafHash, siblings: [sibling], rootHash: "zz".repeat(32) },
    { leafHash, siblings: "nope", rootHash },
    null,
  ]) {
    assert(verifyMerkleProof(proof) === false, "malformed proof must return false");
  }

  console.log("  \u2713 legacy Merkle hardening works");
}

function runTests() {
  console.log("Running Olympus JavaScript Verifier Tests\n");

  try {
    testBlake3Verification();
    testMerkleRoot();
    testMerkleProof();
    testLegacyMerkleHardening();

    console.log("\n✓ All tests passed!");
  } catch (error) {
    console.error("\n✗ Test failed:", error.message);
    process.exit(1);
  }
}

runTests();
