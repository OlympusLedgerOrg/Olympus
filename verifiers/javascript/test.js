/**
 * Simple test suite for Olympus JavaScript verifier
 */

const { throws } = require("node:assert/strict");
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
    throws(() => fromHex(bad), {
      message: "fromHex: expected an even-length hex string",
    });
  }
  assert(toHex(fromHex("0aFF")) === "0aff", "fromHex accepts mixed-case hex");

  // Parent hash requires fixed-width 32-byte children.
  const h32 = new Uint8Array(32).fill(7);
  for (const [left, right, side] of [
    [new Uint8Array(31), h32, "leftHash"],
    [h32, new Uint8Array(33), "rightHash"],
    ["ab".repeat(32), h32, "leftHash"],
  ]) {
    throws(() => merkleParentHash(left, right), {
      message: "merkleParentHash: " + side + " must be a 32-byte Uint8Array",
    });
  }

  const leaf = new TextEncoder().encode("alpha");
  const leafHash = merkleLeafHash(leaf);
  const sibling = { hash: toHex(h32), position: "right" };
  const rootHash = toHex(merkleParentHash(leafHash, h32));
  const control = { leafHash, siblings: [sibling], rootHash };
  assert(verifyMerkleProof(control) === true, "well-formed proof still verifies");
  const singleton = { leafHash, siblings: [], rootHash: computeMerkleRoot([leaf]) };
  assert(verifyMerkleProof(singleton) === true, "singleton proof verifies");
  assert(
    verifyMerkleProof({ ...singleton, rootHash }) === false,
    "zero siblings cannot reach a different root",
  );

  // Both paths would match their roots if folded, so only the cap rejects 257.
  let capRoot = leafHash;
  for (let i = 0; i < 256; i++) capRoot = merkleParentHash(capRoot, h32);
  const atCap = { leafHash, siblings: Array(256).fill(sibling), rootHash: toHex(capRoot) };
  assert(verifyMerkleProof(atCap) === true, "256 siblings are accepted");
  assert(
    verifyMerkleProof({
      leafHash,
      siblings: [...atCap.siblings, sibling],
      rootHash: toHex(merkleParentHash(capRoot, h32)),
    }) === false,
    "257 siblings exceed the cap even with a matching folded root",
  );

  for (const [reason, change] of [
    ["non-hex sibling hash", { siblings: [{ ...sibling, hash: "gz".repeat(32) }] }],
    ["wrong-width sibling hash", { siblings: [{ ...sibling, hash: sibling.hash.slice(2) }] }],
    ["invalid sibling position", { siblings: [{ ...sibling, position: "up" }] }],
    ["wrong-width leaf hash", { leafHash: leafHash.slice(1) }],
    ["non-hex root hash", { rootHash: "zz".repeat(32) }],
    ["wrong-width root hash", { rootHash: rootHash.slice(2) }],
    ["siblings must be an array", { siblings: "nope" }],
  ]) {
    assert(verifyMerkleProof({ ...control, ...change }) === false, reason);
  }
  assert(verifyMerkleProof(null) === false, "proof must be an object");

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
