#!/usr/bin/env node
// -----------------------------------------------------------------------
// generate_inputs.js — Generate valid Poseidon Merkle inputs for smoke tests
//
// Produces JSON input files that the circom WASM witness generators can
// consume. Each file contains a complete, valid witness for its circuit.
//
// Usage:  node generate_inputs.js
// Output: proofs/build/<circuit>_input.json
// -----------------------------------------------------------------------
"use strict";

const { buildPoseidon } = require("./poseidon_compat.js");
const fs = require("fs");
const path = require("path");

const BUILD_DIR = path.join(__dirname, "..", "build");
const POSEIDON_DOMAIN_NODE = 2;

function envInt(name, fallback) {
  if (!process.env[name]) {
    return fallback;
  }
  const value = Number.parseInt(process.env[name], 10);
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`Invalid ${name} value: ${process.env[name]}`);
  }
  return value;
}

// -----------------------------------------------------------------------
function domainPoseidon(poseidon, F, domain, left, right) {
  const taggedLeft = poseidon([BigInt(domain), left]);
  const out = poseidon([F.toObject(taggedLeft), right]);
  return F.toObject(out);
}

function zeroSubtreeHashes(poseidon, F, depth) {
  const hashes = [BigInt(0)];
  for (let d = 0; d < depth; d++) {
    hashes.push(domainPoseidon(poseidon, F, POSEIDON_DOMAIN_NODE, hashes[d], hashes[d]));
  }
  return hashes;
}

function singleLeafAtZeroProof(poseidon, F, leaf, depth) {
  const zeroHashes = zeroSubtreeHashes(poseidon, F, depth);
  const pathElements = [];
  const pathIndices = [];
  let current = leaf;
  for (let d = 0; d < depth; d++) {
    pathElements.push(zeroHashes[d]);
    pathIndices.push(0);
    current = domainPoseidon(poseidon, F, POSEIDON_DOMAIN_NODE, current, zeroHashes[d]);
  }
  return { root: current, pathElements, pathIndices };
}

async function main() {
  const poseidon = await buildPoseidon();
  const F = poseidon.F;

  fs.mkdirSync(BUILD_DIR, { recursive: true });

  // =====================================================================
  // document_existence  (configurable depth, prove leaf at index 0)
  // =====================================================================
  {
    const depth = envInt("OLYMPUS_DOCUMENT_MERKLE_DEPTH", 20);
    const leafValue = BigInt(42);
    const leafIndex = 0;
    // treeSize may be <= 2^depth (LessThanBounded(depth) constraint).
    // We have 1 committed leaf at index 0, so treeSize=1 is correct.
    const treeSize = 1;

    const { root, pathElements, pathIndices } = singleLeafAtZeroProof(
      poseidon,
      F,
      leafValue,
      depth,
    );

    const input = {
      root: root.toString(),
      leafIndex: leafIndex.toString(),
      treeSize: treeSize.toString(),
      leaf: leafValue.toString(),
      pathElements: pathElements.map((e) => e.toString()),
      pathIndices: pathIndices.map((e) => e.toString()),
    };

    const outPath = path.join(BUILD_DIR, "document_existence_input.json");
    fs.writeFileSync(outPath, JSON.stringify(input, null, 2));
    console.log(`  ✓ document_existence input -> ${outPath}`);
  }

  console.log("\n  All test inputs generated.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
