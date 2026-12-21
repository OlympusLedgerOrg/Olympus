# JavaScript/TypeScript Verifier for Olympus

A standalone JavaScript/TypeScript implementation for verifying Olympus commitments.

## Installation

From a checkout, install the verifier's locked dependencies and create a package:

```bash
cd verifiers/javascript
npm ci
npm pack
```

In a separate Node.js project, install the resulting `olympus-verifier-0.14.0.tgz`
from its actual path. Use Node.js 22.19 or newer (the conformance CI tests
Node.js 22.19). Examples below use the installed package name.

## Usage

### Node.js

```javascript
const { computeBlake3, toHex, verifyBlake3Hash, computeMerkleRoot } = require('@olympus/verifier');

// Verify bytes against a previously authenticated BLAKE3 digest.
const data = new TextEncoder().encode('Hello, Olympus!');
const expectedHash = toHex(computeBlake3(data)); // demonstration only
const isValid = verifyBlake3Hash(data, expectedHash);

// Compute a legacy binary-Merkle root (not a current checkpoint snapshot root).
const leaves = [new TextEncoder().encode('leaf1'), new TextEncoder().encode('leaf2')];
const root = computeMerkleRoot(leaves);
```

### Browser

This package currently ships CommonJS and is tested in Node.js. Do not load
its source files directly with a native browser `<script type="module">`.
A browser build requires a bundler that converts CommonJS and resolves the
Noble dependencies; this package does not ship or test a standalone browser
bundle.

### REST SDK

```javascript
const { OlympusClient } = require('@olympus/verifier/client');

async function example() {
  const client = new OlympusClient({
    baseUrl: 'http://127.0.0.1:3737', // replace with your node's actual API endpoint
    apiKey: 'test-key',
  });

  const commit = await client.ingestFile({
    fileBytes: Buffer.from('Important document'),
    fileName: 'document.txt',
  });

  // The node's own verdict: verified | pending | invalid | unknown.
  const verdict = await client.verifyContentHash(commit.content_hash);

  // Checkpoint-signed evidence: verify independently, using your own trusted pin.
  const evidence = await client.getInclusion(commit.content_hash);
}
```

The default URL is now the development API at `http://127.0.0.1:3737`,
rather than the historical port 8000. Set `baseUrl` explicitly when connecting
to a packaged desktop node (which may choose a different port) or another
deployment.

Every answer from the client is the node's claim. Do not trust a checkpoint key
or root just because the node supplies it.

### Offline checkpoint primitives

The `@olympus/verifier/checkpoint-v6` entry point exports `verifyCheckpoint`
and `verifyRecord`, which throw on a failed tree or signature check. Convert
wire-format fields into the typed statement and byte arrays described in
`checkpoint_v6.d.ts`. The trusted public key must come from an independent pin.
These primitives check the signed format-3 checkpoint statement and an append
or record path; they do not by themselves check the original content-to-leaf
binding, checkpoint history, witness policy, external timestamp or signer
authorization. The module name refers to the checkpoint statement primitive,
not acceptance of superseded v6 bundle schemas.

Use the separate source-checkout `node verify.js verify-checkpoint` CLI for
current v9 checkpoint bundles, including caller-pinned consistency and optional
witness checks. See `verify.js` for its usage and verdicts.

## Features

- BLAKE3 hash verification
- Legacy Merkle tree root computation and inclusion proof verification
- SMT inclusion and non-inclusion verification against independently pinned roots
- Checkpoint statement and path verification under independently pinned keys
- REST client for the node's ingest and record routes
- Three runtime dependencies: `@noble/hashes`, `@noble/curves` and `@noble/post-quantum` (SLH-DSA, pinned to an exact version; self-audited by its author, not independently audited)

## API Reference

The installed package exposes TypeScript declarations for:

- `@olympus/verifier`: `verifier.d.ts` (hash, canonical JSON, legacy Merkle and SMT helpers)
- `@olympus/verifier/client`: `client.d.ts` (REST SDK)
- `@olympus/verifier/slh-dsa`: `slh_dsa.d.ts` (signature and credential helpers)
- `@olympus/verifier/checkpoint-v6`: `checkpoint_v6.d.ts` (checkpoint statement and paths; also available as `@olympus/verifier/checkpoint_v6.js`).
