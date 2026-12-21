# JavaScript/TypeScript Verifier for Olympus

A standalone JavaScript/TypeScript implementation for verifying Olympus commitments.

## Installation

```bash
npm install
```

## Usage

### Node.js

```javascript
const { verifyBlake3Hash, verifyMerkleRoot } = require('./verifier');

// Verify a BLAKE3 hash
const data = Buffer.from('Hello, Olympus!');
const expectedHash = 'a1b2c3...';
const isValid = verifyBlake3Hash(data, expectedHash);

// Verify a Merkle root
const leaves = [Buffer.from('leaf1'), Buffer.from('leaf2')];
const root = verifyMerkleRoot(leaves);
```

### Browser

```html
<script type="module">
  import { verifyBlake3Hash } from './verifier.js';
  // Use the verifier functions
</script>
```

### REST SDK

```javascript
const { OlympusClient } = require('./client');

const client = new OlympusClient({
  baseUrl: 'http://127.0.0.1:8000',
  apiKey: 'test-key',
});

const commit = await client.ingestFile({
  fileBytes: Buffer.from('Important document'),
  fileName: 'document.txt',
});

// The node's own verdict: verified | pending | invalid | unknown.
const verdict = await client.verifyContentHash(commit.content_hash);

// Checkpoint-signed evidence to check offline (verifyRecord in
// checkpoint_v6.js) against a checkpoint key you pinned yourself.
const evidence = await client.getInclusion(commit.content_hash);
```

Every answer from the client is the node's claim. Only the offline check of
the inclusion evidence under a pinned key removes the need to trust the node.

## Features

- ✅ BLAKE3 hash verification
- ✅ Merkle tree root computation
- ✅ Inclusion proof verification
- ✅ REST client for the node's ingest and record routes
- ✅ Works in Node.js and browsers
- ✅ Three runtime dependencies: `@noble/hashes`, `@noble/curves` and `@noble/post-quantum` (SLH-DSA, pinned to an exact version; self-audited by its author, not independently audited)

## API Reference

See `verifier.ts` for full TypeScript types and documentation.
