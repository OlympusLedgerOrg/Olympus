// SPDX-License-Identifier: Apache-2.0

/**
 * Rust-to-browser conformance for format-3 record evidence (ADR-0048 step 4).
 *
 * Both fixtures are written by the producer crate
 * (`gen_snapshot_tree_vectors` and `gen_checkpoint_v6_vectors` in
 * `olympus-crypto`), which checks its own verdicts before writing. The
 * browser port must reproduce every hash and reach each case's verdict for
 * exactly its pinned reason code; the reference JavaScript and Python ports
 * run the same files.
 */
import { describe, expect, it } from "vitest";

import treeVectorsRaw from "../../../../verifiers/test_vectors/snapshot_tree_vectors.json?raw";
import v6VectorsRaw from "../../../../verifiers/test_vectors/checkpoint_v6_vectors.json?raw";

import {
  CheckpointV6Error,
  PQ_SUITE,
  SNAPSHOT_DEPTH,
  SnapshotTreeError,
  bytesToHex,
  digests,
  emptyHashes,
  hexToBytes,
  keyId,
  leafHash,
  nodeHash,
  pqMessage,
  rootStatement,
  verifyInclusion,
  verifyRecord,
  type CheckpointV6,
} from "./checkpointV6";

const b = (h: string): Uint8Array => {
  const out = hexToBytes(h);
  if (!out) throw new Error(`fixture hex is not lowercase hex: ${h.slice(0, 16)}…`);
  return out;
};

interface InclusionCase {
  note: string;
  leaf: string;
  siblings: string[];
  bits: number[];
  index: number;
  size: number;
  root: string;
  expect_valid: boolean;
  expect_error: string | null;
}

interface TreeFixture {
  depth: number;
  capacity: number;
  domains: Record<string, string>;
  empty_hashes: string[];
  leaf_cases: { content_hash: string; original_root: string; leaf: string }[];
  node_cases: { left: string; right: string; node: string }[];
  root_statement_cases: {
    shard_id: string;
    snapshot_root: string;
    size: number;
    signed_at_unix: number;
    statement: string;
  }[];
  inclusion_cases: InclusionCase[];
  trees: {
    size: number;
    root: string;
    paths: {
      content_hash: string;
      original_root: string;
      leaf: string;
      index: number;
      siblings: string[];
      bits: number[];
    }[];
  }[];
}

const tree = JSON.parse(treeVectorsRaw) as TreeFixture;

function treeCode(run: () => void): string | null {
  try {
    run();
    return null;
  } catch (e) {
    if (e instanceof SnapshotTreeError) return e.code;
    throw e;
  }
}

describe("snapshot tree conformance", () => {
  it("pins the depth and the empty hashes", () => {
    expect(tree.depth).toBe(SNAPSHOT_DEPTH);
    expect(emptyHashes().map(bytesToHex)).toEqual(tree.empty_hashes);
  });

  it("reproduces leaves, nodes and root statements", () => {
    for (const c of tree.leaf_cases) {
      expect(bytesToHex(leafHash(b(c.content_hash), b(c.original_root)))).toBe(c.leaf);
    }
    for (const c of tree.node_cases) {
      expect(bytesToHex(nodeHash(b(c.left), b(c.right)))).toBe(c.node);
    }
    for (const c of tree.root_statement_cases) {
      expect(
        bytesToHex(
          rootStatement(c.shard_id, b(c.snapshot_root), BigInt(c.size), BigInt(c.signed_at_unix)),
        ),
      ).toBe(c.statement);
    }
  });

  it.each(tree.inclusion_cases.map((c) => [c.note, c] as const))("inclusion: %s", (_note, c) => {
    const code = treeCode(() =>
      verifyInclusion(
        b(c.leaf),
        c.siblings.map(b),
        c.bits,
        BigInt(c.index),
        BigInt(c.size),
        b(c.root),
      ),
    );
    expect(code).toBe(c.expect_error);
    expect(code === null).toBe(c.expect_valid);
  });

  it("verifies every path of every fixture tree from its record fields", () => {
    let paths = 0;
    for (const t of tree.trees) {
      for (const p of t.paths) {
        const leaf = leafHash(b(p.content_hash), b(p.original_root));
        expect(bytesToHex(leaf)).toBe(p.leaf);
        verifyInclusion(
          leaf,
          p.siblings.map(b),
          p.bits,
          BigInt(p.index),
          BigInt(t.size),
          b(t.root),
        );
        paths += 1;
      }
    }
    expect(paths).toBeGreaterThan(0);
  });
});

type V6Fields = Record<string, unknown> & {
  shard_id: string;
  snapshot_root: string;
  size: number;
  signed_at_unix: number;
  prior_root: string;
  blake3_smt_root: string;
  key_id: string;
  signature: string;
  trusted_public_key: string;
  record_leaf: string;
  record_siblings: string[];
  record_bits: number[];
  record_index: number;
};

type Mutation =
  | { set: string; value: unknown }
  | { flip: string; byte: number }
  | { truncate: string; bytes: number };

interface V6Case {
  note: string;
  kind: "checkpoint" | "record";
  mutations: Mutation[];
  expect_valid: boolean;
  expect_error: string | null;
}

interface V6Fixture {
  suite: string;
  domains: Record<string, string>;
  base: V6Fields;
  digests: Record<string, string>;
  cases: V6Case[];
}

const v6 = JSON.parse(v6VectorsRaw) as V6Fixture;

function checkpointOf(f: V6Fields): CheckpointV6 {
  return {
    shardId: f.shard_id,
    snapshotRoot: b(f.snapshot_root),
    size: BigInt(f.size),
    signedAtUnix: BigInt(f.signed_at_unix),
    priorRoot: b(f.prior_root),
    blake3SmtRoot: b(f.blake3_smt_root),
  };
}

function mutate(fields: V6Fields, m: Mutation): V6Fields {
  const out = structuredClone(fields);
  const slot = out as Record<string, unknown>;
  if ("set" in m) {
    slot[m.set] = m.value;
  } else if ("flip" in m) {
    const bytes = b(slot[m.flip] as string);
    bytes[m.byte] ^= 0x01;
    slot[m.flip] = bytesToHex(bytes);
  } else {
    slot[m.truncate] = (slot[m.truncate] as string).slice(0, 2 * m.bytes);
  }
  return out;
}

function recordCode(f: V6Fields): string | null {
  try {
    verifyRecord(
      checkpointOf(f),
      b(f.record_leaf),
      f.record_siblings.map(b),
      f.record_bits,
      BigInt(f.record_index),
      b(f.trusted_public_key),
      b(f.key_id),
      b(f.signature),
    );
    return null;
  } catch (e) {
    if (e instanceof CheckpointV6Error) return e.code;
    throw e;
  }
}

describe("checkpoint v6 conformance", () => {
  it("reproduces the digests, key ID and signed message", () => {
    expect(v6.suite).toBe(PQ_SUITE);
    expect(v6.domains).toEqual({
      smt_root: "OLY:SMT:ROOT:V2",
      transition: "OLY:SNAPSHOT:PERSIST:V2",
    });
    const d = digests(checkpointOf(v6.base));
    expect(bytesToHex(d.statement)).toBe(v6.digests.statement);
    expect(bytesToHex(d.transition)).toBe(v6.digests.transition);
    expect(bytesToHex(d.smtRoot)).toBe(v6.digests.smt_root);
    expect(bytesToHex(keyId(b(v6.base.trusted_public_key)))).toBe(v6.base.key_id);
    expect(bytesToHex(pqMessage(b(v6.base.key_id), d))).toBe(v6.digests.pq_message);
  });

  // Record cases run as written. Checkpoint cases that fail on the signature
  // run through the record path too: the record path is valid on `base`, so
  // the same mutation must fail the signature for the same reason. Append-only
  // failures (prior root, append index, size 0) have no record-path meaning.
  const cases = v6.cases.filter(
    (c) =>
      c.kind === "record" ||
      (c.kind === "checkpoint" &&
        (c.expect_valid || (c.expect_error ?? "").startsWith("signature:"))),
  );

  it.each(cases.map((c) => [`${c.kind}: ${c.note}`, c] as const))(
    "%s",
    (_note, c) => {
      const fields = c.mutations.reduce(mutate, v6.base);
      const code = recordCode(fields);
      expect(code).toBe(c.expect_error);
      expect(code === null).toBe(c.expect_valid);
    },
    60_000,
  );

  it("runs the signature cases, not only the tree cases", () => {
    expect(cases.filter((c) => (c.expect_error ?? "").startsWith("signature:")).length).toBe(9);
  });
});
