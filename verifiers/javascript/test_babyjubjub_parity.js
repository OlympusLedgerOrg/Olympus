/**
 * Cross-implementation EdDSA-Poseidon parity: local JS verifier ↔
 * babyjubjub-permissive (the new permissive Rust impl).
 *
 * This is the guardrail the replacement plan calls for. Phase 2 already
 * proved the Rust impl is byte-identical to `babyjubjub-rs`; this test
 * closes the loop against the verifier-side JS implementation, so a subtle
 * encoding drift from the Rust babyjubjub-permissive signer is caught.
 *
 * Fixture: `rust_eddsa_vectors.json`, emitted by
 * `cargo run -p babyjubjub-permissive --example gen_rust_eddsa_vectors`.
 * Each entry is babyjubjub-permissive's OWN output for a (sk, msg) pair.
 *
 * For every vector we assert:
 *   1. JS `prv2pub(sk)` == Rust pk (x, y)        — pubkey parity
 *   2. JS `signPoseidon(sk, msg)` == Rust (R8, s) — signature byte parity
 *      (circomlib's nonce is deterministic — BLAKE512(sk[32..]||msg) mod l —
 *       so the signature is reproducible and must match exactly)
 *   3. JS `verifyPoseidon` accepts the Rust-format signature
 *      reconstructed from the JSON                          — cross-verify
 *
 * This package deliberately avoids circomlibjs/ffjavascript here; the small
 * compatibility shim uses poseidon-lite plus local Baby Jubjub arithmetic.
 */

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { buildEddsa, bjjInPrimeSubgroup } = require("./circom_compat.js");
const { bjjInPrimeSubgroup: pedersenInPrimeSubgroup } = require("./verifier.js");

async function main() {
  const eddsa = await buildEddsa();
  const F = eddsa.F; // BN254 scalar field = the curve's base field Fq

  const vectorsPath = path.join(__dirname, "rust_eddsa_vectors.json");
  if (!fs.existsSync(vectorsPath)) {
    throw new Error(
      `rust_eddsa_vectors.json missing. Regenerate with:\n` +
        `  cargo run -p babyjubjub-permissive --example gen_rust_eddsa_vectors`,
    );
  }
  const vectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
  assert.ok(vectors.length > 0, "vector set must be non-empty");

  let checked = 0;
  for (let i = 0; i < vectors.length; i++) {
    const v = vectors[i];
    const prv = Buffer.from(v.sk_hex, "hex");
    assert.strictEqual(prv.length, 32, `vector ${i}: sk must be 32 bytes`);

    // (1) Pubkey derivation parity. F.toObject lifts a field element to a
    //     canonical BigInt for string comparison against the Rust decimal.
    const A = eddsa.prv2pub(prv);
    assert.strictEqual(
      F.toObject(A[0]).toString(),
      v.pk_x_dec,
      `vector ${i}: pk.x diverges (JS verifier vs babyjubjub-permissive)`,
    );
    assert.strictEqual(F.toObject(A[1]).toString(), v.pk_y_dec, `vector ${i}: pk.y diverges`);

    // (2) Signature byte parity. signPoseidon is deterministic.
    const msg = F.e(BigInt(v.msg_dec));
    const sig = eddsa.signPoseidon(prv, msg);
    assert.strictEqual(F.toObject(sig.R8[0]).toString(), v.r8x_dec, `vector ${i}: R8.x diverges`);
    assert.strictEqual(F.toObject(sig.R8[1]).toString(), v.r8y_dec, `vector ${i}: R8.y diverges`);
    assert.strictEqual(BigInt(sig.S).toString(), v.s_dec, `vector ${i}: S diverges`);

    // (3) Cross-verify: reconstruct the signature purely from the Rust
    //     JSON values and confirm the JS verifier accepts it. This
    //     is the direction that matters most — "does the reference impl
    //     accept what the new Rust signer produces?"
    const rustSig = {
      R8: [F.e(BigInt(v.r8x_dec)), F.e(BigInt(v.r8y_dec))],
      S: BigInt(v.s_dec),
    };
    assert.ok(
      eddsa.verifyPoseidon(msg, rustSig, A),
      `vector ${i}: JS verifier must verify the Rust-emitted signature`,
    );

    // (4) Negative control: a tampered message must NOT verify, so the
    //     check above is meaningful (not a verifier that always returns true).
    const badMsg = F.e(BigInt(v.msg_dec) + 1n);
    assert.ok(
      !eddsa.verifyPoseidon(badMsg, rustSig, A),
      `vector ${i}: tampered message must be rejected`,
    );

    checked++;
  }

  // Audit Slice 3, H1/M2 regressions: order-2, identity, and identity-alias
  // pubkeys forged any message (s = 42, R8 = 42*B8). All must be refused.
  const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const B8 = [
    5299619240641551281634865583518297030282874472190772894086521144482721001553n,
    16950150798460657717958625567821834550301663161624707787222815936182638968203n,
  ];
  // R8 = 42*B8 via repeated addition through a genuine signature is overkill;
  // any R8 works for the guard check because rejection precedes the equation.
  const forgedSig = { R8: B8, S: 42n };
  for (const [name, A] of [
    ["order-2", [0n, P - 1n]],
    ["identity", [0n, 1n]],
    ["alias (p,1)", [P, 1n]],
    ["alias (0,1+p)", [0n, 1n + P]],
  ]) {
    assert.strictEqual(bjjInPrimeSubgroup(A), false, `${name} subgroup verdict (circom_compat)`);
    assert.ok(!eddsa.verifyPoseidon(12345n, forgedSig, A), `${name} A must be rejected`);
    // verifier.js is the Pedersen leg: identity is in the subgroup there
    // (eddsa excludes it separately); torsion/aliases must still fail.
    assert.strictEqual(
      pedersenInPrimeSubgroup({ x: A[0], y: A[1] }),
      name === "identity",
      `${name} subgroup verdict (verifier.js)`,
    );
  }
  assert.ok(bjjInPrimeSubgroup(B8), "B8 must be in prime subgroup");
  assert.ok(pedersenInPrimeSubgroup({ x: B8[0], y: B8[1] }), "B8 in subgroup (verifier.js)");
  // The signature point must meet the same subgroup requirement as the key.
  assert.strictEqual(bjjInPrimeSubgroup([0n, P - 1n]), false, "torsion R8 subgroup verdict");
  assert.ok(
    !eddsa.verifyPoseidon(12345n, { R8: [0n, P - 1n], S: 42n }, B8),
    "torsion R8 must be rejected",
  );

  console.log(
    `OK: ${checked} babyjubjub-permissive vectors match JS verifier ` +
      `byte-for-byte (pubkey + R8 + S) and cross-verify`,
  );
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
