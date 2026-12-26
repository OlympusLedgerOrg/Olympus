// @vitest-environment node
// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "vitest";
import { JSDOM } from "jsdom";

const html = await readFile(new URL("../../../docs/verify/index.html", import.meta.url), "utf8");
const demo = JSON.parse(await readFile(new URL("demo.json", import.meta.url), "utf8"));
const makeDom = () =>
  new JSDOM(html, {
    runScripts: "dangerously",
    beforeParse(window) {
      window.TextEncoder = class {
        encode(text) {
          return window.Uint8Array.from(new TextEncoder().encode(text));
        }
      };
      window.TextDecoder = TextDecoder;
      window.structuredClone = structuredClone;
    },
  });
const ui = (dom) => {
  const get = (id) => dom.window.document.getElementById(id);
  const text = (id) => get(id).textContent;
  const click = (id) => get(id).click();
  const drop = async (raw, name = "evidence.json") => {
    const event = new dom.window.Event("drop", { bubbles: true, cancelable: true });
    const bytes = new TextEncoder().encode(raw);
    Object.defineProperty(event, "dataTransfer", {
      value: {
        files: [{ name, size: bytes.length, arrayBuffer: async () => bytes.buffer }],
      },
    });
    get("drop").dispatchEvent(event);
    await new Promise((resolve) => setTimeout(resolve, 0));
  };
  const load = async (raw, publicKey = demo.publicKeyHex, anchor = "", name = "evidence.json") => {
    await drop(raw, name);
    get("public-key").value = publicKey;
    get("history-pin").value = anchor;
    click("check");
  };
  return { get, text, click, drop, load };
};

test("generated page matches the local build", () => {
  execFileSync(process.execPath, [fileURLToPath(new URL("build.mjs", import.meta.url)), "--check"]);
});

test("single offline HTML document pins its exact script and forbids all connections", () => {
  const dom = makeDom();
  try {
    const doc = dom.window.document;
    const scripts = [...doc.querySelectorAll("script")];
    assert.equal(scripts.length, 1);
    assert.equal(scripts[0].hasAttribute("src"), false);
    const hash = createHash("sha256").update(scripts[0].textContent).digest("base64");
    const csp = doc.querySelector('meta[http-equiv="Content-Security-Policy"]').content;
    assert.ok(csp.includes("default-src 'none'"));
    assert.ok(csp.includes("connect-src 'none'"));
    assert.ok(csp.includes("script-src 'sha256-" + hash + "'"));
    assert.ok(csp.includes("form-action 'none'"));
    assert.equal(doc.querySelectorAll('link[href]:not([href^="data:"]), [src]').length, 0);
  } finally {
    dom.window.close();
  }
});

test("real owner demo verifies with pin; one-byte tampering fails with named check; missing pin is unanchored", () => {
  const dom = makeDom();
  try {
    const { click, text, get } = ui(dom);
    click("sample-bundle");
    assert.equal(text("verdict"), "VALID", text("details"));
    assert.match(text("history"), /verified against pin/);
    assert.match(text("details"), /\[2\/5 checkpoint\]/);
    assert.match(text("timestamp"), /None in this export/);
    get("public-key").value = "";
    click("check");
    assert.equal(text("verdict"), "UNANCHORED");
    assert.match(text("inclusion"), /signer not pinned/);
    click("tamper");
    assert.equal(text("verdict"), "INVALID", text("details"));
    assert.match(text("details"), /\[2\/5 checkpoint\].*signature/);
    assert.doesNotMatch(text("history"), /and verified/);
    click("sample-path");
    assert.equal(text("verdict"), "INCLUDED_AS_OF", text("details"));
    assert.equal(text("inclusion"), "Included in signed checkpoint");
    assert.match(text("history"), /No history consistency proof/);
    assert.match(text("details"), /document not checked/);
    click("tamper");
    assert.equal(text("verdict"), "INVALID", text("details"));
    assert.match(text("details"), /signature/);
  } finally {
    dom.window.close();
  }
});

test("strict wire encoding, key binding, statement context, and history presentation", async () => {
  const dom = makeDom();
  try {
    const { load, text } = ui(dom);
    const valid = JSON.stringify(demo.path);
    const copy = (mutate) => {
      const p = structuredClone(demo.path);
      mutate(p);
      return JSON.stringify(p);
    };
    const bundle = (mutate) => {
      const b = structuredClone(demo.bundle);
      mutate(b);
      return JSON.stringify(b);
    };
    const wrongHex = (hex) => (hex[0] === "0" ? "1" : "0") + hex.slice(1);
    const cases = [
      ["empty", "", "MALFORMED", /unexpected token undefined at position 0/],
      ["not JSON", "<pdf>", "MALFORMED", /unexpected token "<" at position 0/],
      [
        "duplicate",
        valid.replace('"recordIndex":"0"', '"recordIndex":"0","recordIndex":"0"'),
        "MALFORMED",
        /duplicate JSON object key "recordIndex"/,
      ],
      [
        "leading zero",
        valid.replace('"recordIndex":"0"', '"recordIndex":"00"'),
        "MALFORMED",
        /^recordIndex must be a canonical decimal string/,
      ],
      [
        "signed number",
        valid.replace('"size":"1"', '"size":"+1"'),
        "MALFORMED",
        /^checkpoint\.size must be a canonical decimal string/,
      ],
      [
        "non-ASCII digits",
        valid.replace('"size":"1"', '"size":"١"'),
        "MALFORMED",
        /^checkpoint\.size must be a canonical decimal string/,
      ],
      [
        "time leading zero",
        copy((p) => (p.checkpoint.signedAtUnix = "0" + p.checkpoint.signedAtUnix)),
        "MALFORMED",
        /^checkpoint\.signedAtUnix must be a canonical decimal string/,
      ],
      [
        "hex casing",
        copy((p) => (p.contentHash = p.contentHash.toUpperCase())),
        "MALFORMED",
        /^contentHash must be 64 lowercase hexadecimal characters/,
      ],
      [
        "lone surrogate",
        valid.replace('"shardId":"files"', '"shardId":"\\ud800"'),
        "MALFORMED",
        /lone-surrogate string escape/,
      ],
      [
        "invalid escape",
        valid.replace('"shardId":"files"', '"shardId":"\\q"'),
        "MALFORMED",
        /invalid escape \\q in string/,
      ],
      [
        "raw control",
        valid.replace('"shardId":"files"', '"shardId":"fi\nles"'),
        "MALFORMED",
        /unescaped control character in string/,
      ],
      [
        "suite case",
        copy((p) => (p.checkpoint.pqSuite = p.checkpoint.pqSuite.toUpperCase())),
        "MALFORMED",
        /^checkpoint\.pqSuite must be "slh-dsa-sha2-256s"/,
      ],
      [
        "version",
        copy((p) => (p.checkpoint.formatVersion = "2")),
        "MALFORMED",
        /^checkpoint\.formatVersion must be "3"/,
      ],
      [
        "shard mismatch",
        copy((p) => (p.shardId = "other")),
        "MALFORMED",
        /^checkpoint\.shardId must equal shardId/,
      ],
      [
        "shard casing",
        copy((p) => (p.shardId = p.shardId.toUpperCase())),
        "MALFORMED",
        /^checkpoint\.shardId must equal shardId/,
      ],
      [
        "non-ASCII shard",
        copy((p) => {
          p.shardId = "fıles";
          p.checkpoint.shardId = "fıles";
        }),
        "MALFORMED",
        /^shardId must be 1-128 characters/,
      ],

      [
        "changed signed shard",
        copy((p) => {
          p.shardId = "other";
          p.checkpoint.shardId = "other";
        }),
        "INVALID",
        /\[4\/5 signature\] signature:invalid_signature/,
      ],
      [
        "root type mismatch",
        copy((p) => {
          const r = p.originalRoot;
          p.originalRoot = p.checkpoint.snapshotRoot;
          p.checkpoint.snapshotRoot = r;
        }),
        "INVALID",
        /^record_leaf_mismatch: \[2\/5 leaf\]/,
      ],
      [
        "key ID mismatch",
        copy((p) => (p.checkpoint.keyIdHex = wrongHex(p.checkpoint.keyIdHex))),
        "INVALID",
        /\[4\/5 signature\] signature:key_id_mismatch/,
      ],
      [
        "prior root",
        copy((p) => (p.checkpoint.priorRoot = wrongHex(p.checkpoint.priorRoot))),
        "INVALID",
        /\[4\/5 signature\] signature:invalid_signature/,
      ],
      [
        "SMT root",
        copy((p) => (p.checkpoint.blake3SmtRoot = wrongHex(p.checkpoint.blake3SmtRoot))),
        "INVALID",
        /\[4\/5 signature\] signature:invalid_signature/,
      ],
      [
        "pending timestamp extra field",
        copy((p) => (p.timestamp = "pending")),
        "MALFORMED",
        /^evidence must have exactly the keys /,
      ],
      [
        "bundle context",
        bundle((b) => (b.checkpoint.shard_id = "other")),
        "INVALID",
        /\[1\/5 digests\] digests\.statement is not the digest/,
      ],
      [
        "bundle version",
        bundle((b) => (b.checkpoint.format_version = "2")),
        "MALFORMED",
        /^checkpoint\.format_version must be "3"/,
      ],
      [
        "bundle signer ID (no history pin)",
        bundle((b) => (b.pq_signature.key_id_hex = wrongHex(b.pq_signature.key_id_hex))),
        "INVALID",
        /\[2\/5 checkpoint\] signature:key_id_mismatch/,
      ],
      [
        "bundle signature (no history pin)",
        bundle((b) => (b.pq_signature.signature_hex = wrongHex(b.pq_signature.signature_hex))),
        "INVALID",
        /\[2\/5 checkpoint\] signature:invalid_signature/,
      ],
    ];
    for (const [name, raw, want, reason] of cases) {
      await load(raw);
      assert.equal(text("verdict"), want, name + ": " + text("details"));
      // The verdict alone does not show which check refused the evidence.
      assert.match(text("details"), reason, name);
      assert.doesNotMatch(text("timestamp"), /confirmed/i, name);
      assert.doesNotMatch(text("history"), /and verified/, name);
    }
    await load(valid, wrongHex(demo.publicKeyHex));
    assert.equal(text("verdict"), "INVALID");
    assert.match(text("details"), /\[4\/5 signature\] signature:key_id_mismatch/);
    await load(JSON.stringify(Object.fromEntries(Object.entries(demo.path).reverse())));
    assert.equal(text("verdict"), "INCLUDED_AS_OF");
    await load(valid, "");
    assert.equal(text("verdict"), "UNANCHORED");
    await load(JSON.stringify(demo.bundle));
    assert.equal(text("verdict"), "UNANCHORED");
    assert.match(text("inclusion"), /signature verified/);
    assert.match(text("history"), /not verified/);
    const genesisPin =
      demo.bundle.consistency.anchor_size + ":" + demo.bundle.consistency.anchor_root;
    await load(
      " \n" + JSON.stringify(Object.fromEntries(Object.entries(demo.bundle).reverse())) + "\t",
      demo.publicKeyHex,
      genesisPin,
    );
    assert.equal(text("verdict"), "VALID");
    await load(
      JSON.stringify(demo.bundle),
      demo.publicKeyHex,
      "0:" + wrongHex(demo.bundle.consistency.anchor_root),
    );
    assert.equal(text("verdict"), "INVALID");
    assert.match(text("details"), /anchor_mismatch/);
    await load(
      bundle((b) => {
        b.anchoring = "unanchored";
        b.consistency = null;
      }),
      demo.publicKeyHex,
      genesisPin,
    );
    assert.equal(text("verdict"), "UNANCHORED");
    assert.match(text("history"), /No history consistency proof/);
    await load(
      bundle((b) => {
        b.anchoring = "unanchored";
      }),
      demo.publicKeyHex,
      genesisPin,
    );
    assert.equal(text("verdict"), "MALFORMED");
    assert.match(text("details"), /anchoring label disagrees with the consistency block/);
    await load(
      copy((p) => {
        p.anchoring = "anchored";
        p.serverReportsValid = false;
      }),
    );
    assert.equal(text("verdict"), "INCLUDED_AS_OF");
    assert.match(text("history"), /No history consistency proof/);
  } finally {
    dom.window.close();
  }
});

// A proof-bearing PDF is not a path-evidence JSON document. Do not mistake
// refusal to inspect the PDF, or checking its separate path, for completeness.
test("embedded redaction PDF is not a completeness or record-inclusion verdict", async () => {
  const dom = makeDom();
  try {
    const { click, text, load } = ui(dom);
    click("sample-path");
    assert.equal(text("verdict"), "INCLUDED_AS_OF");
    assert.match(text("details"), /document not checked/);
    assert.match(text("history"), /No history consistency proof/);
    await load(
      "%PDF-1.7\n%OLYMPUS-REDACTION-PROOF-V1\n%%EOF\n",
      demo.publicKeyHex,
      "",
      "redacted.pdf",
    );
    assert.equal(text("verdict"), "MALFORMED");
    assert.match(text("details"), /unexpected token "%" at position 0/);
    assert.equal(text("inclusion"), "Not established");
    assert.doesNotMatch(text("details"), /INCLUDED_AS_OF|VALID/);
  } finally {
    dom.window.close();
  }
});

// The demo installs its own signer key and history pin. They must not stay in
// place to vouch for a file the visitor drops next.
test("dropping evidence after a demo clears the demo trust pins", async () => {
  const dom = makeDom();
  try {
    const { click, text, get, drop } = ui(dom);
    click("sample-bundle");
    assert.equal(text("verdict"), "VALID", text("details"));
    assert.equal(get("public-key").value, demo.publicKeyHex);
    assert.notEqual(get("history-pin").value, "");
    await drop(JSON.stringify(demo.bundle));
    assert.equal(get("public-key").value, "");
    assert.equal(get("history-pin").value, "");
    click("check");
    assert.equal(text("verdict"), "UNANCHORED", text("details"));
  } finally {
    dom.window.close();
  }
});
