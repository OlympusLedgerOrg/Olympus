// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import { enrichFrontendSbom } from "./enrich-frontend-sbom.mjs";

const hash = "ab".repeat(64);
const component = {
  type: "library",
  group: "@example",
  name: "package",
  version: "1.2.3",
  purl: "pkg:npm/%40example/package@1.2.3",
  "bom-ref": "pkg:npm/%40example/package@1.2.3",
  externalReferences: [{ type: "distribution", hashes: [{ alg: "SHA-512", content: hash }] }],
};
const bom = {
  bomFormat: "CycloneDX",
  metadata: {
    component: { name: "public-ui" },
    tools: { components: [{ name: "pnpm" }] },
  },
  components: [component],
  dependencies: [{ ref: "public-ui", dependsOn: [component["bom-ref"]] }],
};

const manifest = {
  name: "@example/package",
  version: "1.2.3",
  license: "Apache-2.0 OR MIT",
  dist: {
    integrity: `sha512-${Buffer.from(hash, "hex").toString("base64")}`,
  },
};

test("records a declared SPDX expression without changing the lockfile graph", async () => {
  const result = await enrichFrontendSbom(bom, async (name, version) => {
    assert.equal(name, manifest.name);
    assert.equal(version, manifest.version);
    return manifest;
  });
  assert.deepEqual(result.components, [
    { ...component, licenses: [{ expression: manifest.license }] },
  ]);
  assert.deepEqual(result.dependencies, bom.dependencies);
  assert.equal(component.licenses, undefined);
});

test("fails for unexpected package versions and registry integrity", async () => {
  await assert.rejects(
    enrichFrontendSbom(bom, async () => ({ ...manifest, version: "1.2.4" })),
    /registry identity mismatch/,
  );
  await assert.rejects(
    enrichFrontendSbom(bom, async () => ({ ...manifest, dist: { integrity: "sha512-wrong" } })),
    /registry integrity differs/,
  );
});

test("fails for unresolved and newly encountered licenses", async () => {
  for (const license of [undefined, "SEE LICENSE IN LICENSE", "GPL-3.0-only"]) {
    await assert.rejects(
      enrichFrontendSbom(bom, async () => ({ ...manifest, license })),
      /unresolved license declaration/,
    );
  }
});

test("refuses components without locked distribution integrity", async () => {
  await assert.rejects(
    enrichFrontendSbom(
      { ...bom, components: [{ ...component, externalReferences: [] }] },
      async () => assert.fail("registry should not be contacted"),
    ),
    /no locked SHA-512/,
  );
});

test("refuses an empty graph", async () => {
  await assert.rejects(enrichFrontendSbom({ ...bom, components: [] }), /nonempty/);
});
