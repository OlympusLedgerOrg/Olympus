#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0

import { readFileSync, writeFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

// Exact declarations observed in the frontend lockfile inventory. Recognition
// here records the SPDX expression; it does not discharge redistribution
// obligations (particularly for MPL-2.0 and CC-BY-4.0). A new expression needs
// explicit license review before it is added.
const recognizedExpressions = new Set([
  "Apache-2.0",
  "Apache-2.0 OR MIT",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "BlueOak-1.0.0",
  "CC-BY-4.0",
  "ISC",
  "MIT",
  "MPL-2.0",
  "PSF-2.0",
  "Python-2.0",
]);

const concurrency = 12;

async function fetchManifest(name, version) {
  const url = new URL(
    `${encodeURIComponent(name)}/${encodeURIComponent(version)}`,
    "https://registry.npmjs.org/",
  );
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const response = await fetch(url, {
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (!response.ok) {
        throw new Error(`Registry returned HTTP ${response.status}`);
      }
      return await response.json();
    } catch (error) {
      if (attempt === 3) throw error;
      await delay(attempt * 500);
    }
  }
}

async function enrichComponent(component, getManifest) {
  const name = component.group ? `${component.group}/${component.name}` : component.name;
  const version = component.version;
  const identity = `${name}@${version}`;
  if (
    typeof name !== "string" ||
    !/^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i.test(name) ||
    typeof version !== "string" ||
    !/^[0-9][a-z0-9.+-]*$/i.test(version) ||
    !component.purl?.startsWith("pkg:npm/")
  ) {
    throw new Error(`Invalid npm component identity: ${identity}`);
  }

  const hashes = (component.externalReferences ?? [])
    .filter((reference) => reference.type === "distribution")
    .flatMap((reference) => reference.hashes ?? [])
    .filter((hash) => hash.alg === "SHA-512" && /^[0-9a-f]{128}$/i.test(hash.content));
  if (hashes.length === 0) {
    throw new Error(`${identity}: no locked SHA-512 distribution hash`);
  }

  const manifest = await getManifest(name, version);
  if (manifest.name !== name || manifest.version !== version) {
    throw new Error(`${identity}: registry identity mismatch`);
  }

  const integrity = (manifest.dist?.integrity ?? "").split(/\s+/);
  if (
    !hashes.every((hash) =>
      integrity.includes(`sha512-${Buffer.from(hash.content, "hex").toString("base64")}`),
    )
  ) {
    throw new Error(`${identity}: registry integrity differs from lockfile`);
  }

  const expression = typeof manifest.license === "string" ? manifest.license.trim() : "";
  if (!recognizedExpressions.has(expression)) {
    throw new Error(
      `${identity}: unresolved license declaration ${JSON.stringify(manifest.license)}`,
    );
  }
  return { ...component, licenses: [{ expression }] };
}

export async function enrichFrontendSbom(bom, getManifest = fetchManifest) {
  if (
    bom.bomFormat !== "CycloneDX" ||
    bom.metadata?.component?.name !== "public-ui" ||
    !bom.metadata?.tools?.components?.some((tool) => tool.name === "pnpm") ||
    !Array.isArray(bom.components) ||
    bom.components.length === 0
  ) {
    throw new Error("Expected a nonempty pnpm CycloneDX public-ui SBOM");
  }

  const components = [];
  // Keep the lockfile graph and references intact, including optional platform
  // packages, and bound registry concurrency. No platform install is needed.
  for (let offset = 0; offset < bom.components.length; offset += concurrency) {
    const batch = bom.components.slice(offset, offset + concurrency);
    components.push(
      ...(await Promise.all(batch.map((component) => enrichComponent(component, getManifest)))),
    );
  }
  return { ...bom, components };
}

async function main() {
  const [filename, ...extra] = process.argv.slice(2);
  if (!filename || extra.length) {
    throw new Error("Usage: node scripts/enrich-frontend-sbom.mjs <public-ui.cdx.json>");
  }

  const bom = JSON.parse(readFileSync(filename, "utf8"));
  const enriched = await enrichFrontendSbom(bom);
  writeFileSync(filename, JSON.stringify(enriched, null, 2) + "\n");
  console.log(`Recorded declared licenses for ${enriched.components.length} lockfile components.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
