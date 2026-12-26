// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { build, normalizePath } from "vite";

const here = new URL(".", import.meta.url);
const require = createRequire(new URL("../package.json", here));
const verifierRoot = fileURLToPath(new URL("../../../verifiers/javascript/", here)).replaceAll(
  "\\",
  "/",
);
// Build the same bytes when invoked from a test runner or a shell.
process.env.NODE_ENV = "production";
const output = await build({
  mode: "production",
  configFile: false,
  root: fileURLToPath(new URL("../", here)),
  // Resolve the standalone verifier's direct imports from the existing
  // locked frontend packages. Do not alias imports inside dependencies.
  plugins: [
    {
      name: "public-verifier-deps",
      enforce: "pre",
      resolveId(source, importer) {
        if (
          importer?.replaceAll("\\", "/").startsWith(verifierRoot) &&
          source.startsWith("@noble/")
        ) {
          // require.resolve gives backslash paths on Windows, while Vite's own
          // resolver (used for main.mjs's imports) gives forward slashes. Two
          // ids for one file bundle it twice and change the script bytes, so
          // return the id in Vite's normalised form.
          return normalizePath(require.resolve(source));
        }
      },
    },
  ],
  build: {
    write: false,
    minify: true,
    sourcemap: false,
    lib: {
      entry: fileURLToPath(new URL("main.mjs", here)),
      formats: ["iife"],
      name: "OlympusPublicVerify",
    },
  },
});
const files = (Array.isArray(output) ? output : [output]).flatMap((x) => x.output);
if (files.length !== 1 || files[0].type !== "chunk")
  throw new Error("Expected a single self-contained script");
const script = files[0].code;
if (/<\/script/i.test(script)) throw new Error("Unexpected script terminator");
const hash = createHash("sha256").update(script).digest("base64");
// Git may check text out with CRLF (core.autocrlf on Windows). .gitattributes
// pins these inputs and the generated page to LF; also normalise here so the
// bytes, and the CSP hash of the emitted script, never depend on the checkout.
const lf = (text) => text.replace(/\r\n?/g, "\n");
const template = lf(await readFile(new URL("page.html", here), "utf8"));
const licensePaths = [
  "../../../LICENSE",
  "../../../NOTICE",
  "../node_modules/@noble/hashes/LICENSE",
  "../node_modules/@noble/post-quantum/LICENSE",
];
const notices = (
  await Promise.all(licensePaths.map(async (p) => lf(await readFile(new URL(p, here), "utf8"))))
)
  .join("\n\n")
  .replaceAll("&", "&amp;")
  .replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;");
const html = template
  .replace("__SCRIPT_HASH__", "sha256-" + hash)
  .replace("__NOTICES__", () => notices)
  .replace(/<script>\s*__SCRIPT__;?\s*<\/script>/, () => "<script>" + script + "</script>");
const dest = new URL("../../../docs/verify/index.html", here);
if (/\r/.test(html)) throw new Error("Generated public verify page contains CR");
if (process.argv.includes("--check")) {
  const committed = await readFile(dest, "utf8");
  if (committed !== html) {
    let at = 0;
    while (at < html.length && committed[at] === html[at]) at++;
    const hint = /\r/.test(committed) ? " (committed copy has CR line endings)" : "";
    // A different CSP hash means the bundled script itself differs; show where.
    // The page has exactly one inline script, written by this builder as
    // "<script>" + script + "</script>"; slice it out by those exact markers.
    const scriptOf = (page) => {
      const start = page.indexOf("<script>") + "<script>".length;
      const end = page.lastIndexOf("</script>");
      return start >= "<script>".length && end >= start ? page.slice(start, end) : "";
    };
    const old = scriptOf(committed);
    let s = 0;
    while (s < script.length && old[s] === script[s]) s++;
    const near = (text) => JSON.stringify(text.slice(Math.max(0, s - 80), s + 160));
    throw new Error(
      "Generated public verify page differs at character " +
        at +
        hint +
        "; built script sha256-" +
        hash +
        (s < Math.max(script.length, old.length)
          ? " differs from the committed script at offset " +
            s +
            "\n  committed: " +
            near(old) +
            "\n  built:     " +
            near(script)
          : ""),
    );
  }
} else await writeFile(dest, html);
console.log("Static verifier:", Buffer.byteLength(html), "bytes; CSP script hash:", hash);
