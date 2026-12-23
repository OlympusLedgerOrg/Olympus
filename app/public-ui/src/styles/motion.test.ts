// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

// A computed specifier keeps Node's types out of the browser tsconfig, and
// Vitest blanks imported CSS, so the file is read from disk.
const NODE_FS = "node:fs";
const { readFileSync } = (await import(/* @vite-ignore */ NODE_FS)) as {
  readFileSync: (path: string, encoding: "utf8") => string;
};
const css = readFileSync("src/styles/motion.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
const GUARD = "@media (prefers-reduced-motion: no-preference) {";
const start = css.indexOf(GUARD) + GUARD.length;
const end = css.indexOf("\n}\n", start);
const guarded = css.slice(start, end);
const outside = css.slice(0, start - GUARD.length) + css.slice(end + 2);

describe("status animations", () => {
  it("run only when the user has not asked for reduced motion", () => {
    expect(guarded.match(/animation:/g)).toHaveLength(7);
    // Outside the guard there are keyframes, which do nothing by themselves.
    expect(outside).not.toMatch(/animation/);
  });

  it("run only in the GLITCH skin", () => {
    const selectors = [...guarded.matchAll(/([^{}]+)\{/g)].map((m) => m[1].trim());
    expect(selectors).toHaveLength(7);
    for (const selector of selectors) expect(selector).toMatch(/^html\.skin-glitch /);
  });

  it("never touch the verdict's words", () => {
    expect(guarded).not.toMatch(/h2(?! )|proof-valid-badge|proof-subtitle|proof-headline/);
  });
});
