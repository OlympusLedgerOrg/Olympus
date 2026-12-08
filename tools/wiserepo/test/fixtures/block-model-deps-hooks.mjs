// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

// Module-resolution hooks that make wiserepo's two runtime dependencies
// unresolvable, reproducing a checkout where `npm install` was never run in
// `tools/wiserepo`. Used by `test/no-model-deps.test.mjs` to prove the no-model
// commands do not need them. Failing with ERR_MODULE_NOT_FOUND (rather than a
// generic Error) is deliberate: it is the exact code Node raises for a missing
// package, so the CLI is exercised against the real failure shape.

const BLOCKED = new Set(["@modelcontextprotocol/sdk", "undici"]);

function isBlocked(specifier) {
  for (const pkg of BLOCKED) {
    if (specifier === pkg || specifier.startsWith(`${pkg}/`)) return true;
  }
  return false;
}

export async function resolve(specifier, context, next) {
  if (isBlocked(specifier)) {
    const err = new Error(
      `Cannot find package '${specifier}' (blocked by block-model-deps-hooks.mjs)`,
    );
    err.code = "ERR_MODULE_NOT_FOUND";
    throw err;
  }
  return next(specifier, context);
}
