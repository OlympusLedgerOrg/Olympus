#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build crates/olympus-canonical-wasm into app/public-ui/src/wasm/olympus-canonical.
#
# The output is committed so a UI build needs no Rust toolchain. It must be
# reproducible from source with the pinned toolchain (rust-toolchain.toml) and
# the crate's pinned wasm-bindgen, so absolute build paths are remapped out of
# the panic-location strings and wasm-opt is off (Cargo.toml metadata).
#
#   scripts/build-canonical-wasm.sh          rebuild in place
#   scripts/build-canonical-wasm.sh --check  rebuild to a temp dir, fail on drift
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate="$repo/crates/olympus-canonical-wasm"
dest="$repo/app/public-ui/src/wasm/olympus-canonical"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

command -v wasm-pack >/dev/null || {
  echo "wasm-pack not found: cargo install wasm-pack --locked" >&2
  exit 2
}

out="$dest"
if [[ "${1:-}" == "--check" ]]; then
  out="$(mktemp -d)"
  trap 'rm -rf "$out"' EXIT
fi

export RUSTFLAGS="--remap-path-prefix=$repo=/olympus --remap-path-prefix=$cargo_home=/cargo"
wasm-pack build "$crate" --release --target web --no-pack --out-dir "$out"
# wasm-pack writes a `*` .gitignore; the build is committed on purpose.
rm -f "$out/.gitignore"
# The repo's license-header check covers .js/.ts; stamp the generated glue
# here so a rebuild stays byte-identical to what is committed.
for f in "$out"/*.js "$out"/*.d.ts; do
  { printf '// SPDX-License-Identifier: Apache-2.0\n'; cat "$f"; } >"$f.tmp" && mv "$f.tmp" "$f"
done

if [[ "$out" != "$dest" ]]; then
  if ! diff -r "$dest" "$out"; then
    echo "committed canonical-JSON WASM differs from a fresh build; run scripts/build-canonical-wasm.sh" >&2
    exit 1
  fi
  echo "canonical-JSON WASM matches its source"
fi
