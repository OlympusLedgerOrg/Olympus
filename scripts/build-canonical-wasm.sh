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
dest="$repo/app/public-ui/src/wasm/olympus-canonical"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

command -v wasm-pack >/dev/null || {
  echo "wasm-pack not found: cargo install wasm-pack --locked" >&2
  exit 2
}

out="$dest"
tmp_out=""
lock=""
cleanup() {
  [[ -n "$tmp_out" ]] && rm -rf "$tmp_out"
  [[ -n "$lock" ]] && rmdir "$lock"
  return 0
}
trap cleanup EXIT
if [[ "${1:-}" == "--check" ]]; then
  tmp_out="$(mktemp -d)"
  out="$tmp_out"
fi

# Build from a fixed path, not from wherever the repo is checked out. The
# crate is its own workspace and olympus-crypto sits outside it, so cargo
# hashes olympus-crypto's absolute source path into its symbol names; a
# build in another checkout (CI's, say) would differ byte-for-byte. Copy just
# the crates it needs and the toolchain pin to one fixed directory.
build="/tmp/olympus-canonical-wasm-build"
# One build at a time: a second run (another worktree, say) would otherwise
# replace the shared tree between this run's copy and its wasm-pack call.
# mkdir is atomic and portable (macOS has no flock). Held until exit.
if ! mkdir "$build.lock" 2>/dev/null; then
  echo "waiting for $build.lock (another build is running; remove it if none is)" >&2
  until mkdir "$build.lock" 2>/dev/null; do sleep 2; done
fi
lock="$build.lock"
rm -rf "$build"
mkdir -p "$build/crates"
tar -C "$repo" --exclude=target -cf - \
  rust-toolchain.toml \
  crates/olympus-canonical-wasm crates/olympus-crypto \
  crates/babyjubjub-permissive crates/light-poseidon |
  tar -C "$build" -xf -

export RUSTFLAGS="--remap-path-prefix=$build=/olympus --remap-path-prefix=$cargo_home=/cargo"
wasm-pack build "$build/crates/olympus-canonical-wasm" --release --target web --no-pack --out-dir "$out"
# wasm-pack writes a `*` .gitignore; the build is committed on purpose.
rm -f "$out/.gitignore"
# The repo's license-header check covers .js/.ts; stamp the generated glue
# here so a rebuild stays byte-identical to what is committed.
for f in "$out"/*.js "$out"/*.d.ts; do
  { printf '// SPDX-License-Identifier: Apache-2.0\n'; cat "$f"; } >"$f.tmp" && mv "$f.tmp" "$f"
done

if [[ -n "$tmp_out" ]]; then
  if ! diff -r "$dest" "$out"; then
    echo "committed canonical-JSON WASM differs from a fresh build; run scripts/build-canonical-wasm.sh" >&2
    echo "(only the wasm \"producers\" section differs? wasm-pack must use the prebuilt wasm-bindgen" >&2
    echo " release it downloads; a cargo-installed one records other walrus/version strings)" >&2
    exit 1
  fi
  echo "canonical-JSON WASM matches its source"
fi
