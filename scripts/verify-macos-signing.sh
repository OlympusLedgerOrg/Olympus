#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Verify that a tagged macOS release bundle is Developer ID signed by the
# expected team, uses the hardened runtime, is notarized, and carries a
# stapled ticket. Run by tauri-release.yml on v* tags after tauri-action, so a
# missing or broken Apple credential fails the release instead of shipping an
# unsigned bundle (the same fail-closed contract as the Windows Authenticode
# leg).
#
# It checks the app inside each artifact that is actually uploaded: the
# updater's .app.tar.gz and the .dmg installer, rather than the .app left in
# the build tree.
#
# Usage: scripts/verify-macos-signing.sh <bundle-dir> <apple-team-id>
#   <bundle-dir>  target/<triple>/release/bundle (holds dmg/ and macos/)

set -euo pipefail

fail() {
  echo "macOS signing check failed: $*" >&2
  exit 1
}

[ "$#" -eq 2 ] || {
  echo "usage: $0 <bundle-dir> <apple-team-id>" >&2
  exit 2
}
BUNDLE_DIR="$1"
TEAM_ID="$2"

printf '%s' "$TEAM_ID" | grep -Eq '^[A-Z0-9]{10}$' \
  || fail "APPLE_TEAM_ID must be a 10-character Apple team identifier"

only_one() {
  # only_one <description> <glob results...>
  local what="$1"
  shift
  local found=()
  local candidate
  for candidate in "$@"; do
    [ -e "$candidate" ] && found+=("$candidate")
  done
  [ "${#found[@]}" -eq 1 ] || fail "expected exactly one ${what}, found ${#found[@]}"
  printf '%s\n' "${found[0]}"
}

verify_app() {
  local app="$1" label="$2" details assessment
  [ -d "$app" ] || fail "$label: $app is not an app bundle"

  codesign --verify --deep --strict --verbose=2 "$app" \
    || fail "$label: code signature does not verify"

  details="$(codesign --display --verbose=4 "$app" 2>&1)" \
    || fail "$label: cannot read code signature"
  grep -q '^Authority=Developer ID Application: ' <<<"$details" \
    || fail "$label: not signed with a Developer ID Application certificate"
  [ "$(sed -n 's/^TeamIdentifier=//p' <<<"$details")" = "$TEAM_ID" ] \
    || fail "$label: signed by a team other than APPLE_TEAM_ID"
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-fA-F]+\([^)]*runtime[^)]*\)' <<<"$details" \
    || fail "$label: hardened runtime is not enabled"

  assessment="$(spctl --assess --type execute --verbose=4 "$app" 2>&1)" \
    || fail "$label: Gatekeeper rejects the app"
  grep -q 'source=Notarized Developer ID' <<<"$assessment" \
    || fail "$label: Gatekeeper accepts it, but not as notarized"

  xcrun stapler validate "$app" \
    || fail "$label: no valid stapled notarization ticket"

  echo "ok: $label is signed by team $TEAM_ID, notarized and stapled"
}

tarball="$(only_one "updater .app.tar.gz" "$BUNDLE_DIR"/macos/*.app.tar.gz)"
dmg="$(only_one ".dmg installer" "$BUNDLE_DIR"/dmg/*.dmg)"

work="$(mktemp -d)"
mount_point="$work/dmg"
mounted=""
cleanup() {
  if [ -n "$mounted" ]; then
    hdiutil detach "$mount_point" -force >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

mkdir "$work/tarball"
# Read the archive from stdin: GNU tar takes a "C:" in a file argument for a
# remote host, which breaks the stub-tool test on Windows runners.
tar -xzf - -C "$work/tarball" <"$tarball"
tarball_app="$(only_one ".app in $(basename "$tarball")" "$work/tarball"/*.app)"
verify_app "$tarball_app" "$(basename "$tarball")"

mkdir "$mount_point"
hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$mount_point" "$dmg" >/dev/null \
  || fail "cannot mount $(basename "$dmg")"
mounted=1
dmg_app="$(only_one ".app in $(basename "$dmg")" "$mount_point"/*.app)"
verify_app "$dmg_app" "$(basename "$dmg")"
