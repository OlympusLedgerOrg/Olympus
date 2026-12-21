#!/usr/bin/env bash
# Verify Olympus release artifacts in layered mode:
#   level 1: local SHA256SUMS only
#   level 2: GitHub artifact provenance attestations
#   level 3: SBOM provenance plus CycloneDX SBOM attestation verification
#   level 4: caller-provided Olympus commitment check
#
# Attestations are pinned to the workflow that signs the channel's builds and
# to the ref that workflow ran on, not only to the repository: a preview
# installer (signed by tauri-preview.yml on a preview-v* tag) or a
# workflow_dispatch build of tauri-release.yml (signed on a branch ref) does not
# verify as a release, whatever its file name says.

set -euo pipefail

REPO="${GITHUB_REPOSITORY:-OlympusLedgerOrg/Olympus}"
DIR="."
LEVEL="1"
CHECKSUM_FILE=""
CHANNEL="release"
TAG=""

usage() {
  cat <<'EOF'
Usage: scripts/verify-release.sh [--dir DIR] [--repo OWNER/REPO] [--level 1|2|3|4] [--checksums FILE]
                                 [--channel release|preview] [--tag TAG]

Levels:
  1  Verify SHA256SUMS locally. This is fully offline.
  2  Also verify GitHub artifact provenance attestations with gh.
  3  Also require the release CycloneDX SBOMs and verify their attestations with gh.
  4  Also run OLYMPUS_RELEASE_PROOF_CMD, if configured.

Levels 2 and 3 accept an attestation only when its signing certificate names
the channel's workflow and a ref that workflow publishes from:
  release  .github/workflows/tauri-release.yml on a v* tag (the default)
  preview  .github/workflows/tauri-preview.yml on a preview-v* tag, or on a
           branch for a preview published from a manual dispatch
--tag also pins the attestation's source ref to refs/tags/TAG exactly; the tag
must belong to the channel (v... for release, preview-v... for preview).

For level 4, set OLYMPUS_RELEASE_PROOF_CMD to the exact command that verifies
the release manifest commitment for your deployment.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir)
      DIR="${2:?missing --dir value}"
      shift 2
      ;;
    --repo)
      REPO="${2:?missing --repo value}"
      shift 2
      ;;
    --level)
      LEVEL="${2:?missing --level value}"
      shift 2
      ;;
    --checksums)
      CHECKSUM_FILE="${2:?missing --checksums value}"
      shift 2
      ;;
    --channel)
      CHANNEL="${2:?missing --channel value}"
      shift 2
      ;;
    --tag)
      TAG="${2:?missing --tag value}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$LEVEL" in
  1|2|3|4) ;;
  *)
    echo "--level must be 1, 2, 3, or 4" >&2
    exit 2
    ;;
esac

if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
  echo "--repo must be OWNER/REPO" >&2
  exit 2
fi

# Signer identity: the certificate SubjectAlternativeName GitHub's Sigstore
# issuance writes, https://github.com/OWNER/REPO/<workflow path>@<ref>.
repo_re="$(printf '%s' "$REPO" | sed 's/\./\\./g')"
case "$CHANNEL" in
  release)
    SIGNER_WORKFLOW=".github/workflows/tauri-release.yml"
    REF_RE='refs/tags/v[^/@]+'
    TAG_PREFIX="v"
    ;;
  preview)
    SIGNER_WORKFLOW=".github/workflows/tauri-preview.yml"
    REF_RE='refs/(tags/preview-v[^/@]+|heads/[^@]+)'
    TAG_PREFIX="preview-v"
    ;;
  *)
    echo "--channel must be release or preview" >&2
    exit 2
    ;;
esac
workflow_re="$(printf '%s' "$SIGNER_WORKFLOW" | sed 's/\./\\./g')"
CERT_IDENTITY_RE="^https://github\\.com/${repo_re}/${workflow_re}@${REF_RE}\$"

SOURCE_REF_ARGS=()
if [ -n "$TAG" ]; then
  case "$TAG" in
    "$TAG_PREFIX"*) ;;
    *)
      echo "--tag $TAG is not a $CHANNEL tag (expected ${TAG_PREFIX}...)" >&2
      exit 2
      ;;
  esac
  if [ "$CHANNEL" = "release" ] && [ "${TAG#preview-}" != "$TAG" ]; then
    echo "--tag $TAG is not a release tag" >&2
    exit 2
  fi
  if ! printf '%s' "$TAG" | grep -Eq '^[A-Za-z0-9._+-]+$'; then
    echo "--tag contains characters a release tag never has: $TAG" >&2
    exit 2
  fi
  SOURCE_REF_ARGS=(--source-ref "refs/tags/$TAG")
fi

verify_attestations() {
  while IFS= read -r artifact; do
    [ -n "$artifact" ] || continue
    gh attestation verify "$artifact" \
      --repo "$REPO" \
      --cert-identity-regex "$CERT_IDENTITY_RE" \
      ${SOURCE_REF_ARGS[@]+"${SOURCE_REF_ARGS[@]}"} \
      --deny-self-hosted-runners
  done < <(artifact_files)
}

# `gh attestation verify` defaults to the SLSA provenance predicate. The
# CycloneDX SBOM attestations therefore need an explicit predicate type, and
# their predicates must be the SBOM documents in this download — not merely
# some SBOM the workflow once attested for the same installer.
verify_sbom_attestations() {
  local sbom_files=("$@")
  local checked=0
  while IFS= read -r artifact; do
    [ -n "$artifact" ] || continue
    checked=$((checked + 1))
    local installer_sboms=("${sbom_files[@]}")
    if [ "$asset_format" = "olympus-release-assets/v2" ]; then
      local target="${artifact##*/}"
      target="${target%%--*}"
      installer_sboms=()
      for sbom_file in "${sbom_files[@]}"; do
        case "${sbom_file##*/}" in
          "$target--olympus-desktop.cdx.json"|public-ui.cdx.json) installer_sboms+=("$sbom_file") ;;
        esac
      done
      if [ "${#installer_sboms[@]}" -ne 2 ]; then
        echo "level 3 has no target-specific SBOM for $artifact" >&2
        exit 1
      fi
    fi
    local attestation_json
    attestation_json="$(
      gh attestation verify "$artifact" \
        --repo "$REPO" \
        --cert-identity-regex "$CERT_IDENTITY_RE" \
        ${SOURCE_REF_ARGS[@]+"${SOURCE_REF_ARGS[@]}"} \
        --deny-self-hosted-runners \
        --predicate-type "https://cyclonedx.org/bom" \
        --format json
    )"
    printf '%s' "$attestation_json" | node -e '
      const fs = require("fs");
      const canonical = (value) => {
        if (Array.isArray(value)) return value.map(canonical);
        if (value && typeof value === "object") {
          return Object.fromEntries(
            Object.keys(value).sort().map((key) => [key, canonical(value[key])]),
          );
        }
        return value;
      };
      const encode = (value) => JSON.stringify(canonical(value));
      const verified = JSON.parse(fs.readFileSync(0, "utf8"));
      const predicates = new Set(
        verified.map((entry) =>
          encode(entry?.verificationResult?.statement?.predicate),
        ),
      );
      for (const sbomPath of process.argv.slice(1)) {
        const sbom = JSON.parse(fs.readFileSync(sbomPath, "utf8"));
        if (!predicates.has(encode(sbom))) {
          console.error(
            `no verified CycloneDX attestation predicate matches ${sbomPath}`,
          );
          process.exit(1);
        }
      }
    ' "${installer_sboms[@]}"
  done < <(installer_files)
  # A checksum file that lists no installer would otherwise make this loop a
  # no-op and let level 3 report success without checking a single predicate.
  if [ "$checked" -eq 0 ]; then
    echo "level 3 checked no installer: $CHECKSUM_FILE lists no installer to match against the CycloneDX attestations" >&2
    exit 1
  fi
}

cd "$DIR"

if [ -z "$CHECKSUM_FILE" ]; then
  CHECKSUM_FILE="SHA256SUMS"
fi
if [ ! -f "$CHECKSUM_FILE" ]; then
  echo "missing checksum file: $CHECKSUM_FILE" >&2
  exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

while read -r digest path; do
  [ -n "${digest:-}" ] || continue
  [ "${digest#\#}" = "$digest" ] || continue
  path="${path#\*}"
  candidate="$path"
  if [ ! -f "$candidate" ]; then
    base="$(basename "$path")"
    candidate="$base"
  fi
  if [ ! -f "$candidate" ]; then
    found="$(find . -type f -name "$(basename "$path")" | head -n 2)"
    if [ "$(printf '%s\n' "$found" | sed '/^$/d' | wc -l | tr -d ' ')" = "1" ]; then
      candidate="$(printf '%s\n' "$found" | sed '/^$/d')"
    fi
  fi
  if [ ! -f "$candidate" ]; then
    echo "missing artifact for checksum entry: $path" >&2
    exit 1
  fi
  printf '%s  %s\n' "$digest" "$candidate" >> "$tmp"
done < "$CHECKSUM_FILE"

sha256sum -c "$tmp"
echo "level 1 ok: checksums verified"

artifact_files() {
  # SHA256SUMS is the only staged file that is not itself an attestation
  # subject. In particular, the SBOMs are provenance subjects: excluding
  # them would let a replaced SBOM pass on the installers' attestations.
  sed -E 's/^[0-9a-fA-F]{64}  //' "$tmp" \
    | grep -Ev '(^|/)SHA256SUMS$' \
    | sort -u
}

installer_files() {
  artifact_files | grep -Ev '(^|/)(RELEASE_ASSETS\.json|.*\.cdx\.json)$'
}

if [ "$LEVEL" -ge 2 ]; then
  command -v gh >/dev/null 2>&1 || {
    echo "level 2 requires GitHub CLI (gh)" >&2
    exit 1
  }
  verify_attestations
  echo "level 2 ok: GitHub attestations verified (signer ${SIGNER_WORKFLOW}, ${CHANNEL} ref)"
fi

if [ "$LEVEL" -ge 3 ]; then
  # Select the layout from the checksummed, provenance-verified manifest.
  checked_file() {
    local matches
    matches="$(artifact_files | awk -F/ -v name="$1" '$NF == name')"
    if [ -z "$matches" ] || [ "$(printf '%s\n' "$matches" | wc -l | tr -d ' ')" != "1" ]; then
      echo "level 3 requires exactly one checksummed $1" >&2
      return 1
    fi
    printf '%s\n' "$matches"
  }

  manifest_path="$(checked_file RELEASE_ASSETS.json)"
  asset_format="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).format)' "$manifest_path")"
  case "$asset_format" in
    olympus-release-assets/v1) sbom_names=(olympus-desktop.cdx.json public-ui.cdx.json) ;;
    olympus-release-assets/v2)
      sbom_names=(public-ui.cdx.json)
      for target in x86_64-pc-windows-msvc x86_64-apple-darwin aarch64-apple-darwin x86_64-unknown-linux-gnu; do
        sbom_names+=("$target--olympus-desktop.cdx.json")
      done
      ;;
    *) echo "unsupported release manifest format: $asset_format" >&2; exit 1 ;;
  esac

  sbom_files=()
  for sbom_name in "${sbom_names[@]}"; do
    sbom_path="$(checked_file "$sbom_name")"
    node -e '
      const sbom = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
      const name = process.argv[2];
      if (sbom.bomFormat !== "CycloneDX") process.exit(1);
      if (name.includes("--")) {
        const target = name.split("--")[0];
        const triples = (sbom.metadata?.properties ?? []).filter(p => p.name === "cdx:rustc:sbom:target:triple");
        if (sbom.metadata?.component?.name !== "olympus-desktop" ||
            triples.length !== 1 || triples[0].value !== target) process.exit(1);
      }
    ' "$sbom_path" "$sbom_name" || {
      echo "level 3 SBOM is invalid for its target: $sbom_path" >&2
      exit 1
    }
    sbom_files+=("$sbom_path")
  done
  verify_sbom_attestations "${sbom_files[@]}"
  echo "level 3 ok: SBOM provenance and CycloneDX attestations verified"
fi

if [ "$LEVEL" -ge 4 ]; then
  if [ -z "${OLYMPUS_RELEASE_PROOF_CMD:-}" ]; then
    echo "level 4 requires OLYMPUS_RELEASE_PROOF_CMD" >&2
    exit 1
  fi
  bash -lc "$OLYMPUS_RELEASE_PROOF_CMD"
  echo "level 4 ok: Olympus release commitment check passed"
fi
