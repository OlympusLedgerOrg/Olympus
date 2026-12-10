#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Make sure apt on a GitHub-hosted Ubuntu runner can see the Ubuntu archive.
#
# Runner image ubuntu-26.04 20261207.23 shipped without any Ubuntu archive
# entry in its apt sources: `apt-get update` fetched only
# packages.microsoft.com, so every `apt-get install` of the Tauri build deps
# failed with "Unable to locate package libwebkit2gtk-4.1-dev" (PR #2065,
# job 148833951534). Image 20261129.15 lists the archive through
# `mirror+file:/etc/apt/apt-mirrors.txt` and works.
#
# If the archive is already configured this script does nothing. Otherwise it
# adds the archive (Azure mirror, the one the images use) and the security
# pocket, signed by the stock Ubuntu archive keyring. Run it with sudo before
# `apt-get update`.
set -euo pipefail

if grep -Eqs 'archive\.ubuntu\.com|ports\.ubuntu\.com|apt-mirrors\.txt' \
  /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; then
  echo "apt sources already include the Ubuntu archive; nothing to do"
  exit 0
fi

# shellcheck disable=SC1091
. /etc/os-release
codename="${VERSION_CODENAME:?VERSION_CODENAME missing from /etc/os-release}"
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
if [ ! -s "$keyring" ]; then
  echo "::error::Ubuntu archive missing from apt sources and $keyring not found" >&2
  exit 1
fi

echo "::warning::Runner image has no Ubuntu archive in its apt sources; adding it for $codename"
cat > /etc/apt/sources.list.d/ubuntu-archive-fallback.sources <<EOF
Types: deb
URIs: http://azure.archive.ubuntu.com/ubuntu/
Suites: ${codename} ${codename}-updates ${codename}-backports
Components: main restricted universe multiverse
Signed-By: ${keyring}

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: ${codename}-security
Components: main restricted universe multiverse
Signed-By: ${keyring}
EOF
