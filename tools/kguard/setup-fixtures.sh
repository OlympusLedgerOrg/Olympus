#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

# Orion Kernel Guard, milestone 1, build step 1: create the test fixtures the
# enforcement tests need. Runs qualify-host.sh first and changes nothing unless
# it exits 0.
#
#   sudo tools/kguard/setup-fixtures.sh
#
# Creates what is missing and never overwrites: user kguard-work, the folder
# /srv/kguard/protected with secret.txt, and the cgroup
# /sys/fs/cgroup/kguard/workload. Cgroups do not survive a reboot, so run it
# again after each boot. It touches neither the TPM nor the boot settings.

set -euo pipefail
export LC_ALL=C

root="${KGUARD_SYSROOT:-}"
user=kguard-work
protected="$root/srv/kguard/protected"
secret="$protected/secret.txt"
cgroup="$root/sys/fs/cgroup/kguard"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "setup-fixtures: $*" >&2; exit 1; }

[ $# -eq 0 ] || { echo "usage: sudo $0" >&2; exit 64; }

"$here/qualify-host.sh" || die "the host is not qualified, so nothing was created"
[ "$(id -u)" -eq 0 ] || die "run with sudo"

echo
echo "== Fixtures"

if ! id "$user" >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin "$user"
fi
[ "$(id -u "$user")" -ne 0 ] || die "$user has uid 0"
# Any extra group (sudo, docker, disk, tss) could give the workload a way round the guard.
[ "$(id -nG "$user")" = "$user" ] || die "$user is in extra groups: $(id -nG "$user")"
echo "user      $user uid $(id -u "$user"), no extra groups"

for dir in "$root/srv/kguard" "$protected"; do
  [ ! -L "$dir" ] || die "$dir is a symlink"
  [ -d "$dir" ] || install -d -o root -g root -m 0755 "$dir"
  [ "$(stat -c '%U:%G %a' "$dir")" = "root:root 755" ] || die "$dir is not root:root 0755"
done

[ ! -L "$secret" ] || die "$secret is a symlink"
if [ ! -e "$secret" ]; then
  (
    set -o noclobber
    printf 'kguard test secret %s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" > "$secret"
  )
  chmod 0644 "$secret"
fi
# 0644 on purpose: file permissions must allow the read, so only the guard can refuse it.
[ "$(stat -c '%F|%U:%G|%a' "$secret")" = "regular file|root:root|644" ] ||
  die "$secret is not a root:root 0644 regular file"
# A second hard link elsewhere would be a path the milestone 1 folder walk cannot see.
[ "$(stat -c %h "$secret")" -eq 1 ] || die "$secret has more than one hard link"

for dir in "$cgroup" "$cgroup/workload"; do
  [ -d "$dir" ] || mkdir -m 0755 "$dir"
  [ "$(stat -c '%U:%G %a' "$dir")" = "root:root 755" ] || die "$dir is not root:root 0755"
  [ "$(stat -c '%U:%G %a' "$dir/cgroup.procs")" = "root:root 644" ] ||
    die "$dir/cgroup.procs is not root:root 0644"
done
echo "cgroup    $cgroup/workload"

runuser -u "$user" -- cat "$secret" | cmp -s - "$secret" ||
  die "$user cannot read $secret, so a later denial would not prove anything about the guard"
echo "readable  $secret, by $user outside any guarded cgroup"

echo
uuid="$(findmnt -no UUID -T "$protected" || true)"
echo "Values for the guard policy (protection target 0):"
echo "  filesystem UUID  ${uuid:-NOT FOUND; the policy cannot be written without it}"
echo "  inode            $(stat -c %i "$protected")"
echo "  path             ${protected#"$root"}"
echo
echo "Fixtures ready."
