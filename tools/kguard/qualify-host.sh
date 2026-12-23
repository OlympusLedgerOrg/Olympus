#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olympus Contributors
# SPDX-License-Identifier: Apache-2.0

# Orion Kernel Guard, milestone 1, build step 1: is this machine a host the
# guard can run on? Native Ubuntu, a physical TPM, Secure Boot on, BPF LSM on.
#
#   sudo tools/kguard/qualify-host.sh
#
# Read-only. It changes no file, boot setting or TPM state: the only TPM
# commands are tpm2_getcap and tpm2_pcrread. It never clears the TPM, writes
# NV, or creates, loads or evicts a key.
#
# Exit 0  every required check passed
#      1  a required check failed; this machine does not qualify
#      2  nothing failed, but a check could not run or BPF LSM is still off
#      64 usage
#
# A check that cannot run is reported TODO and never counted as a pass.
#
# KGUARD_SYSROOT prefixes every file path, for the tests only. It is labelled
# in the output so a test run cannot be mistaken for a real verdict.

set -uo pipefail
export LC_ALL=C
unset TPM2TOOLS_TCTI

root="${KGUARD_SYSROOT:-}"
tcti="device:/dev/tpmrm0"
failed=0
todo=0

pass() { printf '[PASS] %s: %s\n' "$1" "$2"; }
fail() { printf '[FAIL] %s: %s\n' "$1" "$2"; failed=$((failed + 1)); }
todo() { printf '[TODO] %s: %s\n' "$1" "$2"; todo=$((todo + 1)); }
info() { printf '[INFO] %s: %s\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }

finish() {
  echo
  [ -z "$root" ] || echo "KGUARD_SYSROOT is set: this is a TEST RUN, not a verdict on this machine."
  if [ "$failed" -gt 0 ]; then
    echo "NOT QUALIFIED: $failed check(s) failed. Stop here; no later build step applies to this machine."
    exit 1
  fi
  if [ "$todo" -gt 0 ]; then
    echo "NOT YET QUALIFIED: nothing failed, $todo item(s) to do above. Fix them and run this again."
    exit 2
  fi
  echo "QUALIFIED: native Ubuntu, hardware TPM, Secure Boot and BPF LSM are all confirmed."
  exit 0
}

[ $# -eq 0 ] || { echo "usage: sudo $0" >&2; exit 64; }
if [ -z "$root" ] && [ "$(id -u)" -ne 0 ]; then
  echo "run with sudo: reading the TPM and the kernel config needs root" >&2
  exit 64
fi

echo "== Step 0: the host"

os_id="$(sed -n 's/^ID=//p' "$root/etc/os-release" 2>/dev/null | tr -d '"')"
if [ "$os_id" = ubuntu ]; then pass "Ubuntu" "ID=ubuntu"
else fail "Ubuntu" "os-release ID is '${os_id:-missing}'"; fi

if have systemd-detect-virt; then
  # Prints "none" and exits 1 on bare metal, so read the text, not the status.
  virt="$(systemd-detect-virt 2>/dev/null)"
  if [ "$virt" = none ]; then pass "bare metal" "systemd-detect-virt says none"
  else fail "bare metal" "systemd-detect-virt says '${virt:-nothing}'"; fi
else
  todo "bare metal" "systemd-detect-virt is missing"
fi

if [ ! -r "$root/proc/version" ]; then todo "not WSL" "cannot read /proc/version"
elif grep -qi microsoft "$root/proc/version"; then fail "not WSL" "/proc/version names Microsoft"
else pass "not WSL" "/proc/version does not name Microsoft"; fi

tpm_ready=1
for dev in /dev/tpm0 /dev/tpmrm0; do
  if [ -c "$root$dev" ]; then pass "TPM device" "$dev"
  else fail "TPM device" "$dev is missing"; tpm_ready=0; fi
done

if [ "$tpm_ready" -eq 1 ]; then
  if ! have tpm2_getcap; then
    todo "hardware TPM" "tpm2_getcap is missing: sudo apt install tpm2-tools"
    tpm_ready=0
  elif ! props="$(tpm2_getcap -T "$tcti" properties-fixed 2>&1)"; then
    todo "hardware TPM" "tpm2_getcap failed: $(printf '%s\n' "$props" | tail -n 1)"
    tpm_ready=0
  else
    manufacturer="$(printf '%s\n' "$props" |
      awk '/^TPM2_PT_MANUFACTURER:/ {f = 1; next} f && $1 == "raw:" {print toupper(substr($2, 3)); exit}')"
    vendor="$(printf '%s\n' "$props" |
      awk '/^TPM2_PT_VENDOR_STRING_/ {f = 1; next} f && $1 == "value:" {gsub(/^[^"]*"|"[^"]*$/, ""); printf "%s", $0; f = 0}')"
    # TCG vendor IDs of companies that make physical or firmware PC TPMs. An
    # unlisted ID fails, so swtpm (IBM), Hyper-V (MSFT) and VMware (VMW) do too.
    case "$manufacturer" in
      414D4400) maker=AMD ;;
      41544D4C) maker=Atmel ;;
      4252434D) maker=Broadcom ;;
      49465800) maker=Infineon ;;
      494E5443) maker=Intel ;;
      4E534D20) maker="National Semiconductor" ;;
      4E544300) maker=Nuvoton ;;
      4E545A00) maker=Nationz ;;
      53544D20) maker=STMicroelectronics ;;
      57454300) maker=Winbond ;;
      *) maker="" ;;
    esac
    if [ -n "$maker" ]; then pass "hardware TPM" "$maker, vendor string '$vendor'"
    else fail "hardware TPM" "manufacturer 0x${manufacturer:-?}, vendor string '$vendor' is not a known hardware vendor"; fi
  fi
fi

if ! have mokutil; then
  todo "Secure Boot" "mokutil is missing: sudo apt install mokutil"
else
  sb="$(mokutil --sb-state 2>&1)"
  if printf '%s\n' "$sb" | grep -qi 'validation is disabled'; then
    fail "Secure Boot" "shim is not validating the kernel: $(printf '%s' "$sb" | tr '\n' ' ')"
  elif printf '%s\n' "$sb" | grep -qx 'SecureBoot enabled'; then pass "Secure Boot" "enabled"
  else fail "Secure Boot" "mokutil says '$(printf '%s' "$sb" | tr '\n' ' ')'"; fi
fi

[ "$failed" -eq 0 ] || finish

echo
echo "== BPF LSM"

release="$(uname -r)"
major="${release%%.*}"
minor="${release#*.}"
minor="${minor%%[!0-9]*}"
if [ "$major" -gt 5 ] || { [ "$major" -eq 5 ] && [ "$minor" -ge 7 ]; }; then pass "kernel" "$release"
else fail "kernel" "$release is older than 5.7"; fi

config="$root/boot/config-$release"
if [ -r "$config" ]; then
  for option in CONFIG_BPF_LSM CONFIG_DEBUG_INFO_BTF; do
    if grep -qx "$option=y" "$config"; then pass "kernel config" "$option=y"
    else fail "kernel config" "$option is not set to y"; fi
  done
else
  todo "kernel config" "cannot read /boot/config-$release"
fi

if [ -r "$root/sys/kernel/btf/vmlinux" ]; then pass "kernel BTF" "/sys/kernel/btf/vmlinux"
else fail "kernel BTF" "/sys/kernel/btf/vmlinux is missing"; fi

# bpf_get_current_cgroup_id() only means something on the unified hierarchy.
cgroup_fs="$(stat -f -c %T "$root/sys/fs/cgroup" 2>/dev/null)"
if [ "$cgroup_fs" = cgroup2fs ]; then pass "cgroup v2" "/sys/fs/cgroup"
else fail "cgroup v2" "/sys/fs/cgroup is '${cgroup_fs:-missing}'"; fi

# Shows the active mode in brackets, for example "none [integrity] confidentiality".
if [ ! -r "$root/sys/kernel/security/lockdown" ]; then
  todo "lockdown" "cannot read /sys/kernel/security/lockdown"
elif grep -qF '[confidentiality]' "$root/sys/kernel/security/lockdown"; then
  fail "lockdown" "confidentiality mode stops BPF reading kernel memory"
else
  pass "lockdown" "$(cat "$root/sys/kernel/security/lockdown")"
fi

if ! lsm="$(cat "$root/sys/kernel/security/lsm" 2>/dev/null)" || [ -z "$lsm" ]; then
  todo "bpf in LSM list" "cannot read /sys/kernel/security/lsm"
else
  case ",$lsm," in
    *,bpf,*) pass "bpf in LSM list" "$lsm" ;;
    *)
      todo "bpf in LSM list" "active list is $lsm"
      echo "       1. sudoedit /etc/default/grub and, inside the GRUB_CMDLINE_LINUX quotes, keep what is"
      echo "          there and add (or replace an existing lsm= with):  lsm=$lsm,bpf"
      echo "          lsm= replaces the whole list, so leaving out apparmor would turn AppArmor off."
      echo "       2. sudo update-grub && sudo reboot"
      ;;
  esac
fi

echo
echo "== For later steps (no effect on the verdict)"

if grep -qsx CONFIG_IMA_READ_POLICY=y "$config"; then info "CONFIG_IMA_READ_POLICY" "yes"
else info "CONFIG_IMA_READ_POLICY" "not confirmed; the daemon could only hash /etc/ima/ima-policy"; fi

if [ "$tpm_ready" -eq 1 ]; then
  if curves="$(tpm2_getcap -T "$tcti" ecc-curves 2>/dev/null)"; then
    if printf '%s\n' "$curves" | grep -q '^TPM2_ECC_NIST_P256:'; then info "TPM P-256" "supported"
    else info "TPM P-256" "not listed; the attestation key would need RSA"; fi
  else
    info "TPM P-256" "could not be read"
  fi
  if handles="$(tpm2_getcap -T "$tcti" handles-persistent 2>/dev/null)"; then
    info "persistent handles already in use" "$(printf '%s' "${handles:-none}" | tr '\n' ' ')"
  else
    info "persistent handles already in use" "could not be read"
  fi
  if pcrs="$(tpm2_pcrread -T "$tcti" sha256:8,9 2>/dev/null)"; then
    for pcr in 8 9; do
      value="$(printf '%s\n' "$pcrs" | awk -F: -v n="$pcr" '{gsub(/[ \t]/, "")} $1 == n {print $2}')"
      case "$value" in
        "") info "PCR $pcr" "no SHA-256 value returned" ;;
        *[!0x]*) info "PCR $pcr" "extended, so GRUB measured something into it" ;;
        *) info "PCR $pcr" "all zeros: GRUB is not measuring into it" ;;
      esac
    done
  else
    info "PCRs 8 and 9" "could not be read"
  fi
fi

finish
