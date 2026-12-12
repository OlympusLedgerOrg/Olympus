#!/usr/bin/env bash
# firewall-peer-mac.sh — Lock Olympus ports on a macOS buddy node.
#
# SYNOPSIS
#   Lock ports (run with sudo):
#     sudo bash scripts/firewall-peer-mac.sh
#
#   Remove rules:
#     sudo bash scripts/firewall-peer-mac.sh --remove
#
# DESCRIPTION
#   Adds macOS pf rules so that:
#     - Port 5433 (Postgres) — BLOCKED from the network. Each machine keeps
#                              its own database; no database is tunneled.
#     - Port 8001 (API)      — no rule. The node binds 127.0.0.1 only, and the
#                              buddy reaches the host's API through an SSH
#                              tunnel, never directly.
#
#   The buddy tunnels the host's API, not a database, as the host's
#   dedicated forwarding-only olympus-buddy account (no shell/PTY/agent/X11,
#   no scp/sftp, forwards only to the API port):
#     ssh -o StrictHostKeyChecking=yes -N -L 18001:localhost:8001 \
#       olympus-buddy@<host-tailscale-ip>
#
#   The host runs scripts/firewall-peer-windows.ps1, sets
#   OLYMPUS_API_PORT=8001 and prints the current steps.
#   Run this script once on the Mac after setting up Tailscale.
#   Requires macOS 10.7+ (pf is always present; no install needed).
#
# TAILSCALE SETUP (if not done yet):
#   brew install --cask tailscale
#   open /Applications/Tailscale.app
#   # Sign in and approve the device on https://login.tailscale.com/admin/machines

set -euo pipefail

ANCHOR_NAME="com.olympus.peer"
PF_CONF="/etc/pf.conf"
ANCHOR_CONF="/etc/pf.anchors/${ANCHOR_NAME}"

# ── helpers ──────────────────────────────────────────────────────────────────

die()  { echo "ERROR: $*" >&2; exit 1; }
info() { echo "  $*"; }
ok()   { echo "  ✓ $*"; }
warn() { echo "  ⚠ $*"; }

[[ $EUID -eq 0 ]] || die "This script must be run as root: sudo $0 $*"

# ── remove mode ──────────────────────────────────────────────────────────────

if [[ "${1:-}" == "--remove" ]]; then
    echo ""
    echo "Removing Olympus pf anchor..."

    # Flush and unload the anchor
    pfctl -a "${ANCHOR_NAME}" -F all 2>/dev/null || true

    # Remove anchor file
    if [[ -f "${ANCHOR_CONF}" ]]; then
        rm -f "${ANCHOR_CONF}"
        ok "Removed ${ANCHOR_CONF}"
    fi

    # Remove the load-anchor line from pf.conf if present
    if grep -q "${ANCHOR_NAME}" "${PF_CONF}" 2>/dev/null; then
        # macOS sed -i requires a backup suffix
        sed -i.bak "/olympus-anchor-begin/,/olympus-anchor-end/d" "${PF_CONF}"
        ok "Removed anchor reference from ${PF_CONF}"
    fi

    pfctl -f "${PF_CONF}" 2>/dev/null && ok "Reloaded pf" || warn "pf reload had warnings (may be fine)"

    echo ""
    echo "All Olympus pf rules removed."
    exit 0
fi

# ── apply mode ───────────────────────────────────────────────────────────────

echo ""
echo "Applying Olympus pf rules..."

# Write anchor rules
mkdir -p /etc/pf.anchors
cat > "${ANCHOR_CONF}" << RULES
# Olympus buddy pf anchor — managed by scripts/firewall-peer-mac.sh
# DO NOT EDIT by hand — re-run the script to regenerate.

# Block Postgres from the network. Each machine keeps its own database.
block in quick proto tcp from any to any port 5433

# No rule for the API (8001): the node binds 127.0.0.1 only and is reached
# through an SSH tunnel, never directly from the network.
RULES

ok "Wrote ${ANCHOR_CONF}"

# Inject anchor reference into pf.conf if not already present
if ! grep -q "${ANCHOR_NAME}" "${PF_CONF}" 2>/dev/null; then
    cat >> "${PF_CONF}" << CONF

# ── olympus-anchor-begin ─────────────────────────────────────────────────────
anchor "${ANCHOR_NAME}"
load anchor "${ANCHOR_NAME}" from "${ANCHOR_CONF}"
# ── olympus-anchor-end ───────────────────────────────────────────────────────
CONF
    ok "Appended anchor reference to ${PF_CONF}"
else
    info "Anchor reference already in ${PF_CONF} — skipping append"
fi

# Enable pf (macOS ships with it disabled by default)
pfctl -e 2>/dev/null || true

# Load the new rules
pfctl -f "${PF_CONF}" 2>/dev/null && ok "Loaded pf rules" || warn "pf reload had warnings (rules still applied)"

# Load just the anchor to force a refresh
pfctl -a "${ANCHOR_NAME}" -f "${ANCHOR_CONF}" 2>/dev/null && ok "Anchor loaded" || warn "Anchor load had warnings"

cat << SUMMARY

Firewall rules applied.

PORTS SUMMARY (this Mac)
  5433  Postgres    — BLOCKED from network (each machine keeps its own DB)
  8001  Olympus API — no rule; loopback-only, reached through an SSH tunnel

NEXT STEPS
  1. The Windows host runs scripts/firewall-peer-windows.ps1, sets
     OLYMPUS_API_PORT=8001 and gives you its Tailscale IP and an API key.

  2. On this Mac, install and start Tailscale if you have not:
       brew install --cask tailscale
       open /Applications/Tailscale.app
       tailscale up

  3. Verify the host key BEFORE first connect. The host prints its
     fingerprint with ssh-keygen -lf and shares it out of band. Fetch the
     presented key to a temp file, compare fingerprints, and only append
     it to known_hosts if they match exactly:
       ssh-keyscan -t ed25519 <host-tailscale-ip> > /tmp/olympus-host-key.pub
       ssh-keygen -lf /tmp/olympus-host-key.pub
       # Compare the SHA256:... fingerprint with the host's. If — and only
       # if — it matches:
       cat /tmp/olympus-host-key.pub >> ~/.ssh/known_hosts
       rm /tmp/olympus-host-key.pub
     Never append ssh-keyscan output to known_hosts unverified: whoever
     answers first contact would become the trusted host.

  4. Open the tunnel to the host's API (keep this terminal open). You log
     in as olympus-buddy, a forwarding-only account: shell, scp/sftp and
     forwards to any port but 8001 are refused by the host:
       ssh -o StrictHostKeyChecking=yes -o ForwardAgent=no \
         -o ForwardX11=no -o RequestTTY=no \
         -N -L 18001:localhost:8001 olympus-buddy@<host-tailscale-ip>

  5. Use http://localhost:18001 and send the host's API key as the X-API-Key
     header. Keep "localhost" in the URL: the server rejects any other Host
     header. Check the tunnel without a key:
       curl http://localhost:18001/health

  6. Your own node (optional) keeps its own embedded database. Nothing is
     shared, and no database port is tunneled.

  7. To verify pf rules are active:
       sudo pfctl -a ${ANCHOR_NAME} -s rules

SUMMARY
