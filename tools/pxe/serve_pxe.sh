#!/usr/bin/env bash
# tools/pxe/serve_pxe.sh — Turnkey Zero-Dep Native UEFI PXE Server for Ruby OS (x86_64 + aarch64)
# Uses dnsmasq in safe ProxyDHCP + TFTP mode by default (coexists with your router's DHCP server),
# or --standalone for a direct host-to-target Ethernet cable with no router.
#
# Usage:
#   make pxe-stage
#   sudo tools/pxe/serve_pxe.sh <interface> [tftp_root]
#   sudo tools/pxe/serve_pxe.sh --standalone <interface> [tftp_root]
#
# Examples:
#   sudo tools/pxe/serve_pxe.sh en0
#   sudo tools/pxe/serve_pxe.sh --standalone en11
#   sudo tools/pxe/serve_pxe.sh --standalone eth0 build/pxe

set -euo pipefail

MODE="proxy"
if [[ "${1:-}" == "--standalone" ]]; then
    MODE="standalone"
    shift
fi

IFACE="${1:-}"
ROOT_DIR="${2:-build/pxe}"
STANDALONE_IP="${PXE_HOST_IP:-192.168.77.1}"

if [[ -z "$IFACE" ]]; then
    echo "Usage: sudo $0 [--standalone] <interface> [tftp_root]" >&2
    echo "Example: sudo $0 --standalone en11 build/pxe" >&2
    exit 1
fi

# Locate dnsmasq even when sudo strips Homebrew's sbin from PATH
DNSMASQ_BIN=""
for candidate in \
    "$(command -v dnsmasq 2>/dev/null || true)" \
    /opt/homebrew/opt/dnsmasq/sbin/dnsmasq \
    /opt/homebrew/sbin/dnsmasq \
    /usr/local/sbin/dnsmasq \
    /usr/sbin/dnsmasq \
    /sbin/dnsmasq; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
        DNSMASQ_BIN="$candidate"
        break
    fi
done

if [[ -z "$DNSMASQ_BIN" ]]; then
    echo "[ERROR] dnsmasq not found. Install via: brew install dnsmasq (macOS) or sudo apt install dnsmasq (Linux)" >&2
    exit 1
fi

if [[ ! -f "$ROOT_DIR/x64/BOOTX64.EFI" || ! -f "$ROOT_DIR/x64/ruby.exe" ]]; then
    echo "[ERROR] Staged PXE root missing in '$ROOT_DIR'. Run 'make pxe-stage' first." >&2
    exit 1
fi

ROOT_ABS="$(cd "$ROOT_DIR" && pwd)"

get_iface_ip() {
    local dev="$1"
    if [[ "$(uname -s)" == "Darwin" ]]; then
        ipconfig getifaddr "$dev" 2>/dev/null || ifconfig "$dev" 2>/dev/null | awk '/inet / {print $2; exit}' || true
    else
        ip -4 -o addr show dev "$dev" 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}' || true
    fi
}

macos_service_for_iface() {
    local dev="$1"
    networksetup -listallhardwareports 2>/dev/null | awk -v d="$dev" '
        /^Hardware Port: / { port = substr($0, 16) }
        /^Device: / { if ($2 == d) { print port; exit } }
    '
}

HOST_IP="$(get_iface_ip "$IFACE")"

# In --standalone mode, auto-configure a static IPv4 on the direct-attached interface if unconfigured or link-local (169.254.*)
if [[ "$MODE" == "standalone" && ( -z "$HOST_IP" || "$HOST_IP" == 169.254.* ) ]]; then
    echo "[PXE] Configuring $IFACE with static IPv4 $STANDALONE_IP/24 for direct-cable PXE..."
    if [[ "$(uname -s)" == "Darwin" ]]; then
        MAC_SVC="$(macos_service_for_iface "$IFACE")"
        if [[ -n "$MAC_SVC" ]]; then
            # Using networksetup ensures the static IP survives link flaps when the target reboots
            networksetup -setmanual "$MAC_SVC" "$STANDALONE_IP" 255.255.255.0 "" || true
        fi
        ifconfig "$IFACE" inet "$STANDALONE_IP" netmask 255.255.255.0 up
        sleep 0.5
    else
        ip addr replace "${STANDALONE_IP}/24" dev "$IFACE"
        ip link set "$IFACE" up
    fi
    HOST_IP="$(get_iface_ip "$IFACE")"
fi

if [[ -z "$HOST_IP" ]]; then
    echo "[ERROR] Interface '$IFACE' has no IPv4 address." >&2
    exit 1
fi

SUBNET_PFX="$(echo "$HOST_IP" | awk -F. '{printf "%s.%s.%s", $1, $2, $3}')"
LEASE_FILE="/tmp/ruby-pxe-${IFACE}.leases"
touch "$LEASE_FILE"

echo "================================================================"
echo " Ruby OS — Native UEFI PXE Server ($MODE mode)"
echo "================================================================"
echo " dnsmasq   : $DNSMASQ_BIN"
echo " Interface : $IFACE ($HOST_IP)"
echo " TFTP Root : $ROOT_ABS"
echo " x86_64    : x64/BOOTX64.EFI    -> x64/{ruby.exe,initrd.lz4,cmdline.txt}"
echo " aarch64   : arm64/BOOTAA64.EFI -> arm64/{ruby.exe,initrd.lz4,cmdline.txt}"
echo "----------------------------------------------------------------"
echo " Target BIOS/UEFI Checklist:"
echo "   1. Disable Secure Boot (unsigned PE32+ dev bootloader)"
echo "   2. Enable UEFI Network Stack / IPv4 PXE Boot"
echo "   3. Boot from 'UEFI PXEv4' (F10 / F12 / F8 / Del boot menu)"
echo " Press Ctrl-C to stop."
echo "================================================================"

COMMON_ARGS=(
    --no-daemon
    --keep-in-foreground
    --conf-file=/dev/null
    --user=root
    --port=0
    --interface="$IFACE"
    --listen-address="$HOST_IP"
    --except-interface=lo0
    --bind-interfaces
    --dhcp-leasefile="$LEASE_FILE"
    --enable-tftp
    --tftp-root="$ROOT_ABS"
    --tftp-no-fail
    --log-dhcp
    --dhcp-match=set:efi-x64,option:client-arch,7
    --dhcp-match=set:efi-x64,option:client-arch,9
    --dhcp-match=set:efi-arm64,option:client-arch,11
)

if [[ "$MODE" == "proxy" ]]; then
    exec "$DNSMASQ_BIN" \
        "${COMMON_ARGS[@]}" \
        --dhcp-range="$HOST_IP,proxy" \
        --pxe-service=X86-64_EFI,"Ruby OS (x86_64 UEFI)",x64/BOOTX64.EFI \
        --pxe-service=BC_EFI,"Ruby OS (x86_64 UEFI)",x64/BOOTX64.EFI \
        --pxe-service=ARM64_EFI,"Ruby OS (aarch64 UEFI)",arm64/BOOTAA64.EFI
else
    exec "$DNSMASQ_BIN" \
        "${COMMON_ARGS[@]}" \
        --dhcp-range="${SUBNET_PFX}.50,${SUBNET_PFX}.150,255.255.255.0,12h" \
        --dhcp-option=option:router,"$HOST_IP" \
        --dhcp-boot=tag:efi-x64,x64/BOOTX64.EFI,,"$HOST_IP" \
        --dhcp-boot=tag:efi-arm64,arm64/BOOTAA64.EFI,,"$HOST_IP"
fi
