# Ruby OS — Native Zero-Dep UEFI PXE Boot Guide

Ruby's UEFI PE32+ bootloaders (`BOOTX64.EFI` and `BOOTAA64.EFI`) natively support **zero-dependency UEFI PXE over IPv4** via `EFI_PXE_BASE_CODE_PROTOCOL` (MTFTP/TFTP) with zero external bootloaders (no GRUB, no Limine, no iPXE required).

## How It Works

1. Target UEFI firmware obtains an IPv4 lease via DHCP/ProxyDHCP and downloads `x64/BOOTX64.EFI` (UEFI x86-64, Client Arch 7/9) or `arm64/BOOTAA64.EFI` (UEFI ARM64, Client Arch 11).
2. `boot/uefi/uefi_common.asm` checks `LoadedImage->DeviceHandle`:
   - Uses `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` if booted from an ESP/USB disk or iPXE.
   - Otherwise falls back automatically to `EFI_PXE_BASE_CODE_PROTOCOL`, extracts the boot server IP (`PxeReply` → `ProxyOffer` → `DhcpAck` → DHCP Option 54) and relative boot directory prefix (`BootpBootFile` / Option 67), and downloads:
     - `<prefix>ruby.exe` (required)
     - `<prefix>initrd.lz4` (optional full Ring-3/EL0 userspace + Emerald desktop)
     - `<prefix>cmdline.txt` (optional; falls back to UEFI `LoadedImage->LoadOptions`)
3. Ruby exits UEFI Boot Services cleanly, probes ACPI/FDT + GOP framebuffer + PCIe hardware, and boots `overseer.exe`.
   - **Safe on machines with existing OS disks:** `overseer.exe` probes local block devices non-destructively (read-only mount check for GeodeFS v1; **never auto-formats**). If no GFS disk is present, Ruby boots cleanly in ephemeral diskless mode directly into Porygon, Wingull, Pelipper, Terminal, and serial shell.

## Quick Start (Real Target Device)

### 1. Stage the Dual-Arch PXE Root
```sh
make pxe-stage
# Optional custom command line (default: "--verbose"):
make pxe-stage PXE_CMDLINE="--verbose --remote-dev"
```

This creates `build/pxe/`:
- `x64/{BOOTX64.EFI,ruby.exe,initrd.lz4,cmdline.txt}`
- `arm64/{BOOTAA64.EFI,ruby.exe,initrd.lz4,cmdline.txt}`

### 2. Start the PXE Server

**On an existing LAN (safe ProxyDHCP mode — won't conflict with your router):**
```sh
sudo tools/pxe/serve_pxe.sh <iface>
# e.g. sudo tools/pxe/serve_pxe.sh en0   (macOS)
# e.g. sudo tools/pxe/serve_pxe.sh eth0  (Linux)
```

**Direct Ethernet cable (no router — standalone DHCP + TFTP):**
```sh
# Assign a static IP on the host Ethernet interface first, e.g. 192.168.77.1/24
sudo tools/pxe/serve_pxe.sh --standalone <iface>
```

### 3. Target Device BIOS/UEFI Settings
- **Disable Secure Boot** (or sign `BOOTX64.EFI` / `BOOTAA64.EFI` with your own MOK/db key via `sbsign`).
- **Enable UEFI Network Stack / IPv4 PXE Boot** (Legacy/CSM PXE is not used).
- Open the UEFI boot menu (`F12` / `F8` / `Esc` / `Del`) and pick **`UEFI PXEv4`** on the wired Ethernet NIC.
- Make sure your wired Ethernet NIC is one of the supported bare-metal families (Intel `e1000e` / `I217` / `I218` / `I219`, Intel `igb`/`igc` `82576`/`I350`/`I210`/`I211`/`I225`/`I226`, or Realtek `r8169` `RTL8111`/`8168`/`8125`/`8126A`) for post-boot networking (`network.exe` DHCPv4).

## Local QEMU Verification

```sh
make test-pxe
```

Runs the native host unit test (`boot/uefi/pxe_host_test.asm`) and, when PXE-enabled OVMF/AAVMF firmware is available (`PXE_OVMF_CODE` / `PXE_AAVMF_CODE`), boots both `x86_64` and `aarch64` end-to-end over QEMU SLIRP TFTP with zero local ESP/disk.
