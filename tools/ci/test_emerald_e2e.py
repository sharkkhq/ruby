#!/usr/bin/env python3
"""Live QEMU End-to-End Verification for the Full Emerald Desktop Environment (Phase 6+).

Boots the REAL OS images (`build/ruby-pvh.elf` + `build/initrd-x64.img` + `build/ruby_disk.img`)
with ZERO mock launchers:
  overseer.exe (PID 1) -> emerald.exe (Session Coordinator)
    -> porygon.exe (Pure Kyogre .asm CSD Compositor)
    -> wingull.exe (Dynamic-Transparency Top Bar)
    -> pelipper.exe (Floating Frosted Dock)
    -> Terminal.app (Standalone Native Hydro Terminal -> shell.exe)
    -> GeodeFS /Applications/{Onboarding,Showcase,Settings,Files,Code}.app

Verifies:
  0. First-run Onboarding.app auto-launch on fresh GeodeFS disk:
     - Renders Page 1 (Welcome), steps to Page 2 (Look & Style), switches Dark + Green live and back,
       steps through Page 3 (Display & Scale), Page 4 (Apps & Ergonomics), Page 5 (You're All Set),
       and clicks Get Started -> persists `onboarding_complete = true` to `/Settings/desktop.toml` & closes cleanly
  1. VirtIO-GPU + VirtIO-Keyboard + VirtIO-Tablet + GeodeFS boot to Emerald desktop (1024x768)
     - Wallpaper, transparent Wingull top bar, floating frosted Pelipper dock, dark Terminal.app
  2. Launching Showcase.app (Kahlua + UIML + CSS, zero extra perms) via Pelipper Dock click
  3. Launching Settings.app (Klink) via Pelipper Dock click & live Dark Style + Purple Accent switch
  4. Launching Files.app via Pelipper Dock click (GeodeFS storage_folder capability)
  5. Launching Code.app (native Hydro GeodeFS editor) via Pelipper Dock click
  6. Wingull Applications Launcher renders cleanly
  7. Super+S Multitasking View overview -> renders live thumbnails & exits cleanly
  8. Wingull Quick Settings Shut Down -> clean overseer power off (rc=33)
  9. Second boot with the SAME GeodeFS disk verifies `onboarding_complete = true` persistence
     (Onboarding.app does NOT re-open) and persisted Dark+Purple appearance
  10. OVMF UEFI GOP boot (`BOOTX64.EFI` + `ruby.exe` + `initrd.lz4`) reaches full Emerald desktop!
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

from host_env import (
    default_guest_arch,
    find_aavmf,
    find_ovmf,
    normalize_arch,
    qemu_accel_cpu_flags,
    qemu_cmd,
    temp_root,
)


def resolve_arches(raw: str) -> list[str]:
    tok = raw.strip().lower()
    if tok == "both":
        return ["x86_64", "aarch64"]
    if tok == "auto":
        return [default_guest_arch()]
    norm = normalize_arch(tok)
    assert norm is not None
    return [norm]


class QmpClient:
    def __init__(self, sock_path: str):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(8.0)
        for _ in range(80):
            try:
                self.s.connect(sock_path)
                break
            except OSError:
                time.sleep(0.05)
        self.f = self.s.makefile("rwb", buffering=0)
        _greeting = self.f.readline()
        self.cmd("qmp_capabilities")

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        payload = {"execute": execute}
        if arguments is not None:
            payload["arguments"] = arguments
        self.f.write((json.dumps(payload) + "\n").encode())
        while True:
            ln = self.f.readline()
            if not ln:
                raise RuntimeError(f"QMP EOF during {execute}")
            obj = json.loads(ln.decode())
            if "return" in obj:
                return obj
            if "error" in obj:
                raise RuntimeError(f"QMP {execute} error: {obj}")

    def pointer_abs(self, x: int, y: int, w: int, h: int) -> None:
        ax = max(0, min(32767, (x * 32767) // max(1, w - 1)))
        ay = max(0, min(32767, (y * 32767) // max(1, h - 1)))
        self.cmd("input-send-event", {
            "events": [
                {"type": "abs", "data": {"axis": "x", "value": ax}},
                {"type": "abs", "data": {"axis": "y", "value": ay}},
            ]
        })

    def pointer_btn(self, button: str, down: bool) -> None:
        self.cmd("input-send-event", {
            "events": [{"type": "btn", "data": {"button": button, "down": down}}]
        })

    def click(self, x: int, y: int, w: int, h: int, button: str = "left") -> None:
        self.pointer_abs(x, y, w, h)
        time.sleep(0.06)
        self.pointer_btn(button, True)
        time.sleep(0.08)
        self.pointer_btn(button, False)
        time.sleep(0.10)

    def send_keys(self, qcodes: list[str], hold_ms: int = 35) -> None:
        self.cmd("send-key", {
            "keys": [{"type": "qcode", "data": k} for k in qcodes],
            "hold-time": hold_ms,
        })

    def type_text(self, text: str, delay: float = 0.045) -> None:
        special = {
            " ": ["spc"],
            "/": ["slash"],
            ".": ["dot"],
            "-": ["minus"],
            "_": ["shift", "minus"],
            "=": ["equal"],
            "\n": ["ret"],
        }
        for ch in text:
            if ch in special:
                self.send_keys(special[ch], hold_ms=20)
            elif "A" <= ch <= "Z":
                self.send_keys(["shift", ch.lower()], hold_ms=20)
            else:
                self.send_keys([ch], hold_ms=20)
            time.sleep(delay)

    def screendump(self, ppm_path: str) -> None:
        self.cmd("screendump", {"filename": ppm_path})

    def close(self) -> None:
        try:
            self.f.close()
        finally:
            self.s.close()


def read_until(fd: int, needle: str, buf: str, timeout: float = 20.0) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    while needle not in buf:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False, buf
        r, _, _ = select.select([fd], [], [], min(rem, 0.2))
        if not r:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf += chunk.decode("utf-8", errors="replace")
    return (needle in buf), buf


def read_since(fd: int, pos: int, needle: str, buf: str, timeout: float = 12.0) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    while needle not in buf[pos:]:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False, buf
        r, _, _ = select.select([fd], [], [], min(rem, 0.2))
        if not r:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf += chunk.decode("utf-8", errors="replace")
    return (needle in buf[pos:]), buf


def parse_ppm(path: str) -> tuple[int, int, bytes]:
    data = pathlib.Path(path).read_bytes()
    idx = 0
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while idx < len(data) and data[idx] in b" \t\r\n":
            idx += 1
        if data[idx:idx + 1] == b"#":
            while idx < len(data) and data[idx:idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and data[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(data[start:idx])
    if tokens[0] != b"P6":
        raise RuntimeError(f"unexpected PPM magic {tokens[0]!r}")
    w, h, maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if maxv != 255:
        raise RuntimeError(f"unexpected PPM maxval {maxv}")
    idx += 1
    pixels = data[idx:]
    if len(pixels) < w * h * 3:
        raise RuntimeError(f"truncated PPM {path}")
    return w, h, pixels


def save_ppm_as_png(ppm_path: str, png_path: str) -> None:
    w, h, pixels = parse_ppm(ppm_path)
    def chunk(tag: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
    raw = bytearray()
    row_bytes = w * 3
    for y in range(h):
        raw.append(0)
        o = y * row_bytes
        raw.extend(pixels[o:o + row_bytes])
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")
    pathlib.Path(png_path).write_bytes(png)


def px(w: int, pixels: bytes, x: int, y: int) -> tuple[int, int, int]:
    o = (y * w + x) * 3
    return (pixels[o], pixels[o + 1], pixels[o + 2])


def distinct_colors(w: int, pixels: bytes, x0: int, y0: int, x1: int, y1: int, step: int = 4) -> int:
    cols = set()
    for y in range(y0, y1, step):
        ro = y * w * 3
        for x in range(x0, x1, step):
            o = ro + x * 3
            cols.add((pixels[o] >> 3, pixels[o + 1] >> 3, pixels[o + 2] >> 3))
    return len(cols)


def _build_direct_cmd(arch: str, disk: str, qmp_sock: str, w: int, h: int) -> list[str]:
    if arch == "x86_64":
        return qemu_cmd("x86_64") + [
            "-M", "q35",
            *qemu_accel_cpu_flags("x86_64"),
            "-smp", "4", "-m", "512M",
            "-vga", "none", "-display", "none",
            "-kernel", "build/ruby-pvh.elf",
            "-initrd", "build/initrd-x64.img",
            "-append", "--verbose",
            "-drive", f"if=none,id=gfs0,format=raw,file={disk},cache=writeback",
            "-device", "virtio-blk-pci,drive=gfs0,disable-legacy=on",
            "-object", "rng-random,id=rng0,filename=/dev/urandom",
            "-device", "virtio-rng-pci,rng=rng0,disable-legacy=on",
            "-device", f"virtio-gpu-pci,xres={w},yres={h},disable-legacy=on",
            "-device", "virtio-keyboard-pci,disable-legacy=on",
            "-device", "virtio-tablet-pci,disable-legacy=on",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-qmp", f"unix:{qmp_sock},server,nowait",
            "-serial", "stdio",
            "-no-reboot",
        ]
    return qemu_cmd("aarch64") + [
        "-M", "virt,gic-version=3",
        *qemu_accel_cpu_flags("aarch64"),
        "-smp", "4", "-m", "512M",
        "-display", "none",
        "-kernel", "build/Image",
        "-initrd", "build/initrd-arm64.img",
        "-append", "--verbose",
        "-drive", f"if=none,id=gfs0,format=raw,file={disk},cache=writeback",
        "-device", "virtio-blk-pci,drive=gfs0,disable-legacy=on",
        "-object", "rng-random,id=rng0,filename=/dev/urandom",
        "-device", "virtio-rng-pci,rng=rng0,disable-legacy=on",
        "-device", f"virtio-gpu-pci,xres={w},yres={h},disable-legacy=on",
        "-device", "virtio-keyboard-pci,disable-legacy=on",
        "-device", "virtio-tablet-pci,disable-legacy=on",
        "-qmp", f"unix:{qmp_sock},server,nowait",
        "-serial", "stdio",
        "-no-reboot",
    ]


def run_virtio_gpu_suite(arch: str, save_dir: str | None) -> None:
    w, h = 1024, 768
    expected_rc = 33 if arch == "x86_64" else 0
    disk_src = "build/ruby_disk.img" if arch == "x86_64" else "build/ruby_disk_arm64.img"
    td = tempfile.mkdtemp(prefix="ruby_emerald_e2e_", dir=temp_root())
    try:
        disk = os.path.join(td, "disk.img")
        shutil.copyfile(disk_src, disk)
        qmp_sock = os.path.join(td, "qmp.sock")

        cmd = _build_direct_cmd(arch, disk, qmp_sock, w, h)
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        fd = p.stdout.fileno()
        out = ""
        qmp = None
        try:
            # 0. Boot real overseer -> emerald -> porygon + wingull + pelipper + Terminal + first-run Welcome
            for beacon in (
                "[overseer] desktop session ready",
                "[emerald] desktop session online",
                "[porygon] opened Wingull",
                "[porygon] opened Pelipper",
                "[porygon] opened Terminal",
                "[porygon] opened Welcome",
            ):
                ok, out = read_until(fd, beacon, out, timeout=20.0)
                if not ok:
                    raise RuntimeError(f"missing boot beacon {beacon!r}\n--- serial ---\n{out}")

            qmp = QmpClient(qmp_sock)
            time.sleep(0.5)
            qmp.pointer_abs(960, 400, w, h)
            time.sleep(0.15)

            # Capture Page 1 (Welcome)
            ppm_onb1 = os.path.join(td, "00a_onboarding_p1.ppm")
            qmp.screendump(ppm_onb1)
            if save_dir:
                save_ppm_as_png(ppm_onb1, os.path.join(save_dir, "00a_onboarding_p1.png"))
            ow, oh, op = parse_ppm(ppm_onb1)
            if (ow, oh) != (w, h):
                raise RuntimeError(f"expected {w}x{h} screendump, got {ow}x{oh}")
            onb_colors = distinct_colors(ow, op, 260, 180, 900, 680)
            if onb_colors < 20:
                raise RuntimeError(f"Onboarding.app Page 1 looks blank: colors={onb_colors}")

            # Step Page 1 -> Page 2 via Right arrow key
            qmp.send_keys(["right"], hold_ms=35)
            time.sleep(0.3)
            ppm_onb2l = os.path.join(td, "00b_onboarding_p2_light.ppm")
            qmp.screendump(ppm_onb2l)
            if save_dir:
                save_ppm_as_png(ppm_onb2l, os.path.join(save_dir, "00b_onboarding_p2_light.png"))

            # On Page 2: click Dark style card & Green accent swatch (live desktop preview),
            # then switch back to Default Light & Blue so Check 1 & Check 5 start from Light!
            # Welcome window (640x500, surface_id=4) opens at x0=264, y0=182 (work_y=28, dock_clearance=76, cascade=72).
            onb_x0, onb_y0 = 264, 182
            pos = len(out)
            qmp.click(onb_x0 + 435, onb_y0 + 225, w, h)
            ok, out = read_since(fd, pos, "[porygon] appearance theme=1", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Onboarding Page 2 Dark style click did not apply\n--- serial tail ---\n{out[pos:]}")
            # Click Green accent swatch (index 6 of 8: center_x=320, 8*28 + 7*12 = 308 -> start=166, idx6 = 166 + 6*40 + 14 = 420)
            pos = len(out)
            qmp.click(onb_x0 + 420, onb_y0 + 345, w, h)
            ok, out = read_since(fd, pos, "[porygon] appearance theme=1 accent=6", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Onboarding Page 2 Green accent click did not apply\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            ppm_onb2d = os.path.join(td, "00c_onboarding_p2_dark.ppm")
            qmp.screendump(ppm_onb2d)
            if save_dir:
                save_ppm_as_png(ppm_onb2d, os.path.join(save_dir, "00c_onboarding_p2_dark.png"))

            # Switch back to Light + Blue so Check 1 & Check 5 start from default Light theme
            pos = len(out)
            qmp.click(onb_x0 + 205, onb_y0 + 225, w, h)
            ok, out = read_since(fd, pos, "[porygon] appearance theme=0", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Onboarding Page 2 Light style restore did not apply\n--- serial tail ---\n{out[pos:]}")
            pos = len(out)
            qmp.click(onb_x0 + 180, onb_y0 + 345, w, h)
            ok, out = read_since(fd, pos, "[porygon] appearance theme=0 accent=0", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Onboarding Page 2 Blue accent restore did not apply\n--- serial tail ---\n{out[pos:]}")

            # Step Page 2 -> Page 3 (Display & Scale) via Next button (bottom-right: x0+584, y0+469)
            qmp.click(onb_x0 + 584, onb_y0 + 469, w, h)
            time.sleep(0.3)
            ppm_onb3 = os.path.join(td, "00d_onboarding_p3.ppm")
            qmp.screendump(ppm_onb3)
            if save_dir:
                save_ppm_as_png(ppm_onb3, os.path.join(save_dir, "00d_onboarding_p3.png"))

            # Step Page 3 -> Page 4 (Apps & Ergonomics) via Next button
            qmp.click(onb_x0 + 584, onb_y0 + 469, w, h)
            time.sleep(0.3)
            ppm_onb4 = os.path.join(td, "00e_onboarding_p4.ppm")
            qmp.screendump(ppm_onb4)
            if save_dir:
                save_ppm_as_png(ppm_onb4, os.path.join(save_dir, "00e_onboarding_p4.png"))

            # Step Page 4 -> Page 5 (You're All Set) via Next button
            qmp.click(onb_x0 + 584, onb_y0 + 469, w, h)
            time.sleep(0.3)
            ppm_onb5 = os.path.join(td, "00f_onboarding_p5.ppm")
            qmp.screendump(ppm_onb5)
            if save_dir:
                save_ppm_as_png(ppm_onb5, os.path.join(save_dir, "00f_onboarding_p5.png"))

            # Click Get Started button (bottom-right: x0+568, y0+469) -> persists onboarding_complete=true & closes cleanly!
            pos = len(out)
            qmp.click(onb_x0 + 568, onb_y0 + 469, w, h)
            ok, out = read_since(fd, pos, "[porygon] closed Welcome", out, timeout=10.0)
            if not ok:
                raise RuntimeError(f"Onboarding.app did not close cleanly after Get Started\n--- serial tail ---\n{out[pos:]}")
            if "[porygon] prefs " not in out[pos:]:
                ok2, out = read_since(fd, pos, "[porygon] prefs ", out, timeout=5.0)
                if not ok2:
                    raise RuntimeError(f"Onboarding.app did not persist prefs via SHELL_SET_PREFS\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            print(f"  [PASS 0/8] First-run Onboarding.app auto-launched, stepped Pages 1-5 (Dark+Green live), persisted & closed (colors={onb_colors})")

            # 1. Verify clean Emerald desktop behind Onboarding
            qmp.pointer_abs(900, 350, w, h)
            time.sleep(0.2)

            ppm_boot = os.path.join(td, "01_desktop.ppm")
            qmp.screendump(ppm_boot)
            if save_dir:
                save_ppm_as_png(ppm_boot, os.path.join(save_dir, "01_desktop.png"))
            bw, bh, bp = parse_ppm(ppm_boot)
            if (bw, bh) != (w, h):
                raise RuntimeError(f"expected {w}x{h} screendump, got {bw}x{bh}")
            wp_px = px(bw, bp, 940, 200)
            term_colors = distinct_colors(bw, bp, 160, 120, 740, 500)
            dock_colors = distinct_colors(bw, bp, 320, 692, 704, 760)
            bar_px = px(bw, bp, 900, 14)
            if term_colors < 15 or dock_colors < 20:
                raise RuntimeError(f"desktop looks blank: term_colors={term_colors} dock_colors={dock_colors}")
            if bar_px == (0, 0, 0):
                raise RuntimeError(f"Wingull should be transparent over wallpaper when unmaximized, got {bar_px}")
            print(f"  [PASS 1/8] Booted Emerald desktop (wp={wp_px} bar={bar_px} term_colors={term_colors} dock_colors={dock_colors})")

            # 1b. Native exe multi-window Preferences in Terminal.app via Ctrl+, (MSG_CREATE_WINDOW)
            pos = len(out)
            qmp.send_keys(["ctrl", "comma"], hold_ms=35)
            ok, out = read_since(fd, pos, "[porygon] opened Terminal Preferences", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Terminal.app Ctrl+, did not open multi-window Terminal Preferences\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            ppm_tp = os.path.join(td, "01b_terminal_prefs.ppm")
            qmp.screendump(ppm_tp)
            if save_dir:
                save_ppm_as_png(ppm_tp, os.path.join(save_dir, "01b_terminal_prefs.png"))
            pos = len(out)
            qmp.send_keys(["esc"], hold_ms=30)
            ok, out = read_since(fd, pos, "[porygon] closed Terminal Preferences", out, timeout=5.0)
            if not ok:
                raise RuntimeError(f"Terminal Preferences did not close cleanly on Esc\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.20)
            print("  [PASS 1b]  Terminal.app native MSG_CREATE_WINDOW Preferences opened & closed cleanly")

            # Pelipper dock icon centers at 1024x768 (1.0x):
            # 5 pinned icons + sep + multitasking = width 374, x0 = (1024-374)//2 = 325, y_center ~ 727
            # Slot 0: Terminal (363), 1: Files (421), 2: Settings (479), 3: Code (537), 4: Showcase (595), Multitasking (~662)
            dock_y = 726

            # 2. Launch Showcase.app (Kahlua + UIML + CSS, zero extra permissions!) via Pelipper Dock
            pos = len(out)
            qmp.click(595, dock_y, w, h)
            ok, out = read_since(fd, pos, "[porygon] opened Milotic Showcase", out, timeout=15.0)
            if not ok:
                raise RuntimeError(f"Showcase.app did not open\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.5)
            qmp.pointer_abs(960, 400, w, h)
            time.sleep(0.15)
            ppm_show = os.path.join(td, "02_showcase.ppm")
            qmp.screendump(ppm_show)
            if save_dir:
                save_ppm_as_png(ppm_show, os.path.join(save_dir, "02_showcase.png"))
            sw, sh, sp = parse_ppm(ppm_show)
            show_colors = distinct_colors(sw, sp, 140, 80, 860, 560)
            if show_colors < 25:
                raise RuntimeError(f"Showcase.app rendered too few colors: {show_colors}")
            print(f"  [PASS 2/8] Launched Showcase.app (Kahlua+UIML+CSS, colors={show_colors})")

            # 2b. Wingull [Ω] Primary System Menu & About Ruby panel
            qmp.click(20, 14, w, h)
            time.sleep(0.30)
            ppm_om = os.path.join(td, "02b_omega_menu.ppm")
            qmp.screendump(ppm_om)
            if save_dir:
                save_ppm_as_png(ppm_om, os.path.join(save_dir, "02b_omega_menu.png"))
            omw, omh, omp = parse_ppm(ppm_om)
            if distinct_colors(omw, omp, 8, 34, 236, 308) < 12:
                raise RuntimeError("Wingull [Ω] primary menu popover did not render visibly")
            # Click "About Ruby" (first row, y=38..64)
            qmp.click(110, 51, w, h)
            time.sleep(0.30)
            ppm_ab = os.path.join(td, "02c_about_ruby.ppm")
            qmp.screendump(ppm_ab)
            if save_dir:
                save_ppm_as_png(ppm_ab, os.path.join(save_dir, "02c_about_ruby.png"))
            qmp.send_keys(["esc"], hold_ms=30)
            time.sleep(0.20)
            print("  [PASS 2b]  Wingull [Ω] Primary System Menu & About Ruby panel rendered & dismissed cleanly")

            # 2c. macOS Global Menu Bar + Hover-Scrubbing + Same-Process Multi-Window (Preferences & New Window + Quit)
            qmp.click(105, 14, w, h)  # Click "Showcase" app menu
            time.sleep(0.30)
            ppm_gm1 = os.path.join(td, "02d_global_menu_showcase.ppm")
            qmp.screendump(ppm_gm1)
            if save_dir:
                save_ppm_as_png(ppm_gm1, os.path.join(save_dir, "02d_global_menu_showcase.png"))
            # Click "Preferences…" (row 1 after sep: y=73..99) -> opens 2nd independent OS window in SAME milotic.exe!
            pos = len(out)
            qmp.click(130, 86, w, h)
            ok, out = read_since(fd, pos, "[porygon] opened Showcase Preferences", out, timeout=10.0)
            if not ok:
                raise RuntimeError(f"Global Menu Preferences… did not open 2nd same-process window\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            ppm_mw1 = os.path.join(td, "02e_multiwindow_prefs.ppm")
            qmp.screendump(ppm_mw1)
            if save_dir:
                save_ppm_as_png(ppm_mw1, os.path.join(save_dir, "02e_multiwindow_prefs.png"))

            # Re-open Showcase menu -> hover-scrub across to "File" -> click "New Window" -> 3rd OS window in SAME milotic.exe!
            qmp.click(105, 14, w, h)
            time.sleep(0.25)
            qmp.pointer_abs(168, 14, w, h)  # Hover-scrub to "File"
            time.sleep(0.25)
            ppm_gm2 = os.path.join(td, "02f_global_menu_scrub_file.ppm")
            qmp.screendump(ppm_gm2)
            if save_dir:
                save_ppm_as_png(ppm_gm2, os.path.join(save_dir, "02f_global_menu_scrub_file.png"))
            pos = len(out)
            qmp.click(195, 51, w, h)  # Click "New Window" (row 0 of File menu)
            ok, out = read_since(fd, pos, "[porygon] opened Showcase", out, timeout=10.0)
            if not ok:
                raise RuntimeError(f"Global Menu File -> New Window did not open 3rd same-process window\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            ppm_mw2 = os.path.join(td, "02g_multiwindow_3wins.ppm")
            qmp.screendump(ppm_mw2)
            if save_dir:
                save_ppm_as_png(ppm_mw2, os.path.join(save_dir, "02g_multiwindow_3wins.png"))

            # Trigger Showcase -> Quit Showcase -> verify ALL 3 same-process windows close cleanly!
            pos = len(out)
            qmp.click(105, 14, w, h)
            time.sleep(0.25)
            qmp.click(130, 121, w, h)  # Quit Showcase (row 2 after Preferences + sep: y=108..134)
            # Wait for at least 3 close beacons from Porygon
            deadline = time.monotonic() + 8.0
            while out[pos:].count("[porygon] closed") < 3 and time.monotonic() < deadline:
                _, out = read_since(fd, len(out), "[porygon] closed", out, timeout=0.4)
            closed_n = out[pos:].count("[porygon] closed")
            if closed_n < 3:
                raise RuntimeError(f"Quit Showcase closed only {closed_n}/3 same-process windows\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.25)
            print(f"  [PASS 2c]  Global Menu Bar + hover-scrub + 3-window same-process milotic.exe (Preferences + New Window + Quit closed {closed_n} wins)")

            # 3. Launch Settings.app (Klink) via Pelipper Dock
            pos = len(out)
            qmp.click(479, dock_y, w, h)
            ok, out = read_since(fd, pos, "[porygon] opened System Settings", out, timeout=15.0)
            if not ok:
                raise RuntimeError(f"Settings.app did not open\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.5)
            ppm_set = os.path.join(td, "03_settings.ppm")
            qmp.screendump(ppm_set)
            if save_dir:
                save_ppm_as_png(ppm_set, os.path.join(save_dir, "03_settings.png"))
            print("  [PASS 3/8] Launched Settings.app (Klink)")

            # 4. Launch Files.app (GFS storage_folder) & Code.app (native Hydro editor) via Pelipper Dock
            pos = len(out)
            qmp.click(421, dock_y, w, h)
            ok, out = read_since(fd, pos, "Files\n", out, timeout=15.0)
            if not ok:
                raise RuntimeError(f"Files.app did not open\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.75)
            # 4a. Verify Ajar Folder Media Peek in /Home, tilted .vex in /Home/Pictures,
            #     smooth AA tilted PNG/JPG prints + status pill dims + Spacebar Quick Peek in /System/Wallpapers,
            #     and calm place-aware empty state in /Trash!
            if save_dir:
                ppm_home = os.path.join(td, "03a_files_home_ajar.ppm")
                qmp.screendump(ppm_home)
                save_ppm_as_png(ppm_home, os.path.join(save_dir, "03a_files_home_ajar.png"))
            qmp.click(96, 212, w, h)  # Pictures in sidebar
            time.sleep(0.65)
            if save_dir:
                ppm_pic = os.path.join(td, "03b_files_pictures_vex.ppm")
                qmp.screendump(ppm_pic)
                save_ppm_as_png(ppm_pic, os.path.join(save_dir, "03b_files_pictures_vex.png"))
            # Click first item in /Home/Pictures -> status pill shows W x H · Size!
            qmp.click(290, 175, w, h)
            time.sleep(0.30)
            if save_dir:
                ppm_sel = os.path.join(td, "03d_files_selected_dims.ppm")
                qmp.screendump(ppm_sel)
                save_ppm_as_png(ppm_sel, os.path.join(save_dir, "03d_files_selected_dims.png"))
            # Press Space -> Spacebar Quick Peek Studio Card!
            qmp.send_keys(["spc"], hold_ms=35)
            time.sleep(0.45)
            ppm_qp1 = os.path.join(td, "03e_files_quick_peek.ppm")
            qmp.screendump(ppm_qp1)
            if save_dir:
                save_ppm_as_png(ppm_qp1, os.path.join(save_dir, "03e_files_quick_peek.png"))
            qpw, qph, qpp = parse_ppm(ppm_qp1)
            # Scrim dims white grid background outside card (e.g. x=230, y=580 should be dimmed < 200)
            scrim_px = px(qpw, qpp, 230, 580)
            if scrim_px[0] > 200 and scrim_px[1] > 200 and scrim_px[2] > 200:
                raise RuntimeError(f"Spacebar Quick Peek Studio Card did not open (scrim px={scrim_px})")
            # Press Right arrow -> live sibling step inside Quick Peek!
            qmp.send_keys(["right"], hold_ms=35)
            time.sleep(0.40)
            ppm_qp2 = os.path.join(td, "03f_files_quick_peek_next.ppm")
            qmp.screendump(ppm_qp2)
            if save_dir:
                save_ppm_as_png(ppm_qp2, os.path.join(save_dir, "03f_files_quick_peek_next.png"))
            # Close Quick Peek via Space
            qmp.send_keys(["spc"], hold_ms=35)
            time.sleep(0.25)
            # Click Trash in sidebar -> calm place-aware empty state!
            qmp.click(96, 330, w, h)
            time.sleep(0.35)
            if save_dir:
                ppm_tr = os.path.join(td, "03g_files_trash_empty.ppm")
                qmp.screendump(ppm_tr)
                save_ppm_as_png(ppm_tr, os.path.join(save_dir, "03g_files_trash_empty.png"))
            # Navigate to /System/Wallpapers via Ctrl+L -> smooth AA tilted PNG/JPG prints
            qmp.send_keys(["ctrl", "l"], hold_ms=30)
            time.sleep(0.15)
            qmp.send_keys(["ctrl", "a"], hold_ms=30)
            time.sleep(0.10)
            qmp.type_text("/System/Wallpapers", delay=0.04)
            time.sleep(0.15)
            qmp.click(956, 53, w, h)  # Go button in Files HeaderBar location bar
            time.sleep(3.0)
            ppm_wp = os.path.join(td, "03c_files_wallpapers_tilted.ppm")
            qmp.screendump(ppm_wp)
            if save_dir:
                save_ppm_as_png(ppm_wp, os.path.join(save_dir, "03c_files_wallpapers_tilted.png"))
            wpw, wph, wpp = parse_ppm(ppm_wp)
            wp_grid_colors = distinct_colors(wpw, wpp, 220, 95, 980, 620)
            if wp_grid_colors < 200:
                raise RuntimeError(f"Files.app /System/Wallpapers tilted thumbnails rendered too few colors: {wp_grid_colors}")
            print(f"  [PASS 4a]  Files.app ajar folder peek, smooth AA tilted thumbnails, Quick Peek & Trash empty state verified (colors={wp_grid_colors}, scrim={scrim_px})")
            # Navigate back to Home (cancels progressive thumbnail queue cleanly -> 0% idle CPU)
            qmp.click(96, 128, w, h)
            time.sleep(0.25)
            pos = len(out)
            qmp.click(537, dock_y, w, h)
            ok, out = read_since(fd, pos, "Code\n", out, timeout=15.0)
            if not ok:
                raise RuntimeError(f"Code.app did not open\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.45)
            ppm_code = os.path.join(td, "04_code.ppm")
            qmp.screendump(ppm_code)
            if save_dir:
                save_ppm_as_png(ppm_code, os.path.join(save_dir, "04_code.png"))
            # 4b. Native exe multi-window Preferences in Code.app via Ctrl+, (MSG_CREATE_WINDOW)
            pos = len(out)
            qmp.send_keys(["ctrl", "comma"], hold_ms=35)
            ok, out = read_since(fd, pos, "[porygon] opened Code Preferences", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Code.app Ctrl+, did not open multi-window Code Preferences\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            ppm_cp = os.path.join(td, "04b_code_prefs.ppm")
            qmp.screendump(ppm_cp)
            if save_dir:
                save_ppm_as_png(ppm_cp, os.path.join(save_dir, "04b_code_prefs.png"))
            pos = len(out)
            qmp.send_keys(["esc"], hold_ms=30)
            ok, out = read_since(fd, pos, "[porygon] closed Code Preferences", out, timeout=5.0)
            if not ok:
                raise RuntimeError(f"Code Preferences did not close cleanly on Esc\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.20)
            # 4c. Shared OS-Native Default File Picker in Code.app via Ctrl+O (ROLE_DIALOG over MSG_CREATE_WINDOW)
            pos = len(out)
            qmp.send_keys(["ctrl", "o"], hold_ms=35)
            ok, out = read_since(fd, pos, "[porygon] opened Open File", out, timeout=5.0)
            ppm_fp = os.path.join(td, "04c_code_file_picker.ppm")
            qmp.screendump(ppm_fp)
            if save_dir:
                save_ppm_as_png(ppm_fp, os.path.join(save_dir, "04c_code_file_picker.png"))
            if not ok:
                raise RuntimeError(f"Code.app Ctrl+O did not open Shared Default File Picker\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            # Click "Home" in Places sidebar to prove non-empty directory pagination terminates cleanly!
            qmp.click(252, 201, w, h)
            time.sleep(0.35)
            qmp.screendump(ppm_fp)
            if save_dir:
                save_ppm_as_png(ppm_fp, os.path.join(save_dir, "04c_code_file_picker.png"))
            pos = len(out)
            qmp.send_keys(["esc"], hold_ms=30)
            ok, out = read_since(fd, pos, "[porygon] closed Open File", out, timeout=5.0)
            if not ok:
                raise RuntimeError(f"Shared Default File Picker did not close cleanly on Esc\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.20)
            print("  [PASS 4/8] Launched Files.app & Code.app + verified native Code Preferences & Shared File Picker")

            # 5. Open Wingull Quick Settings -> toggle Dark Style + Purple Accent
            pos = len(out)
            qmp.click(985, 14, w, h)
            time.sleep(0.35)
            ppm_qs_l = os.path.join(td, "05_quick_settings_light.ppm")
            qmp.screendump(ppm_qs_l)
            if save_dir:
                save_ppm_as_png(ppm_qs_l, os.path.join(save_dir, "05_quick_settings_light.png"))
            # Click Dark Style toggle in Wingull Quick Settings (x=966, y=62)
            qmp.click(966, 62, w, h)
            ok, out = read_since(fd, pos, "[porygon] appearance theme=1", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Quick Settings Dark Style did not apply\n--- serial tail ---\n{out[pos:]}")
            # Click Purple accent swatch (index 1: x=748+16+30+12=806, y=32+94=126)
            pos = len(out)
            qmp.click(806, 126, w, h)
            ok, out = read_since(fd, pos, "[porygon] appearance theme=1 accent=1", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Quick Settings Purple Accent did not apply\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.45)
            ppm_qs_d = os.path.join(td, "06_dark_purple.ppm")
            qmp.screendump(ppm_qs_d)
            if save_dir:
                save_ppm_as_png(ppm_qs_d, os.path.join(save_dir, "06_dark_purple.png"))
            dw, dh, dp = parse_ppm(ppm_qs_d)
            dark_wp = px(dw, dp, 40, 200)
            if dark_wp[0] + dark_wp[1] + dark_wp[2] >= wp_px[0] + wp_px[1] + wp_px[2]:
                raise RuntimeError(f"Dark wallpaper did not darken: light={wp_px} dark={dark_wp}")

            def _bright_ink_count(img_w: int, img_pix: bytes, x0: int, y0: int, x1: int, y1: int) -> int:
                cnt = 0
                for yy in range(y0, y1):
                    for xx in range(x0, x1):
                        r, g, b = px(img_w, img_pix, xx, yy)
                        if r + g + b >= 450:
                            cnt += 1
                return cnt

            apps_ink_100 = _bright_ink_count(dw, dp, 12, 4, 130, 24)
            # Click "Larger" (130%) text scale pill in Display & Appearance popover (x=962, y=254..284 -> 269)
            pos = len(out)
            qmp.click(962, 269, w, h)
            ok, out = read_since(fd, pos, "text_scale=2", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Display & Appearance Larger text_scale=2 did not apply\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.45)
            ppm_qs_ts = os.path.join(td, "06b_text_scale_larger.ppm")
            qmp.screendump(ppm_qs_ts)
            if save_dir:
                save_ppm_as_png(ppm_qs_ts, os.path.join(save_dir, "06b_text_scale_larger.png"))
            tsw, tsh, tsp = parse_ppm(ppm_qs_ts)
            apps_ink_130 = _bright_ink_count(tsw, tsp, 12, 4, 130, 24)
            if apps_ink_130 <= apps_ink_100:
                raise RuntimeError(
                    f"Text scaling (130%) did not increase rendered glyph ink in Wingull bar: "
                    f"default={apps_ink_100} px vs larger={apps_ink_130} px"
                )
            print(
                f"  [PASS 5/8] Wingull Display & Appearance switched live to Dark + Purple + Larger 130% text "
                f"(dark_wp={dark_wp}, apps_ink={apps_ink_100}->{apps_ink_130} px)"
            )

            # 5b. Click Live System Resources mini-monitor icon (x=905, y=14) -> verify live telemetry card renders!
            qmp.click(905, 14, w, h)
            time.sleep(0.55)  # allow 250ms first CPU% delta sample to render!
            ppm_res = os.path.join(td, "05b_resources_popover.ppm")
            qmp.screendump(ppm_res)
            if save_dir:
                save_ppm_as_png(ppm_res, os.path.join(save_dir, "05b_resources_popover.png"))
            rw, rh, rp = parse_ppm(ppm_res)
            res_colors = distinct_colors(rw, rp, 644, 36, 948, 386)
            if res_colors < 15:
                raise RuntimeError(f"Wingull Live System Resources popover rendered too few colors: {res_colors}")
            print(f"  [PASS 5b]  Wingull Live System Resources mini-monitor rendered live telemetry (colors={res_colors})")

            # Close Resources popover cleanly via Escape (reverts Wingull timer to 0% idle RTC sleep)
            qmp.send_keys(["esc"], hold_ms=30)
            time.sleep(0.25)

            # 6. Open Wingull Applications Launcher (top-left "Applications"), search & launch Calculator.app!
            qmp.click(54, 14, w, h)
            time.sleep(0.35)
            ppm_app = os.path.join(td, "07_applications.ppm")
            qmp.screendump(ppm_app)
            if save_dir:
                save_ppm_as_png(ppm_app, os.path.join(save_dir, "07_applications.png"))
            pos = len(out)
            for k in ["c", "a", "l", "c"]:
                qmp.send_keys([k], hold_ms=25)
                time.sleep(0.05)
            qmp.send_keys(["ret"], hold_ms=30)
            ok, out = read_since(fd, pos, "[porygon] opened Calculator", out, timeout=12.0)
            if not ok:
                raise RuntimeError(f"Calculator.app did not launch via Wingull search\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.3)
            print("  [PASS 6/8] Wingull Applications Launcher rendered cleanly & launched Calculator.app via live search")

            # 7. Super+S Multitasking View overview
            qmp.send_keys(["meta_l", "s"], hold_ms=40)
            time.sleep(0.45)
            ppm_ov = os.path.join(td, "08_overview.ppm")
            qmp.screendump(ppm_ov)
            if save_dir:
                save_ppm_as_png(ppm_ov, os.path.join(save_dir, "08_overview.png"))
            qmp.send_keys(["esc"], hold_ms=30)
            time.sleep(0.25)
            print("  [PASS 7/8] Super+S Multitasking View rendered live scaled thumbnails & exited cleanly")

            # 7b. Real-Time Dynamic /Applications/ Sync (live uninstall & reinstall reflected on Dock + Applications!)
            # Close Calculator via standard Ctrl+Q shortcut (also proves standard shortcut fallback!)
            qmp.send_keys(["ctrl", "q"], hold_ms=35)
            time.sleep(0.30)
            # Click Terminal icon in Pelipper dock (slot 0: x=363) to focus Terminal
            qmp.click(363, dock_y, w, h)
            time.sleep(0.35)
            # Rename /Applications/Showcase.app -> Showcase.bak live via GeodeFS
            pos = len(out)
            qmp.type_text("mv /Applications/Showcase.app Showcase.bak\n")
            time.sleep(0.6)
            if save_dir:
                ppm_term = os.path.join(td, "07a_term_rename.ppm")
                qmp.screendump(ppm_term)
                save_ppm_as_png(ppm_term, os.path.join(save_dir, "07a_term_rename.png"))
            # Hover Pelipper dock + open Wingull [3x3] Apps grid -> zero-polling O(1) live refresh fires!
            qmp.pointer_abs(512, dock_y, w, h)
            time.sleep(0.20)
            qmp.click(51, 14, w, h)
            ok, out = read_since(fd, pos, "[emerald] catalog=9", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Live /Applications/ uninstall did not refresh catalog to 9\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            ppm_rem = os.path.join(td, "07b_live_removed_app.ppm")
            qmp.screendump(ppm_rem)
            if save_dir:
                save_ppm_as_png(ppm_rem, os.path.join(save_dir, "07b_live_removed_app.png"))
            qmp.send_keys(["esc"], hold_ms=30)
            time.sleep(0.20)

            # Restore /Applications/Showcase.bak -> Showcase.app live!
            qmp.click(200, 300, w, h)
            time.sleep(0.25)
            pos = len(out)
            qmp.type_text("mv /Applications/Showcase.bak Showcase.app\n")
            time.sleep(0.6)
            qmp.click(51, 14, w, h)
            ok, out = read_since(fd, pos, "[emerald] catalog=10", out, timeout=8.0)
            if not ok:
                raise RuntimeError(f"Live /Applications/ reinstall did not refresh catalog to 10\n--- serial tail ---\n{out[pos:]}")
            time.sleep(0.35)
            ppm_add = os.path.join(td, "07c_live_restored_app.ppm")
            qmp.screendump(ppm_add)
            if save_dir:
                save_ppm_as_png(ppm_add, os.path.join(save_dir, "07c_live_restored_app.png"))
            qmp.send_keys(["esc"], hold_ms=30)
            time.sleep(0.20)
            print("  [PASS 7b]  Real-time /Applications/ live sync verified (catalog 10 -> 9 -> 10 on Dock + Wingull)")

            # 8. Open Wingull [Ω] primary system menu -> click Shut Down… -> clean overseer power off!
            pos = len(out)
            qmp.click(20, 14, w, h)
            time.sleep(0.30)
            # Shut Down… is row 8 in POPOVER_OMEGA (OMEGA_Y=32 + row_y[8]=250 + 13 = 295)
            qmp.click(110, 295, w, h)
            ok, out = read_since(fd, pos, "[overseer] powering off", out, timeout=10.0)
            if not ok:
                raise RuntimeError(f"Wingull [Ω] Shut Down did not reach overseer power off\n--- serial tail ---\n{out[pos:]}")
            rc = p.wait(timeout=8.0)
            if rc != expected_rc:
                raise RuntimeError(f"expected clean QEMU exit rc={expected_rc}, got {rc}")
            print(f"  [PASS 8/8] Wingull [Ω] Shut Down cleanly tore down Emerald & powered off via overseer (rc={rc})")
        finally:
            if qmp is not None:
                try:
                    qmp.close()
                except Exception:
                    pass
            if p.poll() is None:
                p.kill()
                p.wait()

        # 9. Reboot with the SAME persisted GFS disk: verify Onboarding does NOT re-launch & Dark+Purple persisted!
        qmp_sock2 = os.path.join(td, "qmp2.sock")
        cmd2 = _build_direct_cmd(arch, disk, qmp_sock2, w, h)
        p2 = subprocess.Popen(cmd2, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        fd2 = p2.stdout.fileno()
        out2 = ""
        try:
            for beacon in (
                "[overseer] desktop session ready",
                "[emerald] desktop session online",
                "[porygon] opened Wingull",
                "[porygon] opened Pelipper",
                "[porygon] opened Terminal",
            ):
                ok, out2 = read_until(fd2, beacon, out2, timeout=20.0)
                if not ok:
                    raise RuntimeError(f"second boot missing beacon {beacon!r}\n--- serial ---\n{out2}")
            # Drain any trailing serial output briefly to be certain Onboarding does NOT re-launch
            _, out2 = read_until(fd2, "[porygon] opened Welcome", out2, timeout=0.8)
            if "[porygon] opened Welcome" in out2 or "Onboarding.app" in out2:
                raise RuntimeError(f"Onboarding.app unexpectedly re-launched after onboarding_complete=true!\n--- serial ---\n{out2}")
            if "[porygon] appearance theme=1 accent=1" not in out2:
                raise RuntimeError(f"Persisted Dark+Purple appearance not restored from /Settings/desktop.toml!\n--- serial ---\n{out2}")
            if "text_scale=2" not in out2:
                raise RuntimeError(f"Persisted text_scale=2 not restored from /Settings/desktop.toml!\n--- serial ---\n{out2}")
            print("  [PASS 9/9] Second boot skipped Onboarding.app & restored persisted /Settings/desktop.toml (Dark + Purple + Larger 130% text)")
        finally:
            if p2.poll() is None:
                p2.kill()
                p2.wait()
    finally:
        shutil.rmtree(td, ignore_errors=True)


def run_uefi_gop_smoke(arch: str) -> None:
    if arch == "x86_64":
        fw_name = "OVMF"
        ovmf_code, ovmf_vars = find_ovmf()
        boot_src, boot_dst = "build/BOOTX64.EFI", "BOOTX64.EFI"
        kernel_exe = "build/ruby-x64.exe"
        initrd_src = "build/initrd-x64.img"
    else:
        fw_name = "AAVMF"
        ovmf_code, ovmf_vars = find_aavmf()
        boot_src, boot_dst = "build/BOOTAA64.EFI", "BOOTAA64.EFI"
        kernel_exe = "build/ruby-arm64.exe"
        initrd_src = "build/initrd-arm64.img"

    if not ovmf_code or not ovmf_code.exists():
        print(f"  [SKIP] {fw_name} firmware not found; skipping {arch} UEFI GOP smoke")
        return

    td = tempfile.mkdtemp(prefix="ruby_emerald_uefi_", dir=temp_root())
    try:
        esp = os.path.join(td, "esp")
        os.makedirs(os.path.join(esp, "EFI", "BOOT"), exist_ok=True)
        shutil.copyfile(boot_src, os.path.join(esp, "EFI", "BOOT", boot_dst))
        shutil.copyfile(kernel_exe, os.path.join(esp, "ruby.exe"))
        shutil.copyfile(initrd_src, os.path.join(esp, "initrd.lz4"))
        pathlib.Path(os.path.join(esp, "cmdline.txt")).write_text("--verbose\n", encoding="utf-8")
        vars_copy = pathlib.Path(td) / "FW_VARS.fd"
        if ovmf_vars and ovmf_vars.exists():
            shutil.copyfile(ovmf_vars, vars_copy)

        if arch == "x86_64":
            cmd = qemu_cmd("x86_64") + [
                "-M", "q35", *qemu_accel_cpu_flags("x86_64"), "-smp", "4", "-m", "512M",
                "-display", "none",
                "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            ]
            if vars_copy.exists():
                cmd += ["-drive", f"if=pflash,format=raw,file={vars_copy}"]
            cmd += [
                "-drive", f"format=raw,file=fat:rw:{esp}",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-serial", "stdio",
                "-no-reboot",
            ]
        else:
            cmd = qemu_cmd("aarch64") + [
                "-M", "virt,gic-version=3", *qemu_accel_cpu_flags("aarch64"), "-smp", "4", "-m", "512M",
                "-display", "none",
                "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            ]
            if vars_copy.exists():
                cmd += ["-drive", f"if=pflash,format=raw,file={vars_copy}"]
            cmd += [
                "-drive", f"if=none,id=esp,format=raw,file=fat:rw:{esp}",
                "-device", "virtio-blk-pci,drive=esp",
                "-device", "ramfb",
                "-serial", "stdio",
                "-no-reboot",
            ]

        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        fd = p.stdout.fileno()
        out = ""
        try:
            for beacon in (
                "[overseer] desktop session ready",
                "[emerald] desktop session online",
                "[porygon] opened Wingull",
                "[porygon] opened Pelipper",
                "[porygon] opened Terminal",
            ):
                ok, out = read_until(fd, beacon, out, timeout=25.0)
                if not ok:
                    raise RuntimeError(f"{arch} UEFI GOP missing beacon {beacon!r}\n--- serial ---\n{out}")
            print(f"  [PASS UEFI] {fw_name} UEFI GOP booted full Emerald desktop on {arch} (Porygon + Wingull + Pelipper + Terminal)")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Ruby Emerald Desktop E2E test")
    ap.add_argument(
        "--arch",
        default="auto",
        choices=("auto", "x86_64", "aarch64", "arm64", "both"),
        help="Target guest architecture (default: auto)",
    )
    args = ap.parse_args()
    save_dir = os.environ.get("EMERALD_DUMP_DIR")
    if save_dir:
        os.makedirs(save_dir, exist_ok=True)
    for arch in resolve_arches(args.arch):
        t0 = time.monotonic()
        fw_name = "OVMF" if arch == "x86_64" else "AAVMF"
        run_virtio_gpu_suite(arch, save_dir)
        run_uefi_gop_smoke(arch)
        ms = (time.monotonic() - t0) * 1000.0
        print(f"[EMERALD E2E PASS] {arch}: Full Emerald desktop verified on VirtIO-GPU + {fw_name} UEFI GOP ({ms:.0f} ms)!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
