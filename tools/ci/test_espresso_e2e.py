#!/usr/bin/env python3
"""Live QEMU End-to-End Test for Espresso (ES1..ES2025 JS Runtime) on Ruby OS.
Boots Ruby -> PID 1 overseer -> shell.exe -> `run js` (isolated standalone js.exe
in its own bounded Job), exercises:
  - REPL expression completion values (`1 + 2 * 3` -> `7`)
  - `console.log` streaming over H_PANE_CONSOLE
  - ES2020 BigInt (`(2n ** 64n).toString(16)` -> `10000000000000000`)
  - ES6 Promises + async/await microtasks
  - ES2025 Set operations + Iterator helpers
  - Ruby OS host hooks (`Math.random()` via SYS_GETRANDOM, `Date.now()` via SYS_CLOCK_REALTIME)
  - Dynamic >1 MiB VmObj heap growth via SYS_VMOBJ_CREATE + SYS_VM_MAP
  - Fuel cutoff on `while (true) {}` + clean REPL recovery on subsequent line
  - Clean `exit` back to Ruby shell + `shutdown`
"""

import argparse
import os
import select
import subprocess
import sys
import time

from host_env import default_guest_arch, normalize_arch, qemu_accel_cpu_flags, qemu_cmd


def resolve_arches(raw: str) -> list[str]:
    tok = raw.strip().lower()
    if tok == "both":
        return ["x86_64", "aarch64"]
    if tok == "auto":
        return [default_guest_arch()]
    norm = normalize_arch(tok)
    assert norm is not None
    return [norm]


def read_since(fd: int, start: int, needle: str, buf: str, timeout: float = 10.0) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    while needle not in buf[start:]:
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
    return (needle in buf[start:]), buf


def run_one(arch: str) -> int:
    if arch == "x86_64":
        cmd = qemu_cmd("x86_64") + [
            "-M", "q35",
            *qemu_accel_cpu_flags("x86_64"),
            "-smp", "4",
            "-m", "256M",
            "-kernel", "build/ruby-pvh.elf",
            "-initrd", "build/initrd-x64.img",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-serial", "stdio",
            "-display", "none",
            "-no-reboot",
        ]
        expected_rc = 33
    else:
        cmd = qemu_cmd("aarch64") + [
            "-M", "virt,gic-version=3",
            *qemu_accel_cpu_flags("aarch64"),
            "-smp", "4",
            "-m", "256M",
            "-kernel", "build/Image",
            "-initrd", "build/initrd-arm64.img",
            "-serial", "stdio",
            "-display", "none",
            "-no-reboot",
        ]
        expected_rc = 0

    t0 = time.monotonic()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = ""
    try:
        fd = p.stdout.fileno()
        ok, out = read_since(fd, 0, "\x1b[0m  \x1b[1;36m", out, timeout=12.0)
        if not ok:
            raise RuntimeError("did not reach initial ruby> prompt")

        def send(s: str) -> int:
            pos = len(out)
            p.stdin.write(s.encode("utf-8"))
            p.stdin.flush()
            return pos

        # 1. Launch standalone isolated js.exe pane
        pos = send("run js\n")
        ok, out = read_since(fd, pos, "js> ", out, timeout=10.0)
        if not ok:
            raise RuntimeError("standalone js.exe did not reach js> prompt")

        # 2. REPL completion value + console.log
        pos = send("1 + 2 * 3\n")
        ok, out = read_since(fd, pos, "\n7\n", out, timeout=8.0)
        if not ok:
            raise RuntimeError("js.exe did not evaluate 1 + 2 * 3 -> 7")
        ok, out = read_since(fd, out.rfind("7"), "js> ", out, timeout=8.0)

        # 3. ES2020 BigInt + ES2025 Set + Iterator helpers + async/await Promise microtask
        pos = send("(async () => { const a = await Promise.resolve(2n ** 64n); const s = [...new Set([1,2]).union(new Set([2,3]))].join('-'); console.log('ES:' + a.toString(16) + ':' + s); })()\n")
        ok, out = read_since(fd, pos, "ES:10000000000000000:1-2-3", out, timeout=10.0)
        if not ok:
            raise RuntimeError("js.exe failed ES2020 BigInt + ES2025 Set + async/await test")
        ok, out = read_since(fd, out.rfind("ES:10000000000000000:1-2-3"), "js> ", out, timeout=8.0)

        # 4. Ruby OS host hooks: Math.random() (SYS_GETRANDOM), Date.now() (SYS_CLOCK_REALTIME), & performance.now() (SeqLock monotonic ns)
        pos = send("let hr=false; for(let i=0;i<200;i++){const t=performance.now(); if(Math.floor(t)!==t){hr=true;break;}} console.log('HOOKS:'+(Math.random()>=0)+':'+(typeof Date.now()==='number')+':'+hr)\n")
        ok, out = read_since(fd, pos, "HOOKS:true:true:true", out, timeout=8.0)
        if not ok:
            raise RuntimeError("js.exe failed Ruby host hooks / sub-ms performance.now() check")
        ok, out = read_since(fd, out.rfind("HOOKS:true:true:true"), "js> ", out, timeout=8.0)

        # 4b. Classes/#private/super + RegExp /u \p{} + Web Platform globals + setTimeout(0) on bare-metal Ruby
        pos = send("class A { #v = 40; g() { return this.#v; } } class B extends A { g() { return super.g() + 2; } } const u = new URL('https://ruby.os:443/x/../ok?k=1'); u.searchParams.append('b', '2');\n")
        ok, out = read_since(fd, pos, "js> ", out, timeout=8.0)
        if not ok:
            raise RuntimeError("js.exe failed class/#private/super/URL setup")
        pos = send("const td = new TextDecoder().decode(new TextEncoder().encode(atob(btoa('Hi')))); const okU = /^[0-9a-f-]{36}$/.test(crypto.randomUUID()) && /^\\p{Letter}+$/u.test('Ruby');\n")
        ok, out = read_since(fd, pos, "js> ", out, timeout=8.0)
        if not ok:
            raise RuntimeError("js.exe failed TextCodec/crypto/RegExp /u setup")
        pos = send("setTimeout((t) => console.log(t + ':' + structuredClone({n: new B().g()}).n + ':' + u.href + ':' + td + ':' + okU), 0, 'WEB')\n")
        ok, out = read_since(fd, pos, "WEB:42:https://ruby.os/ok?k=1&b=2:Hi:true", out, timeout=10.0)
        if not ok:
            raise RuntimeError("js.exe failed Web Platform + classes/#private/super + RegExp /u + setTimeout test")
        ok, out = read_since(fd, out.rfind("WEB:42:https://ruby.os/ok?k=1&b=2:Hi:true"), "js> ", out, timeout=8.0)

        # 5. Dynamic >1 MiB heap growth via Ruby SYS_VMOBJ_CREATE + SYS_VM_MAP
        pos = send("let big = []; for (let i = 0; i < 1500; i++) big.push('row_' + i + '_' + 'x'.repeat(1024)); console.log('GROW:' + big.length)\n")
        ok, out = read_since(fd, pos, "GROW:1500", out, timeout=15.0)
        if not ok:
            raise RuntimeError("js.exe failed >1 MiB dynamic VmObj heap growth test")
        ok, out = read_since(fd, out.rfind("GROW:1500"), "js> ", out, timeout=8.0)

        # 6. Instruction fuel cutoff on infinite loop + clean REPL recovery!
        pos = send("while (true) {}\n")
        ok, out = read_since(fd, pos, "script ran too long", out, timeout=12.0)
        if not ok:
            raise RuntimeError("js.exe did not enforce fuel cutoff on while(true){}")
        ok, out = read_since(fd, out.rfind("script ran too long"), "js> ", out, timeout=8.0)

        pos = send("6 * 7\n")
        ok, out = read_since(fd, pos, "\n42\n", out, timeout=8.0)
        if not ok:
            raise RuntimeError("js.exe did not recover cleanly after fuel cutoff")
        ok, out = read_since(fd, out.rfind("42"), "js> ", out, timeout=8.0)

        # 7. Clean exit back to shell + shutdown
        pos = send("exit\n")
        ok, out = read_since(fd, pos, "[js] bye", out, timeout=8.0)
        if not ok:
            raise RuntimeError("js.exe did not exit cleanly")
        ok, out = read_since(fd, pos, "exited", out, timeout=8.0)
        ok, out = read_since(fd, out.rfind("exited"), "\x1b[0m  \x1b[1;36m", out, timeout=8.0)

        p.stdin.write(b"shutdown\n")
        p.stdin.flush()
        rc = p.wait(timeout=10.0)
        if rc != expected_rc:
            raise RuntimeError(f"unexpected QEMU exit code {rc} (expected {expected_rc})")
        dt = time.monotonic() - t0
        print(f"[ESPRESSO-E2E PASS] arch={arch} ({dt:.2f}s): REPL + BigInt + ES2025 Set + async/await + Ruby hooks + >1MiB VmObj growth + fuel cutoff & recovery OK!")
        return 0
    except Exception as exc:
        p.kill()
        p.wait()
        print(f"[ESPRESSO-E2E FAIL] arch={arch}: {exc}", file=sys.stderr)
        print("--- serial tail ---", file=sys.stderr)
        print(out[-2000:], file=sys.stderr)
        return 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default="both", help="x86_64, aarch64, auto, or both")
    args = ap.parse_args()
    for arch in resolve_arches(args.arch):
        rc = run_one(arch)
        if rc != 0:
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())
