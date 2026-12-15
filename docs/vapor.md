# VAPOR — Verification through Adversarial Perturbation and Operational Replay

**VAPOR** is Ruby's deterministic simulation testing (DST) suite, built on the standalone [`sharkkhq/vapor`](https://github.com/sharkkhq/vapor) submodule (`vapor/`, registered as `vapor = "vapor/vapor"` in `sapphire.toml`).

VAPOR executes **real, unmodified Ruby userspace binaries** (`porygon.exe`, `remote.exe`, and any `x86_64` `EXE1` binary) natively on the host CPU inside a deterministic virtual kernel (`tools/vapor/sim_kernel.hydro`) with zero QEMU overhead, zero libc, and 100% seed-reproducible execution across normal and ASLR-disabled (`setarch x86_64 -R`) runs.

---

## Harnesses

| Binary | Target | Purpose |
| :--- | :--- | :--- |
| `build/vapor-exe` | `make test-vapor-exe` | Runs real unmodified `x86_64` Ruby `EXE1` binaries via `PR_SET_SYSCALL_USER_DISPATCH` + `SIGSYS` with declarative Pokemon Move scenarios (`--scenario <file.toml>`, `--move <Name>`), virtual `netd` v2 UDP fabric, and crashable virtual storage. |
| `build/vapor-porygon` | `make test-vapor-fast` | Deterministic compositor simulator for real unmodified `user/emerald/porygon/porygon.asm` (33 chaos ops, 18 white-box + canary invariants, 2M-bit 5-tuple transition coverage, Zeller `ddmin` shrinker). |
| `build/vapor-remote` | `make test-vapor-fast` | Deterministic RDES1 server simulator for real unmodified `user/remote/remote.asm` (real Noise_IK handshakes, AEAD tile streaming, backpressure, hotplug resync, exact pixel convergence). |
| `build/vapor-swarm` | `make test-vapor-swarm` | Tier 2 multi-core QEMU chaos swarm (`aarch64` + `x86_64`), running `user/remote/scenarios/vapor_*.lua` + sudden `SIGKILL` GFS crash-consistency verification + cold reboot checks. |

---

## Pokemon Move Fault & Recovery Vocabulary (`sharkkhq/vapor`)

`vapor-exe` imports `vapor/types.asm`, `vapor/scenario.asm`, and `vapor/lib.asm` directly from the `vapor/` submodule to parse declarative `vapor.toml` manifests (`--scenario <file.toml>`) and repeatable `--move <Name>` flags.

### Adversarial Condition Moves (Cause Faults)
- **`Smokescreen`** — UDP packet drop / visibility loss (`intensity = 0..100`)
- **`ConfuseRay`** — UDP packet reordering & jitter (`intensity`, `latency_ms` / `latency_ns`)
- **`DoubleTeam`** — UDP packet duplication storm (`intensity`, `copies`)
- **`TrickRoom`** — Virtual clock skew / time warp (`target`, `skew_ms` / `skew_ns`; preserves strict `CLOCK_MONOTONIC` floor)
- **`Sandstorm`** — Compound chaos: simultaneous packet drop, reorder, duplication, and latency burst (`intensity`, `latency_ms`)
- **`Spikes`** — Base latency (`intensity = 100`) or tail latency spikes (`intensity < 100`, `latency_ms`)
- **`ThunderWave`** — Deterministic node stall / freeze (`target`, `duration`)
- **`Toxic`** — Escalating fault intensity compounding every step (`intensity` delta, `duration`)
- **`WillOWisp`** — Storage power-loss rollback at write `N` (`crash_write = N`) or UDP payload bit-flip corruption (`intensity`)
- **`Whirlpool`** — Asymmetric inter-process network partition (`target`, `mask`, `duration`)
- **`Disable`** — Targeted capability / UDP transmit error injection (`target`, `intensity`, `duration`)
- **`PerishSong`** — Bounded countdown (`duration`) to forced storage power-loss crash

### Cure, Recovery & Verification Moves
- **`Refresh`** — Cure all per-node faults on `target` (or `"all"`)
- **`HealBell`** / **`Aromatherapy`** — Cure all faults globally and flush delayed in-flight UDP packets immediately
- **`Haze`** — Reset all global environmental fault modifiers
- **`Safeguard`** — Immediately enforce all runtime & RO-VMO invariants and arm a fault-immunity shield for `duration` steps
- **`Recover`** — Roll back/recover virtual storage to durable snapshot and clear node stall/crash state
- **`Mist`** — Fold a deterministic combined snapshot digest into `trace_hash`

---

## `vapor-exe` Architecture

- **Native `EXE1` Loader (`tools/vapor/vapor_exe_abi.asm`):**
  - Validates `.exe` images with the audited freestanding `exe/exe.asm` validator (`sgex.validate` + `EXE_VAL_F_CHECK_REL0`).
  - Maps contiguous `image_span`, copies file-backed segments, applies `REL0` relocations (`load_bias = mapped_base - image_base`), and enforces strict W^X permissions (`SEG_RX` → `R|X`, `SEG_RO`/`SEG_RO_REL` → `R`, `SEG_RW` → `R|W`, inter-segment gaps & bottom stack guard page → `PROT_NONE`).
  - Maps a synthetic read-only `RubySysPage` at `SYSPAGE_VA = 0x0000_7FFF_FFFF_0000` with `clock_flags = 0` so `u_clock_monotonic()` routes deterministically through `SYS_CLOCK_MONOTONIC`. Pivots the host stack onto an anonymous `mmap` before mapping `SYSPAGE_VA` so ASLR-off (`setarch x86_64 -R`) and GDB runs never collide.
- **Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`):**
  - Traps all guest `syscall` instructions via `SIGSYS` on a dedicated 32 KiB `sigaltstack` (`SA_SIGINFO | SA_ONSTACK | SA_RESTORER`), with the host `.text` region registered as `always_allow` so host syscalls and `rt_sigreturn` never recursively trap.
  - Immediate syscalls return directly through `ucontext_t` / `rt_sigreturn`.
  - Blocking syscalls (`SYS_PORT_WAIT`, `SYS_THREAD_YIELD`) and exits (`SYS_PROC_EXIT`) redirect to zero-guest-stack-touch host trampolines (`guest_yield_trampoline` / `guest_exit_trampoline`) that cooperatively switch coroutines without touching the guest stack or red zone.
- **Multi-Process Cooperative Event Loop (`tools/vapor/vapor_exe.hydro`):**
  - Runs 1 to 4 concurrent `EXE1` guest processes sharing a global virtual clock, a virtual `netd` v2 UDP fabric, a virtual crashable storage service, and the dynamic VAPOR Pokemon Move scheduler.
  - Advances virtual time directly to the earliest timer, in-flight datagram, or scheduled Pokemon Move tick boundary (zero wall-clock sleeps) and immediately flags deadlocks if all live guests block with no pending timers, packets, or scheduled recovery moves.

---

## Pre-Wired Handle Slots

| Slot | Handle Value | Object Type | Purpose |
| :--- | :--- | :--- | :--- |
| `0` | `(1 << 16) \| 0` | `OBJ_PROC` | Self process (`H_SELF_PROC`) |
| `1` | `(1 << 16) \| 1` | `OBJ_VMSPACE` | Self address space (`H_SELF_SPACE`) |
| `2` | `(1 << 16) \| 2` | `OBJ_JOB` | Owning job (`H_SELF_JOB`) |
| `3` | `(1 << 16) \| 3` | `OBJ_CHANNEL_END` | Virtual `netd` v2 control channel (`H_NETD_CTL`) |
| `4` | `(1 << 16) \| 4` | `OBJ_BYTE_STREAM` | Console / log output stream (`H_OPT_LOG` / `H_PANE_CONSOLE`) |
| `5` | `(1 << 16) \| 5` | `OBJ_CHANNEL_END` | Virtual crashable storage service (`H_SIM_STORAGE`) |

---

## CLI Options & Declarative Usage

```text
vapor-exe --bin <path.exe> [--bin <path2.exe> ...] [options]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--bin <path.exe>` | *(required)* | Path to an `x86_64` `EXE1` binary; repeatable up to 4 times for multi-process runs. |
| `--scenario <file.toml>` | none | Load a declarative `vapor.toml` scenario (`[vapor]` + `[[move]]` schedule) via `vapor/scenario.asm`. |
| `--move <Name>` | none | Repeatable Pokemon Move name parsed via `vapor/scenario.asm:move_from_name` (e.g. `--move Sandstorm --move TrickRoom --move HealBell`). |
| `--seed <u64>` | `1` (or TOML) | Starting deterministic PRNG seed (overrides TOML `seed` when specified). |
| `--seeds <N>` | `1` (or TOML) | Sweep `N` consecutive seeds (`seed .. seed + N - 1`). |
| `--drop-pct <0..100>` | `0` | Maps to `Smokescreen` UDP packet drop percentage. |
| `--reorder-pct <0..100>` | `0` | Maps to `ConfuseRay` UDP out-of-order delivery percentage. |
| `--dup-pct <0..100>` | `0` | Maps to `DoubleTeam` UDP packet duplication percentage. |
| `--latency-ms <N>` | `0` | Maps to `Spikes` base virtual UDP delivery latency (ms + bounded jitter). |
| `--clock-skew-ms <N>` | `0` | Maps to `TrickRoom` seeded per-process monotonic clock offset & forward drift. |
| `--crash-at-write <N>` | `0` | Maps to `WillOWisp` power-loss rollback on the `N`-th Slot 5 storage `PUT`. |
| `--max-syscalls <N>` | `200000` | Per-process total syscall fuel cap (guards against infinite loops). |
| `--expect-exit <N>` | `0` | Expected `SYS_PROC_EXIT` status code for every guest process. |
| `--verbose` | off | Echo guest Slot 4 console/log writes to stdout. |

---

## Deterministic Replay & CI Examples

```bash
# Run unmodified hello.exe
./build/vapor-exe --bin build/x64/hello.exe --seed 1 --verbose

# Run unmodified UDP loopback + 64x1280B lock-free ring burst test
./build/vapor-exe --bin build/x64/udp_loopback_test.exe --seed 42

# Drive unmodified vapor_udp_proto_test.exe with declarative Pokemon Move TOML scenario
./build/vapor-exe --bin build/x64/vapor_udp_proto_test.exe \
  --scenario vapor/examples/sandstorm_recovery.toml

# Compose Pokemon Moves directly on CLI
./build/vapor-exe --bin build/x64/vapor_udp_proto_test.exe \
  --seed 777 --move Sandstorm --move TrickRoom --move HealBell

# Single-seed deterministic replay under heavy network + clock + storage faults
./build/vapor-exe --bin build/x64/vapor_udp_proto_test.exe \
  --seed 1337 --drop-pct 25 --reorder-pct 30 --dup-pct 20 \
  --latency-ms 10 --clock-skew-ms 50 --crash-at-write 2

# 20-seed CI sweep (exits 0 only if every seed matches --expect-exit with 0 violations)
./build/vapor-exe --bin build/x64/vapor_udp_proto_test.exe \
  --seed 1 --seeds 20 --drop-pct 20 --reorder-pct 25 --dup-pct 15 \
  --latency-ms 8 --clock-skew-ms 40
```

Exit codes:
- `0` — `[VAPOR-EXE PASS]`: all guest processes exited cleanly with `--expect-exit` and zero kernel violations.
- `1` — `[VAPOR-EXE FAIL]`: exit code mismatch, deadlock, livelock fuel exhaustion, or kernel violation.
- `2` / `3` — CLI / scenario parse / binary read / host setup error.
