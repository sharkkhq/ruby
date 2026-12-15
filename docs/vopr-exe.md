# VOPR-EXE — Deterministic Headless `EXE1` Simulation Runner

`vopr-exe` (`build/vopr-exe`) executes **real, unmodified Ruby `EXE1` userspace binaries** directly on Linux `x86_64` hosts inside a deterministic virtual kernel (`tools/vopr/sim_kernel.hydro`) with zero QEMU overhead, zero libc, and 100% seed-reproducible execution.

It is designed for portable game server, reliable UDP protocol, and crash-consistent storage testing in CI and local development.

---

## Architecture

- **Native `EXE1` Loader (`tools/vopr/vopr_exe_abi.asm`):**
  - Validates `.exe` images with the audited freestanding `exe/exe.asm` validator (`sgex.validate` + `EXE_VAL_F_CHECK_REL0`).
  - Maps contiguous `image_span`, copies file-backed segments, applies `REL0` relocations (`load_bias = mapped_base - image_base`), and enforces strict W^X permissions (`SEG_RX` → `R|X`, `SEG_RO`/`SEG_RO_REL` → `R`, `SEG_RW` → `R|W`, inter-segment gaps & bottom stack guard page → `PROT_NONE`).
  - Maps a synthetic read-only `RubySysPage` at `SYSPAGE_VA = 0x0000_7FFF_FFFF_0000` with `clock_flags = 0` so `u_clock_monotonic()` routes deterministically through `SYS_CLOCK_MONOTONIC`. Pivots the host stack onto an anonymous `mmap` before mapping `SYSPAGE_VA` so ASLR-off (`setarch -R`) and GDB runs never collide.
- **Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`):**
  - Traps all guest `syscall` instructions via `SIGSYS` on a dedicated 32 KiB `sigaltstack` (`SA_SIGINFO | SA_ONSTACK | SA_RESTORER`), with the host `.text` region registered as `always_allow` so host syscalls and `rt_sigreturn` never recursively trap.
  - Immediate syscalls return directly through `ucontext_t` / `rt_sigreturn`.
  - Blocking syscalls (`SYS_PORT_WAIT`, `SYS_THREAD_YIELD`) and exits (`SYS_PROC_EXIT`) redirect to zero-guest-stack-touch host trampolines (`guest_yield_trampoline` / `guest_exit_trampoline`) that cooperatively switch coroutines without writing a single byte to the guest stack or red zone.
- **Multi-Process Cooperative Event Loop (`tools/vopr/vopr_exe.hydro`):**
  - Runs 1 to 4 concurrent `EXE1` guest processes sharing a global virtual clock, a virtual `netd` v2 UDP fabric, and a virtual crashable storage service.
  - Advances virtual time directly to the earliest timer or in-flight datagram deadline (zero wall-clock sleeps) and immediately flags deadlocks if all live guests block with no pending timers or packets.

---

## Pre-Wired Handle Slots

Every guest `EXE1` process starts with deterministic capability handles:

| Slot | Handle Value | Object Type | Purpose |
| :--- | :--- | :--- | :--- |
| `0` | `(1 << 16) \| 0` | `OBJ_PROC` | Self process (`H_SELF_PROC`) |
| `1` | `(1 << 16) \| 1` | `OBJ_VMSPACE` | Self address space (`H_SELF_SPACE`) |
| `2` | `(1 << 16) \| 2` | `OBJ_JOB` | Owning job (`H_SELF_JOB`) |
| `3` | `(1 << 16) \| 3` | `OBJ_CHANNEL_END` | Virtual `netd` v2 control channel (`H_NETD_CTL`) |
| `4` | `(1 << 16) \| 4` | `OBJ_BYTE_STREAM` | Console / log output stream (`H_OPT_LOG` / `H_PANE_CONSOLE`) |
| `5` | `(1 << 16) \| 5` | `OBJ_CHANNEL_END` | Virtual crashable storage service (`H_SIM_STORAGE`) |

### Virtual `netd` v2 Protocol (Slot 3)

Speaks the frozen `user/lib/network_messages.asm` v2 protocol across both delivery modes:
- `NETD_OP_STATUS`, `NETD_OP_UDP_BIND`, `NETD_OP_UDP_SENDTO`, `NETD_OP_UDP_RECVFROM` (blocking & `NETD_UDP_FLAG_NONBLOCK`), `NETD_OP_UDP_CLOSE`, `NETD_OP_UDP_KICK`.
- Supports both inline control-channel datagrams and per-client lock-free shared RW `VmObj` datagram rings (`NETD_UDP_FLAG_RING` / `NETD_UDP_FLAG_RING_ATTACHED`, `NETD_UDP_RING_MAGIC = "UDPR"`).

### Virtual Crashable Storage Protocol (Slot 5)

Speaks a simple framed request/response protocol (`magic = 0x52545356`, `"VSTR"`, 16-byte `VstorReqHdr` → 24-byte `VstorRespHdr` + optional value bytes):
- `VSTOR_OP_PUT (1)`: writes `key_id` + inline value (≤ 1024 B) into volatile storage. When `--crash-at-write <N>` matches the `N`-th `PUT`, discards all unflushed writes back to the last `SYNC` snapshot and replies `ERR_IO`.
- `VSTOR_OP_GET (2)`: reads `key_id` from current storage (`OK` + value bytes, or `ERR_NOT_FOUND`).
- `VSTOR_OP_SYNC (3)`: atomically flushes volatile storage into the durable snapshot.
- `VSTOR_OP_CRASH (4)`: triggers an explicit power-loss rollback to the last `SYNC` snapshot (replies `OK`, `aux0 = dropped_unflushed_writes`).

---

## CLI Options & Fault Injection Knobs

```text
vopr-exe --bin <path.exe> [--bin <path2.exe> ...] [options]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--bin <path.exe>` | *(required)* | Path to an `x86_64` `EXE1` binary; repeatable up to 4 times for multi-process runs. |
| `--seed <u64>` | `1` | Starting deterministic PRNG seed. |
| `--seeds <N>` | `1` | Sweep `N` consecutive seeds (`seed .. seed + N - 1`). |
| `--drop-pct <0..100>` | `0` | Deterministic UDP packet drop percentage. |
| `--reorder-pct <0..100>` | `0` | Deterministic UDP out-of-order delayed delivery percentage (priority-queued). |
| `--dup-pct <0..100>` | `0` | Deterministic UDP packet duplication percentage. |
| `--latency-ms <N>` | `0` | Base virtual UDP delivery latency in milliseconds (plus bounded jitter). |
| `--clock-skew-ms <N>` | `0` | Seeded per-process virtual monotonic clock offset & monotonic forward drift. |
| `--crash-at-write <N>` | `0` | Inject power-loss rollback on the `N`-th Slot 5 storage `PUT` (`0` = disabled). |
| `--max-syscalls <N>` | `200000` | Per-process total syscall fuel cap (guards against infinite loops). |
| `--expect-exit <N>` | `0` | Expected `SYS_PROC_EXIT` status code for every guest process. |
| `--verbose` | off | Echo guest Slot 4 console/log writes to stdout. |

---

## Deterministic Replay & CI Usage

Every run prints a structured summary line with an ASLR-independent `trace_hash` computed over syscall sequences, UDP fabric TX/RX/fault decisions, virtual clock jumps, storage operations, and exit codes:

```bash
# Run unmodified hello.exe
./build/vopr-exe --bin build/x64/hello.exe --seed 1 --verbose

# Run unmodified Issue #3 UDP loopback + 64x1280B lock-free ring burst test
./build/vopr-exe --bin build/x64/udp_loopback_test.exe --seed 42

# Single-seed deterministic replay under heavy network + clock + storage faults
./build/vopr-exe --bin build/x64/vopr_udp_proto_test.exe \
  --seed 1337 --drop-pct 25 --reorder-pct 30 --dup-pct 20 \
  --latency-ms 10 --clock-skew-ms 50 --crash-at-write 2

# 20-seed CI sweep (exits 0 only if every seed matches --expect-exit with 0 violations)
./build/vopr-exe --bin build/x64/vopr_udp_proto_test.exe \
  --seed 1 --seeds 20 --drop-pct 20 --reorder-pct 25 --dup-pct 15 \
  --latency-ms 8 --clock-skew-ms 40
```

Exit codes:
- `0` — `[VOPR-EXE PASS]`: all guest processes exited cleanly with `--expect-exit` and zero kernel violations.
- `1` — `[VOPR-EXE FAIL]`: exit code mismatch, deadlock, livelock fuel exhaustion, or kernel violation.
- `2` / `3` — CLI / binary read / host setup error.
