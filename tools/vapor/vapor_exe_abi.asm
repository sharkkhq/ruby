// tools/vapor/vapor_exe_abi.asm — Freestanding Native Linux x86_64 EXE1 Loader + Syscall User Dispatch Engine
// Executes REAL UNMODIFIED Ruby `EXE1` binaries natively on host Linux x86_64 with:
//   - Strict `exe/exe.asm` (`sgex.validate` + `EXE_VAL_F_CHECK_REL0`) validation & W^X `mprotect`
//   - Guarded guest stack + synthetic RO `RubySysPage` at `SYSPAGE_VA = 0x7FFF_FFFF_0000` (ASLR-off safe!)
//   - `prctl(PR_SET_SYSCALL_USER_DISPATCH)` + `SIGSYS` on dedicated 32 KiB `sigaltstack` (`SA_ONSTACK|SA_RESTORER`)
//   - Zero-guest-stack-touch `guest_yield_trampoline` & `guest_exit_trampoline` cooperative coroutine handoff
// Targets: `sysv_x64` Linux. Zero libc, zero linker, 0 bytes on import.

import "std/abi/linux.asm" as lsys
import "std/os/io.asm" as osio
import "std/os/fs.asm" as osfs
import "src/l0_abi/types.asm" as typ
import "src/l0_abi/syspage.asm" as spg
import "exe/abi/exe.asm" as exe
import "exe/exe.asm" as sgex
import "tools/vapor/vapor_hooks.asm" as vhooks
import "tools/vapor/vapor_abi.asm" as vabi

if_arch x86
    bits 64
end

// ---- Linux x86_64 Signal / SUD Constants (verified via gcc offsetof on host) ----
LINUX_SIGSYS                = 31
LINUX_SA_SIGINFO            = 0x00000004
LINUX_SA_ONSTACK            = 0x08000000
LINUX_SA_RESTORER           = 0x04000000
LINUX_SYS_RT_SIGRETURN      = 15
LINUX_SYS_SIGALTSTACK       = 131
LINUX_SYS_PRCTL             = 157
LINUX_PR_SET_SUD            = 59
LINUX_PR_SYS_DISPATCH_OFF   = 0
LINUX_PR_SYS_DISPATCH_ON    = 1
LINUX_MAP_FIXED_NOREPLACE   = 0x100000
LINUX_ALT_STACK_BYTES       = 32768
GUEST_VA_BASE               = 0x0000100000000000    // Deterministic guest VA base (ASLR-independent!)
GUEST_VA_STRIDE_SHIFT       = 36                    // 64 GiB (0x0010_0000_0000) per guest proc slot
GUEST_STK_VA_OFF            = 0x0000000800000000    // +32 GiB stack offset within each slot

// Verified Linux x86_64 ucontext_t.uc_mcontext.gregs[] byte offsets
UC_GREGS_OFF                = 0x28
UC_REG_R8                   = 0x28
UC_REG_R9                   = 0x30
UC_REG_R10                  = 0x38
UC_REG_R11                  = 0x40
UC_REG_R12                  = 0x48
UC_REG_R13                  = 0x50
UC_REG_R14                  = 0x58
UC_REG_R15                  = 0x60
UC_REG_RDI                  = 0x68
UC_REG_RSI                  = 0x70
UC_REG_RBP                  = 0x78
UC_REG_RBX                  = 0x80
UC_REG_RDX                  = 0x88
UC_REG_RAX                  = 0x90
UC_REG_RCX                  = 0x98
UC_REG_RSP                  = 0xA0
UC_REG_RIP                  = 0xA8
UC_REG_EFL                  = 0xB0

// Exact 18-qword register snapshot matching Linux x86_64 ucontext_t.uc_mcontext.gregs[0..17]
struct ExeTrapFrame, layout=c
    r8:  u64        // +0x00
    r9:  u64        // +0x08
    r10: u64        // +0x10
    r11: u64        // +0x18
    r12: u64        // +0x20
    r13: u64        // +0x28
    r14: u64        // +0x30
    r15: u64        // +0x38
    rdi: u64        // +0x40
    rsi: u64        // +0x48
    rbp: u64        // +0x50
    rbx: u64        // +0x58
    rdx: u64        // +0x60
    rax: u64        // +0x68
    rcx: u64        // +0x70
    rsp: u64        // +0x78
    rip: u64        // +0x80
    efl: u64        // +0x88
end
assert ExeTrapFrame.SIZE == 144

// Per-guest execution descriptor (lives in host arena/BSS, NEVER on guest stack!)
struct ExeGuest, layout=c
    coro:            u8[256]        // +0x000  cooperative coroutine context
    trap_frame:      ExeTrapFrame   // +0x100  saved guest CPU state across yields
    sk_ptr:          u64            // +0x190  *SimKernel for this guest
    host_coro_ptr:   u64            // +0x198  *u8 host coroutine context
    mapped_base:     u64            // +0x1A0  mmap base of EXE1 image_span
    mapped_span:     u64            // +0x1A8  EXE1 image_span bytes
    entry_va:        u64            // +0x1B0  mapped_base + entry_rva
    stack_base:      u64            // +0x1B8  mmap base of guarded guest stack
    stack_alloc:     u64            // +0x1C0  stack_bytes + 4096 guard page
    stack_top:       u64            // +0x1C8  16B-aligned top of usable guest stack
    tramp_stack_top: u64            // +0x1D0  16B-aligned host trampoline stack top
    entry_arg:       u64            // +0x1D8  initial arg0 delivered to _start
    running:         u32            // +0x1E0  1=alive, 0=exited
    started:         u32            // +0x1E4  1=coro_init performed
    proc_id:         u32            // +0x1E8  0..MAX_PROCS-1
    pad0:            u32            // +0x1EC
    fpu_state:       u8[512]        // +0x1F0  16B-aligned FXSAVE64 save area (xmm0..xmm15 + mxcsr)
end
assert (ExeGuest.fpu_state & 15) == 0
assert ExeGuest.SIZE == 1008

struct ExeHostPtrs, layout=c
    host_text_start: u64            // +0x00   ehdr (start of always_allow host .text)
    host_text_len:   u64            // +0x08   text_end - ehdr
    fn_on_syscall:   u64            // +0x10   vapor_exe_on_syscall(guest, frame) -> yield_kind
end
assert ExeHostPtrs.SIZE == 24

// ---- Hydro Host FFI Contracts ----

// hydro: function map_syspage(): i64
contract map_syspage
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function read_file_mmap(path_cstr: *const u8, out_len: *u64): u64
contract read_file_mmap
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 320
    stack_net 0
end

// hydro: function exe_load(file_buf: *const u8, file_len: u64, guest: *ExeGuest, tramp_stack_top: u64): i64
contract exe_load
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1280
    stack_net 0
end

// hydro: function exe_unload(guest: *ExeGuest)
contract exe_unload
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function sud_enable(allow_start: u64, allow_len: u64, fn_dispatch: u64): i64
contract sud_enable
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function sud_disable(): i64
contract sud_disable
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function guest_start_or_resume(guest: *ExeGuest)
contract guest_start_or_resume
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

region bss, nobits, align=16
    g_sud_selector:  reserve u8[16]                     // 0=ALLOW, 1=BLOCK (PR_SET_SYSCALL_USER_DISPATCH)
    g_active_guest:  reserve u64[1]                     // *ExeGuest currently running on host CPU
    g_fn_dispatch:   reserve u64[1]                     // callback(guest: *ExeGuest, frame: *SyscallFrame) -> yield_kind
    g_syspage_done:  reserve u32[1]
    g_pad0:          reserve u32[1]
    align 16
    g_alt_stack:     reserve u8[LINUX_ALT_STACK_BYTES]  // 32 KiB dedicated SIGSYS alt-stack
end

region text, align=16

if_arch x86

    // ========================================================================
    // Synthetic RO RubySysPage Mapper at SYSPAGE_VA (ASLR-off / GDB Safe!)
    // ========================================================================
    // map_syspage() -> 0 on success, -errno on failure
    // Caller (vapor_exe_host.asm) has already pivoted host RSP onto an mmap_anon stack
    // and copied CLI args out of the initial Linux stack, so munmap(SYSPAGE_VA) on -EEXIST is 100% safe!
    align 4
    map_syspage:
        cmp dword [rip + g_syspage_done], 0
        jne .sp_already

        // 1. Try MAP_FIXED_NOREPLACE at SYSPAGE_VA (0x0000_7FFF_FFFF_0000)
        mov rdi, typ.SYSPAGE_VA
        mov esi, 4096
        mov edx, lsys.PROT_READ | lsys.PROT_WRITE
        mov r10d, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS | LINUX_MAP_FIXED_NOREPLACE
        mov r8, -1
        xor r9d, r9d
        mov eax, lsys.SYS_MMAP
        syscall
        cmp rax, -4096
        jbe .sp_mapped

        // If -EEXIST (-17, e.g. ASLR off or GDB initial stack overlap), unmap & retry!
        cmp rax, -lsys.EEXIST
        jne .sp_fail

        mov rdi, typ.SYSPAGE_VA
        mov esi, 4096
        mov eax, lsys.SYS_MUNMAP
        syscall

        mov rdi, typ.SYSPAGE_VA
        mov esi, 4096
        mov edx, lsys.PROT_READ | lsys.PROT_WRITE
        mov r10d, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS | lsys.MAP_FIXED
        mov r8, -1
        xor r9d, r9d
        mov eax, lsys.SYS_MMAP
        syscall
        cmp rax, -4096
        ja .sp_fail

    .sp_mapped:
        // Populate RubySysPage with clock_flags = 0 (forces SYS_CLOCK_MONOTONIC fallback!)
        mov rdi, typ.SYSPAGE_VA
        mov rcx, spg.SYSPAGE_MAGIC
        mov qword [rdi + spg.RubySysPage.magic], rcx
        mov dword [rdi + spg.RubySysPage.abi_version], spg.SYSPAGE_ABI_VERSION
        mov dword [rdi + spg.RubySysPage.arch_id], typ.ARCH_ID_X86_64
        mov dword [rdi + spg.RubySysPage.page_size], 4096
        mov dword [rdi + spg.RubySysPage.page_shift], 12
        mov dword [rdi + spg.RubySysPage.cpu_count], 1
        mov dword [rdi + spg.RubySysPage.clock_flags], 0

        // Seal Read-Only
        mov rdi, typ.SYSPAGE_VA
        mov esi, 4096
        mov edx, lsys.PROT_READ
        mov eax, lsys.SYS_MPROTECT
        syscall
        cmp rax, -4096
        ja .sp_fail

        mov dword [rip + g_syspage_done], 1
    .sp_already:
        xor eax, eax
        ret
    .sp_fail:
        ret

    // ========================================================================
    // Read Whole File Into Anonymous mmap Buffer
    // ========================================================================
    // read_file_mmap(rdi=path_cstr, rsi=out_len_ptr) -> rax=buf_ptr (0 on error)
    align 4
    read_file_mmap:
        push rbx
        push rbp
        push r12
        push r13
        push r14
        sub rsp, 160                            // 5 pushes (40B) + 8 ret = 48B + 160B = 208B (16B aligned!)
        mov rbx, rdi                            // path_cstr
        mov r12, rsi                            // out_len_ptr
        mov qword [r12], 0

        mov rdi, lsys.AT_FDCWD
        mov rsi, rbx
        xor edx, edx                            // O_RDONLY
        xor r10d, r10d
        mov eax, lsys.SYS_OPENAT
        syscall
        test rax, rax
        js .rf_err
        mov r13, rax                            // fd

        // fstat(fd, &st)
        mov rdi, r13
        mov rsi, rsp
        mov eax, lsys.SYS_FSTAT
        syscall
        test rax, rax
        js .rf_close_err

        mov r14, qword [rsp + lsys.LinuxStat.st_size]
        test r14, r14
        jle .rf_close_err
        mov rax, 67108864                       // 64 MiB cap
        cmp r14, rax
        ja .rf_close_err

        // mmap_anon(align_up(size, 4096))
        mov rdi, r14
        add rdi, 4095
        and rdi, -4096
        call vabi.mmap_anon
        test rax, rax
        jz .rf_close_err
        mov rbp, rax                            // buf_ptr

        // fd_read_all(fd, buf, size)
        mov rdi, r13
        mov rsi, rbp
        mov rdx, r14
        call vabi.fd_read_all
        cmp rax, r14
        jne .rf_unmap_err

        // close(fd)
        mov rdi, r13
        call vabi.fd_close
        mov qword [r12], r14
        mov rax, rbp
        add rsp, 160
        pop r14
        pop r13
        pop r12
        pop rbp
        pop rbx
        ret

    .rf_unmap_err:
        mov rdi, rbp
        mov rsi, r14
        add rsi, 4095
        and rsi, -4096
        call vabi.munmap_pages
    .rf_close_err:
        mov rdi, r13
        call vabi.fd_close
    .rf_err:
        xor eax, eax
        add rsp, 160
        pop r14
        pop r13
        pop r12
        pop rbp
        pop rbx
        ret

    // ========================================================================
    // Strict W^X EXE1 Validator, Mapper, REL0 Relocator & Guarded Stack Loader
    // ========================================================================
    // exe_load(rdi=file_buf, rsi=file_len, rdx=guest_ptr, rcx=tramp_stack_top) -> 0 ok, <0 err
    align 4
    exe_load:
        push rbx
        push rbp
        push r12
        push r13
        push r14
        push r15
        // 6 pushes (48B) + 8 ret = 56B -> sub 184B makes rsp%16 == 0!
        // [rsp+0..15]   = ExePolicy (16B)
        // [rsp+16..159] = ExeInfo (144B)
        // [rsp+160..167]= tramp_stack_top
        // [rsp+168..175]= seg_idx scratch
        sub rsp, 184

        mov r12, rdi                            // file_buf
        mov r13, rsi                            // file_len
        mov r14, rdx                            // guest_ptr
        mov qword [rsp + 160], rcx              // tramp_stack_top

        // 1. Validate EXE1 + REL0 via audited exe/exe.asm (`sgex.validate`)
        mov byte  [rsp + sgex.ExePolicy.expected_arch], exe.EXE_ARCH_X64
        mov byte  [rsp + sgex.ExePolicy.expected_kind], exe.EXE_KIND_USER
        mov byte  [rsp + sgex.ExePolicy.host_page_shift], 12
        mov byte  [rsp + sgex.ExePolicy._pad0], 0
        mov dword [rsp + sgex.ExePolicy.flags], sgex.EXE_VAL_F_CHECK_REL0
        mov qword [rsp + sgex.ExePolicy.host_isa_mask], 0

        mov rdi, r12
        mov rsi, r13
        mov rdx, rsp                            // &policy
        lea rcx, [rsp + 16]                     // &info
        call sgex.validate
        test rax, rax
        jnz .el_fail

        // 2. mmap contiguous image_span RW (respecting EXE_F_FIXED vs EXE_F_PIC)
        mov rsi, qword [rsp + 16 + sgex.ExeInfo.image_span]
        mov eax, dword [rsp + 16 + sgex.ExeInfo.flags]
        test eax, exe.EXE_F_FIXED
        jz .el_map_pic

        mov rdi, qword [rsp + 16 + sgex.ExeInfo.image_base]
        mov edx, lsys.PROT_READ | lsys.PROT_WRITE
        mov r10d, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS | LINUX_MAP_FIXED_NOREPLACE
        mov r8, -1
        xor r9d, r9d
        mov eax, lsys.SYS_MMAP
        syscall
        cmp rax, -4096
        jbe .el_mapped
        mov rax, -12                            // -ENOMEM / fixed VA collision
        jmp .el_fail

    .el_map_pic:
        // Deterministic per-process image VA hint via MAP_FIXED_NOREPLACE (ASLR-independent!);
        // fall back to kernel-chosen mmap(NULL, ...) only on -EEXIST.
        mov eax, dword [r14 + ExeGuest.proc_id]
        shl rax, GUEST_VA_STRIDE_SHIFT
        mov rdi, GUEST_VA_BASE
        add rdi, rax
        mov edx, lsys.PROT_READ | lsys.PROT_WRITE
        mov r10d, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS | LINUX_MAP_FIXED_NOREPLACE
        mov r8, -1
        xor r9d, r9d
        mov eax, lsys.SYS_MMAP
        syscall
        cmp rax, -4096
        jbe .el_mapped
        cmp rax, -lsys.EEXIST
        jne .el_fail

        xor edi, edi
        mov rsi, qword [rsp + 16 + sgex.ExeInfo.image_span]
        mov edx, lsys.PROT_READ | lsys.PROT_WRITE
        mov r10d, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS
        mov r8, -1
        xor r9d, r9d
        mov eax, lsys.SYS_MMAP
        syscall
        cmp rax, -4096
        ja .el_fail

    .el_mapped:
        mov r15, rax                            // mapped_base (anonymous mmap is already zeroed for .bss!)
        mov qword [r14 + ExeGuest.mapped_base], r15
        mov rax, qword [rsp + 16 + sgex.ExeInfo.image_span]
        mov qword [r14 + ExeGuest.mapped_span], rax

        // 3. Copy each ExeSegment's file_size bytes from file_off -> mapped_base + vaddr_rva
        xor ebx, ebx                            // seg_idx = 0
        movzx ebp, byte [rsp + 16 + sgex.ExeInfo.seg_count]
    .el_copy_seg:
        cmp rbx, rbp
        jae .el_copy_done
        mov rdi, r12
        mov rsi, rbx
        call sgex.segment                       // rax = ExeSegment*
        mov ecx, dword [rax + exe.ExeSegment.file_size]
        test rcx, rcx
        jz .el_copy_next
        mov rdi, qword [rax + exe.ExeSegment.vaddr_rva]
        add rdi, r15                            // dst
        mov rsi, qword [rax + exe.ExeSegment.file_off]
        add rsi, r12                            // src
        // Byte/qword copy (rcx bytes)
        cld
        rep movsb
    .el_copy_next:
        inc rbx
        jmp .el_copy_seg
    .el_copy_done:

        // 4. Apply REL0 relocations if present (load_bias = mapped_base - info.image_base)
        mov eax, dword [rsp + 16 + sgex.ExeInfo.rel0_off]
        mov ecx, dword [rsp + 16 + sgex.ExeInfo.rel0_size]
        test eax, eax
        jz .el_rel_done
        test ecx, ecx
        jz .el_rel_done
        mov rdx, r15
        sub rdx, qword [rsp + 16 + sgex.ExeInfo.image_base] // load_bias
        test rdx, rdx
        jz .el_rel_done
        lea rsi, [r12 + rax]                    // rel0 u64[] ptr
        shr rcx, 3                              // count = rel0_size / 8
    .el_rel_loop:
        mov rdi, qword [rsi]                    // rva
        add qword [r15 + rdi], rdx
        add rsi, 8
        dec rcx
        jnz .el_rel_loop
    .el_rel_done:

        // 5. Enforce strict W^X permissions (PROT_NONE entire span first for guard gaps, then per-segment!)
        mov rdi, r15
        mov rsi, qword [rsp + 16 + sgex.ExeInfo.image_span]
        xor edx, edx                            // PROT_NONE
        call vabi.mprotect_pages
        test rax, rax
        js .el_fail_unmap

        xor ebx, ebx
        movzx ebp, byte [rsp + 16 + sgex.ExeInfo.seg_count]
    .el_prot_seg:
        cmp rbx, rbp
        jae .el_prot_done
        mov rdi, r12
        mov rsi, rbx
        call sgex.segment                       // rax = ExeSegment*
        movzx ecx, byte [rax + exe.ExeSegment.kind]
        mov edx, lsys.PROT_READ                 // default SEG_RO / SEG_RO_REL
        cmp ecx, exe.SEG_RX
        jne .el_chk_rw
        mov edx, lsys.PROT_READ | lsys.PROT_EXEC
        jmp .el_do_prot
    .el_chk_rw:
        cmp ecx, exe.SEG_RW
        jne .el_do_prot
        mov edx, lsys.PROT_READ | lsys.PROT_WRITE
    .el_do_prot:
        mov rdi, qword [rax + exe.ExeSegment.vaddr_rva]
        add rdi, r15
        mov rsi, qword [rax + exe.ExeSegment.mem_size]
        call vabi.mprotect_pages
        test rax, rax
        js .el_fail_unmap
        inc rbx
        jmp .el_prot_seg
    .el_prot_done:

        // 6. Map guarded guest stack (4 KiB bottom PROT_NONE guard + page-aligned stack_bytes RW)
        mov ebx, dword [rsp + 16 + sgex.ExeInfo.stack_bytes]
        test rbx, rbx
        jnz .el_have_stk
        mov ebx, exe.EXE_DEFAULT_STACK_BYTES
    .el_have_stk:
        add rbx, 4095
        and rbx, -4096                          // page-align stack_bytes!
        add rbx, 4096                           // + 1 bottom guard page
        // Deterministic per-process stack VA hint via MAP_FIXED_NOREPLACE (fallback on -EEXIST)
        mov eax, dword [r14 + ExeGuest.proc_id]
        shl rax, GUEST_VA_STRIDE_SHIFT
        mov rdi, GUEST_VA_BASE + GUEST_STK_VA_OFF
        add rdi, rax
        mov rsi, rbx
        mov edx, lsys.PROT_READ | lsys.PROT_WRITE
        mov r10d, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS | LINUX_MAP_FIXED_NOREPLACE
        mov r8, -1
        xor r9d, r9d
        mov eax, lsys.SYS_MMAP
        syscall
        cmp rax, -4096
        jbe .el_stk_mapped
        cmp rax, -lsys.EEXIST
        jne .el_fail_unmap

        mov rdi, rbx
        call vabi.mmap_anon
        test rax, rax
        jnz .el_stk_mapped
        mov rax, -12                            // -ENOMEM
        jmp .el_fail_unmap
    .el_stk_mapped:
        mov rbp, rax                            // stack_base
        mov rdi, rbp
        mov esi, 4096
        xor edx, edx                            // PROT_NONE guard page!
        call vabi.mprotect_pages
        test rax, rax
        js .el_fail_unmap_stk

        // 7. Populate ExeGuest fields
        mov rax, qword [rsp + 16 + sgex.ExeInfo.entry_rva]
        add rax, r15
        mov qword [r14 + ExeGuest.entry_va], rax
        mov qword [r14 + ExeGuest.stack_base], rbp
        mov qword [r14 + ExeGuest.stack_alloc], rbx
        lea rax, [rbp + rbx]
        and rax, -16                            // 16B-aligned guest stack top!
        mov qword [r14 + ExeGuest.stack_top], rax
        mov rax, qword [rsp + 160]
        and rax, -16                            // 16B-aligned host trampoline stack top!
        mov qword [r14 + ExeGuest.tramp_stack_top], rax
        mov qword [r14 + ExeGuest.entry_arg], 0
        mov dword [r14 + ExeGuest.running], 1
        mov dword [r14 + ExeGuest.started], 0

        xor eax, eax
        add rsp, 184
        pop r15
        pop r14
        pop r13
        pop r12
        pop rbp
        pop rbx
        ret

    .el_fail_unmap_stk:
        mov r12, rax
        mov rdi, rbp
        mov rsi, rbx
        call vabi.munmap_pages
        mov rax, r12
    .el_fail_unmap:
        mov rbx, rax
        mov rdi, r15
        mov rsi, qword [rsp + 16 + sgex.ExeInfo.image_span]
        call vabi.munmap_pages
        mov qword [r14 + ExeGuest.mapped_base], 0
        mov qword [r14 + ExeGuest.mapped_span], 0
        mov rax, rbx
    .el_fail:
        add rsp, 184
        pop r15
        pop r14
        pop r13
        pop r12
        pop rbp
        pop rbx
        ret

    // exe_unload(rdi=guest_ptr)
    align 4
    exe_unload:
        push rbx
        mov rbx, rdi
        mov rdi, qword [rbx + ExeGuest.mapped_base]
        test rdi, rdi
        jz .eu_stk
        mov rsi, qword [rbx + ExeGuest.mapped_span]
        call vabi.munmap_pages
        mov qword [rbx + ExeGuest.mapped_base], 0
        mov qword [rbx + ExeGuest.mapped_span], 0
    .eu_stk:
        mov rdi, qword [rbx + ExeGuest.stack_base]
        test rdi, rdi
        jz .eu_done
        mov rsi, qword [rbx + ExeGuest.stack_alloc]
        call vabi.munmap_pages
        mov qword [rbx + ExeGuest.stack_base], 0
        mov qword [rbx + ExeGuest.stack_alloc], 0
    .eu_done:
        mov dword [rbx + ExeGuest.running], 0
        mov dword [rbx + ExeGuest.started], 0
        pop rbx
        ret

    // ========================================================================
    // Syscall User Dispatch (PR_SET_SYSCALL_USER_DISPATCH) + SIGSYS + Trampolines
    // ========================================================================

    // rt_sigreturn restorer (lives inside always_allow host .text -> NEVER traps!)
    align 16
    sigsys_restorer:
        mov eax, LINUX_SYS_RT_SIGRETURN
        syscall

    // SIGSYS (31) handler running on dedicated 32 KiB sigaltstack (SA_SIGINFO | SA_ONSTACK | SA_RESTORER)
    // Inputs: rdi=signo(31), rsi=siginfo_t*, rdx=ucontext_t*
    align 16
    sigsys_handler:
        // FIRST INSTRUCTION: disarm SUD so host syscalls inside sim_kernel (mmap/mprotect/write) never trap!
        mov byte [rip + g_sud_selector], 0

        // Entry rsp % 16 == 8 (sa_restorer at [rsp]). 3 pushes (24B) + 96B local = 120B -> rsp % 16 == 0!
        push rbx
        push rbp
        push r12
        sub rsp, 96                             // [rsp + 0..79] = vhooks.SyscallFrame

        mov r12, rdx                            // r12 = ucontext_t*
        mov rbx, qword [rip + g_active_guest]   // rbx = ExeGuest*

        // Extract Ruby syscall wire ABI registers from ucontext.uc_mcontext.gregs[]
        // Note: on Linux SIGSYS, REG_RIP already points to `syscall + 2` — DO NOT add +2!
        mov rax, qword [r12 + UC_REG_RAX]
        mov qword [rsp + vhooks.SyscallFrame.sys_num], rax
        mov rax, qword [r12 + UC_REG_RDI]
        mov qword [rsp + vhooks.SyscallFrame.a0], rax
        mov rax, qword [r12 + UC_REG_RSI]
        mov qword [rsp + vhooks.SyscallFrame.a1], rax
        mov rax, qword [r12 + UC_REG_RDX]
        mov qword [rsp + vhooks.SyscallFrame.a2], rax
        mov rax, qword [r12 + UC_REG_R10]
        mov qword [rsp + vhooks.SyscallFrame.a3], rax
        mov rax, qword [r12 + UC_REG_R8]
        mov qword [rsp + vhooks.SyscallFrame.a4], rax
        mov rax, qword [r12 + UC_REG_R9]
        mov qword [rsp + vhooks.SyscallFrame.a5], rax
        mov qword [rsp + vhooks.SyscallFrame.ret0], 0
        mov qword [rsp + vhooks.SyscallFrame.ret1], 0

        // Call Hydro callback: vapor_exe_on_syscall(rdi=guest, rsi=&frame) -> rax=yield_kind
        mov rdi, rbx
        mov rsi, rsp
        mov r11, qword [rip + g_fn_dispatch]
        call r11

        test rax, rax
        jnz .sh_deferred

        // Immediate syscall (yield_kind == 0): write (ret0, ret1) into ucontext & resume via rt_sigreturn!
        mov rcx, qword [rsp + vhooks.SyscallFrame.ret0]
        mov qword [r12 + UC_REG_RAX], rcx
        mov rcx, qword [rsp + vhooks.SyscallFrame.ret1]
        mov qword [r12 + UC_REG_RDX], rcx

        add rsp, 96
        pop r12
        pop rbp
        pop rbx
        // Re-arm SUD before rt_sigreturn (sigsys_restorer is inside always_allow host .text!)
        mov byte [rip + g_sud_selector], 1
        ret

    .sh_deferred:
        cmp rax, 3                              // YIELD_EXIT (SYS_PROC_EXIT or fatal violation)
        je .sh_exit

        // YIELD_PORT_WAIT (1) or YIELD_THREAD_YIELD (2):
        // Save all 18 guest registers from ucontext.gregs[0..17] into guest.trap_frame (NEVER on guest stack!)
        lea rsi, [r12 + UC_GREGS_OFF]
        lea rdi, [rbx + ExeGuest.trap_frame]
        mov ecx, 18
        cld
        rep movsq

        // For YIELD_THREAD_YIELD (2), pre-write immediate (ret0, ret1) into trap_frame
        cmp rax, 2
        jne .sh_redir_yield
        mov rcx, qword [rsp + vhooks.SyscallFrame.ret0]
        mov qword [rbx + ExeGuest.trap_frame + ExeTrapFrame.rax], rcx
        mov rcx, qword [rsp + vhooks.SyscallFrame.ret1]
        mov qword [rbx + ExeGuest.trap_frame + ExeTrapFrame.rdx], rcx

    .sh_redir_yield:
        // Redirect rt_sigreturn to guest_yield_trampoline on host tramp_stack (cleanly exits SIGSYS context!)
        lea rcx, [rip + guest_yield_trampoline]
        mov qword [r12 + UC_REG_RIP], rcx
        mov rcx, qword [rbx + ExeGuest.tramp_stack_top]
        mov qword [r12 + UC_REG_RSP], rcx
        mov qword [r12 + UC_REG_RDI], rbx
        // Leave g_sud_selector = 0 (ALLOW) while running host trampoline & scheduler!
        add rsp, 96
        pop r12
        pop rbp
        pop rbx
        ret

    .sh_exit:
        lea rcx, [rip + guest_exit_trampoline]
        mov qword [r12 + UC_REG_RIP], rcx
        mov rcx, qword [rbx + ExeGuest.tramp_stack_top]
        mov qword [r12 + UC_REG_RSP], rcx
        mov qword [r12 + UC_REG_RDI], rbx
        // Leave g_sud_selector = 0 (ALLOW)
        add rsp, 96
        pop r12
        pop rbp
        pop rbx
        ret

    // Zero-guest-stack-touch cooperative yield trampoline!
    // Entered via rt_sigreturn on guest.tramp_stack_top (16B aligned) with rdi = ExeGuest*.
    // Preserves full x87/SSE state (xmm0..xmm15 + mxcsr) via fxsave64/fxrstor64 and sanitizes
    // rcx/r11 on return to match hardware x86_64 `syscall` semantics (zero host pointer leakage!).
    align 16
    guest_yield_trampoline:
        mov rbx, rdi
        lea rax, [rbx + ExeGuest.fpu_state]
        fxsave64 [rax]
        lea rdi, [rbx + ExeGuest.coro]
        mov rsi, qword [rbx + ExeGuest.host_coro_ptr]
        call vabi.coro_switch

        // --- Host scheduler resumed this guest! ---
        // Restore full guest FPU/SSE state (xmm0..xmm15 + mxcsr)
        lea rax, [rbx + ExeGuest.fpu_state]
        fxrstor64 [rax]

        // Host already populated trap_frame.rax & trap_frame.rdx (for PORT_WAIT / THREAD_YIELD).
        // Restore guest state WITHOUT writing a single byte to guest stack or red zone!
        // Note: x86_64 `syscall` architecturally clobbers RCX (= next RIP) & R11 (= RFLAGS).
        lea rcx, [rbx + ExeGuest.trap_frame]
        xor r11d, r11d                          // sanitize R11 BEFORE popfq so guest RFLAGS is untouched!
        push qword [rcx + ExeTrapFrame.efl]     // uses HOST tramp_stack, NEVER guest stack!
        popfq
        mov r8,  qword [rcx + ExeTrapFrame.r8]
        mov r9,  qword [rcx + ExeTrapFrame.r9]
        mov r10, qword [rcx + ExeTrapFrame.r10]
        mov r12, qword [rcx + ExeTrapFrame.r12]
        mov r13, qword [rcx + ExeTrapFrame.r13]
        mov r14, qword [rcx + ExeTrapFrame.r14]
        mov r15, qword [rcx + ExeTrapFrame.r15]
        mov rdi, qword [rcx + ExeTrapFrame.rdi]
        mov rsi, qword [rcx + ExeTrapFrame.rsi]
        mov rbp, qword [rcx + ExeTrapFrame.rbp]
        mov rbx, qword [rcx + ExeTrapFrame.rbx]
        mov rdx, qword [rcx + ExeTrapFrame.rdx]
        mov rax, qword [rcx + ExeTrapFrame.rax]
        mov rsp, qword [rcx + ExeTrapFrame.rsp] // switch to untouched guest stack!
        mov byte [rip + g_sud_selector], 1      // re-arm SYSCALL_DISPATCH_FILTER_BLOCK!
        mov rcx, qword [rcx + ExeTrapFrame.rip] // sanitize RCX = next_rip (zero host BSS pointer leak!)
        jmp rcx                                 // resume directly at syscall + 2!

    // Clean guest exit trampoline (entered via rt_sigreturn on guest.tramp_stack_top with rdi = ExeGuest*)
    align 16
    guest_exit_trampoline:
        mov rbx, rdi
        mov dword [rbx + ExeGuest.running], 0
        lea rdi, [rbx + ExeGuest.coro]
        mov rsi, qword [rbx + ExeGuest.host_coro_ptr]
        call vabi.coro_switch
        // Never resumed; defensive halt
        mov rdi, 98
        jmp vabi.proc_exit

    // Initial guest entry point (invoked by vabi.coro_trampoline with rdi = ExeGuest*)
    align 16
    guest_first_enter:
        mov r11, qword [rdi + ExeGuest.entry_va]
        mov rsp, qword [rdi + ExeGuest.stack_top]
        mov rdi, qword [rdi + ExeGuest.entry_arg]
        xor eax, eax
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        xor esi, esi
        xor ebp, ebp
        xor r8d, r8d
        xor r9d, r9d
        xor r10d, r10d
        xor r12d, r12d
        xor r13d, r13d
        xor r14d, r14d
        xor r15d, r15d
        mov byte [rip + g_sud_selector], 1      // arm SYSCALL_DISPATCH_FILTER_BLOCK!
        jmp r11

    // sud_enable(rdi=allow_start, rsi=allow_len, rdx=fn_dispatch) -> 0 ok, -errno err
    align 4
    sud_enable:
        push rbx
        push r12
        push r13
        sub rsp, 64                             // 24B stack_t at [rsp], 32B KernelSigAction at [rsp+32] (rsp%16 == 0)
        mov r12, rdi                            // allow_start
        mov r13, rsi                            // allow_len
        mov qword [rip + g_fn_dispatch], rdx
        mov byte [rip + g_sud_selector], 0

        // 1. Install 32 KiB sigaltstack
        lea rax, [rip + g_alt_stack]
        mov qword [rsp + 0], rax                // ss_sp
        mov qword [rsp + 8], 0                  // ss_flags = 0
        mov qword [rsp + 16], LINUX_ALT_STACK_BYTES // ss_size = 32768
        mov rdi, rsp
        xor esi, esi
        mov eax, LINUX_SYS_SIGALTSTACK
        syscall
        cmp rax, -4096
        ja .se_done

        // 2. Install SIGSYS (31) handler with SA_SIGINFO | SA_ONSTACK | SA_RESTORER
        lea rax, [rip + sigsys_handler]
        mov qword [rsp + 32 + lsys.KernelSigAction.sa_handler], rax
        mov rax, LINUX_SA_SIGINFO | LINUX_SA_ONSTACK | LINUX_SA_RESTORER
        mov qword [rsp + 32 + lsys.KernelSigAction.sa_flags], rax
        lea rax, [rip + sigsys_restorer]
        mov qword [rsp + 32 + lsys.KernelSigAction.sa_restorer], rax
        mov qword [rsp + 32 + lsys.KernelSigAction.sa_mask], 0

        mov edi, LINUX_SIGSYS
        lea rsi, [rsp + 32]
        xor edx, edx
        mov r10d, lsys.SIGSET_SIZE
        mov eax, lsys.SYS_RT_SIGACTION
        syscall
        cmp rax, -4096
        ja .se_done

        // 3. Enable PR_SET_SYSCALL_USER_DISPATCH with always_allow = [allow_start, allow_start+allow_len)
        mov edi, LINUX_PR_SET_SUD
        mov esi, LINUX_PR_SYS_DISPATCH_ON
        mov rdx, r12                            // allow_start
        mov r10, r13                            // allow_len
        lea r8,  [rip + g_sud_selector]
        mov eax, LINUX_SYS_PRCTL
        syscall

    .se_done:
        add rsp, 64
        pop r13
        pop r12
        pop rbx
        ret

    // sud_disable() -> 0 ok, -errno err
    align 4
    sud_disable:
        mov byte [rip + g_sud_selector], 0
        mov edi, LINUX_PR_SET_SUD
        mov esi, LINUX_PR_SYS_DISPATCH_OFF
        xor edx, edx
        xor r10d, r10d
        xor r8d, r8d
        mov eax, LINUX_SYS_PRCTL
        syscall
        ret

    // guest_start_or_resume(rdi=guest_ptr)
    align 4
    guest_start_or_resume:
        push rbx
        mov rbx, rdi
        mov qword [rip + g_active_guest], rbx
        cmp dword [rbx + ExeGuest.started], 0
        jne .gsr_resume
        mov dword [rbx + ExeGuest.started], 1
        lea rdi, [rbx + ExeGuest.coro]
        mov rsi, qword [rbx + ExeGuest.tramp_stack_top]
        lea rdx, [rip + guest_first_enter]
        mov rcx, rbx
        call vabi.coro_init
    .gsr_resume:
        mov rdi, qword [rbx + ExeGuest.host_coro_ptr]
        lea rsi, [rbx + ExeGuest.coro]
        call vabi.coro_switch
        pop rbx
        ret

else
    // Non-x86_64 stub (PR_SET_SYSCALL_USER_DISPATCH EXE1 execution is x86_64 Linux)
    map_syspage:
        mov x0, -38
        ret
    read_file_mmap:
        mov x0, 0
        ret
    exe_load:
        mov x0, -38
        ret
    exe_unload:
        ret
    sud_enable:
        mov x0, -38
        ret
    sud_disable:
        mov x0, 0
        ret
    guest_start_or_resume:
        ret
end

end
