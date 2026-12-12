// src/l2_mm/heap.asm — L2 MM: Kernel Arena (std/arena.asm) & Lock-Free Slab Pools (std/slab.asm)
// Spec: docs/spec/03-memory-and-vmm.md §4, 08-kyogre-toolchain-and-gaps.md §4
// Note: Emits ONLY slab.text + atom.text + arena.text (NEVER slab.linux).

import "std/types.asm" as stypes
import "std/arena.asm" as arena
import "std/atomic.asm" as atom
import "std/slab.asm" as slab
import "l0/errors.asm" as err

KSLAB_POOL_COUNT        = 4                 // 0=64B, 1=256B, 2=1024B, 3=2048B
KSLAB_WORDS_PER_POOL    = 4                 // 4 * 64 = 256 tracked slots per pool
KSLAB_MAX_TRACKED_SLOTS = 256

region bss, nobits, align=16
    kern_arena_hdr:    reserve u8[stypes.Arena.SIZE]
    kern_slabs:        reserve u8[KSLAB_POOL_COUNT * slab.SlabPool.SIZE]
    kslab_alloc_bits:  reserve u64[KSLAB_POOL_COUNT * KSLAB_WORDS_PER_POOL]
    karena_lock:       reserve u32
    kslab_pool_ready:  reserve u8[KSLAB_POOL_COUNT]
end

region text
    // karena_init(arg0=buf_va, arg1=size_bytes)
    align 4
    contract karena_init
        inputs    abi.arg0, abi.arg1
        outputs   none
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.t0, flags
        stack_max 16
        stack_net 0
    end
    karena_init:
        do
            let in_buf @ abi.arg0, in_sz @ abi.arg1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            frame save abi.lr, align 16
                a2 := in_sz
                a1 := in_buf
                addr @a0, kern_arena_hdr
                invoke arena.init
                addr @a0, karena_lock
                a1 = 0
                invoke atom.store_release_u32
            end
            ret
        end

    // karena_alloc(arg0=size_bytes, arg1=align_pow2) -> (ret0=ptr, ret1=err)
    // Serialized by IRQ-safe atomic spinlock `karena_lock` for 100% SMP & single-CPU preemption safety!
    align 4
if_arch aarch64
    contract karena_alloc
        inputs    abi.arg0, abi.arg1
        outputs   abi.ret0, abi.ret1
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, x6, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
        stack_max 64
        stack_net 0
    end
elseif_arch x86
    contract karena_alloc
        inputs    abi.arg0, abi.arg1
        outputs   abi.ret0, abi.ret1
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
        stack_max 64
        stack_net 0
    end
end
    karena_alloc:
        do
            let in_sz @ abi.arg0, in_al @ abi.arg1
            let s_sz @ abi.s0, s_al @ abi.s1, saved_irq @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                s_sz = in_sz
                s_al = in_al

                // Save and mask local CPU IRQs before spinning on karena_lock
                if_arch x86
                    pushfq
                    pop @saved_irq
                    cli
                elseif_arch aarch64
                    mrs @saved_irq, daif
                    msr daifset, 2
                end

            .spin_arena:
                addr @a0, karena_lock
                a1 = 1
                invoke atom.exchange_u32
                if r0 ~= 0 then
                    invoke atom.spin_hint
                    goto .spin_arena
                end

                a2 := s_al
                a1 := s_sz
                addr @a0, kern_arena_hdr
                invoke arena.alloc
                s_sz := r0
                s_al := r1

                addr @a0, karena_lock
                a1 = 0
                invoke atom.store_release_u32

                // Restore caller's local CPU IRQ state immediately after releasing karena_lock
                if_arch x86
                    test @saved_irq, 0x200
                    jz .karena_no_sti
                    sti
                .karena_no_sti:
                elseif_arch aarch64
                    msr daif, @saved_irq
                end

                if s_al == 0 then
                    r0 = 0
                    r1 = err.ERR_OOM
                else
                    r0 := s_sz
                    r1 = err.OK
                end
            end
            ret
        end

    // kslab_init(arg0=pool_idx, arg1=slot_size, arg2=slot_count, arg3=buf_va, arg4=buf_bytes) -> ret0=OK(0) or ERR_INVAL
    align 4
    contract kslab_init
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
        stack_max 288
        stack_net 0
    end
    kslab_init:
        do
            let idx @ abi.arg0, ssz @ abi.arg1, scnt @ abi.arg2, buf @ abi.arg3, blen @ abi.arg4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let s_ssz @ abi.s0, s_cnt @ abi.s1, s_buf @ abi.s2, s_len @ abi.s3, s_pool @ abi.s4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            if idx >=u KSLAB_POOL_COUNT then
                r0 = err.ERR_INVAL
                ret
            end
            if scnt == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if scnt >u KSLAB_MAX_TRACKED_SLOTS then
                r0 = err.ERR_INVAL
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(idx_s: u64), align 16
                mem64[stack + frame.idx_s] = idx
                s_ssz = ssz
                s_cnt = scnt
                s_buf = buf
                s_len = blen
                addr @s_pool, kern_slabs
                t0 = slab.SlabPool.SIZE
                t0 *= idx
                s_pool += t0

                // slab_init_buf(pool, buf, buf_len, slot_size, slot_count, flags=0)
                a0 := s_pool
                a1 := s_buf
                a2 := s_len
                a3 := s_ssz
                a4 := s_cnt
                a5 = 0
                invoke slab.init_buffer
                if r0 ~= slab.OK then
                    r0 = err.ERR_INVAL
                else
                    // Zero per-pool allocation tracking bitmap & mark pool ready!
                    t0 = mem64[stack + frame.idx_s]
                    t1 = t0
                    t1 <<= 5                    // idx * (4 * 8 bytes)
                    addr @a0, kslab_alloc_bits
                    a0 += t1
                    t1 = 0
                    mem64[a0 + 0] = t1
                    mem64[a0 + 8] = t1
                    mem64[a0 + 16] = t1
                    mem64[a0 + 24] = t1
                    invoke atom.fence_release
                    addr @a0, kslab_pool_ready
                    t1 = 1
                    mem8[a0 + t0] = t1
                    r0 = err.OK
                end
            end
            ret
        end

    // kslab_alloc(arg0=pool_idx) -> (ret0=ptr, ret1=err)
    // Rejects uninitialized pools (ERR_INVAL) and sets atomic in-use tracking bit for double-free detection!
    align 4
    contract kslab_alloc
        inputs    abi.arg0
        outputs   abi.ret0, abi.ret1
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
        stack_max 128
        stack_net 0
    end
    kslab_alloc:
        do
            let in_idx @ abi.arg0
            let idx @ abi.s0, pool @ abi.s1, ptr @ abi.s2, wptr @ abi.s3, bit @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if in_idx >=u KSLAB_POOL_COUNT then
                r0 = 0
                r1 = err.ERR_INVAL
                ret
            end
            addr @t0, kslab_pool_ready
            t1 = mem8[t0 + in_idx]
            if t1 == 0 then
                r0 = 0
                r1 = err.ERR_INVAL
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                idx = in_idx
                t0 = slab.SlabPool.SIZE
                t0 *= idx
                addr @pool, kern_slabs
                pool += t0

                a0 := pool
                invoke slab.alloc
                if r1 ~= slab.OK then
                    r0 = 0
                    r1 = err.ERR_OOM
                    goto .done
                end
                ptr := r0

                // Compute slot_idx = (ptr - base) / slot_stride and set atomic tracking bit!
                t0 = ptr
                t1 = mem64[pool + slab.SlabPool.base]
                t0 -= t1
                t1 = mem64[pool + slab.SlabPool.slot_stride]
                if_arch x86
                    mov rax, @t0
                    xor edx, edx
                    div @t1
                    mov @t0, rax
                elseif_arch aarch64
                    udiv @t0, @t0, @t1
                end

                // wptr = &kslab_alloc_bits[idx * 4 + (slot_idx >> 6)], bit = 1 << (slot_idx & 63)
                t1 = t0
                t1 >>= 6
                a0 = idx
                a0 <<= 2
                a0 += t1
                a0 <<= 3
                addr @wptr, kslab_alloc_bits
                wptr += a0

                t0 &= 63
                if_arch x86
                    mov @bit, 1
                    mov rcx, @t0
                    shl @bit, cl
                elseif_arch aarch64
                    mov @bit, 1
                    lsl @bit, @bit, @t0
                end

            .set_bit:
                a0 := wptr
                invoke atom.load_acquire_u64
                a1 := r0
                a2 = r0
                a2 |= bit
                a0 := wptr
                invoke atom.compare_exchange_u64
                if r1 == 0 then
                    goto .set_bit
                end

                r0 := ptr
                r1 = err.OK
            .done:
            end
            ret
        end

    // kslab_free(arg0=pool_idx, arg1=ptr) -> ret0=OK(0) or ERR_INVAL
    // Rejects uninitialized pools, OOB/misaligned pointers, AND double-frees (atomic test-and-clear bitmap)!
    align 4
    contract kslab_free
        inputs    abi.arg0, abi.arg1
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
        stack_max 128
        stack_net 0
    end
    kslab_free:
        do
            let in_idx @ abi.arg0, in_ptr @ abi.arg1
            let idx @ abi.s0, pool @ abi.s1, ptr @ abi.s2, wptr @ abi.s3, bit @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if in_idx >=u KSLAB_POOL_COUNT then
                r0 = err.ERR_INVAL
                ret
            end
            addr @t0, kslab_pool_ready
            t1 = mem8[t0 + in_idx]
            if t1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                idx = in_idx
                ptr = in_ptr
                t0 = slab.SlabPool.SIZE
                t0 *= idx
                addr @pool, kern_slabs
                pool += t0

                // Validate bounds & exact slot alignment BEFORE touching tracking bitmap
                t0 = mem64[pool + slab.SlabPool.base]
                t1 = mem64[pool + slab.SlabPool.endp]
                if ptr <u t0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if ptr >=u t1 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t1 = mem64[pool + slab.SlabPool.slot_stride]
                if t1 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                a0 = ptr
                a0 -= t0
                if_arch x86
                    mov rax, @a0
                    xor edx, edx
                    div @t1
                    mov @a1, rax
                elseif_arch aarch64
                    udiv @a1, @a0, @t1
                    msub @a2, @a1, @t1, @a0
                end
                if a2 ~= 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[pool + slab.SlabPool.slot_count]
                if a1 >=u t0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if a1 >=u KSLAB_MAX_TRACKED_SLOTS then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                // Atomic test-and-clear bit BEFORE returning slot to lock-free Treiber freelist!
                t1 = a1
                t1 >>= 6
                a0 = idx
                a0 <<= 2
                a0 += t1
                a0 <<= 3
                addr @wptr, kslab_alloc_bits
                wptr += a0

                t0 = a1
                t0 &= 63
                if_arch x86
                    mov @bit, 1
                    mov rcx, @t0
                    shl @bit, cl
                elseif_arch aarch64
                    mov @bit, 1
                    lsl @bit, @bit, @t0
                end

            .clr_bit:
                a0 := wptr
                invoke atom.load_acquire_u64
                t0 = r0
                t0 &= bit
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                a1 := r0
                a2 = r0
                t0 = bit
                t0 = ~t0
                a2 &= t0
                a0 := wptr
                invoke atom.compare_exchange_u64
                if r1 == 0 then
                    goto .clr_bit
                end

                a0 := pool
                a1 := ptr
                invoke slab.free
                if r0 ~= slab.OK then
                    r0 = err.ERR_INVAL
                else
                    r0 = err.OK
                end
            .done:
            end
            ret
        end
end
