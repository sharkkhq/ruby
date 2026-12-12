// user/network/listen_host_test.asm — Portable Cross-OS Dual-Arch Host Unit Test for Wave 3 M3.1 TCP Listen / SynRcvd
// Proves:
//   - Compile-time TcpSock.SIZE == 96 (4 KiB Live-Handover Ceiling preserved) & enum/opcode values
//   - SYN -> SYN+ACK frame round-trip build & parse
//   - Duplicate SYN in SynRcvd -> ACT_SEND_SYN_ACK
//   - Invalid ACK (ack != snd_nxt) in SynRcvd -> ignored (0)
//   - Valid 3-way handshake ACK in SynRcvd -> Established + ACT_ACCEPTED
//   - Valid 3-way handshake ACK with piggybacked payload -> Established + ACT_ACCEPTED | ACT_DELIVER_DATA | ACT_SEND_ACK
//   - RST in SynRcvd -> Closed + ACT_PEER_RST | ACT_SOCK_CLOSED
//   - SynRcvd tick before deadline -> 0 (no-op)
//   - SynRcvd 3-retry SYN+ACK retransmission -> ACT_SEND_SYN_ACK x3
//   - SynRcvd 4th expiry (timeout after 3 retries) -> Closed + ACT_SOCK_CLOSED
//
// Standalone executable (zero libc, zero linker) on darwin_a64, sysv_x64, and aapcs64.

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
    import "std/abi/darwin.asm" as dsys
else
    org 0x400000
    import "std/elf64_exe.asm" as elf_exe
end

import "std/mem.asm" as mem
import "user/lib/network_messages.asm" as pnet
import "user/network/tcp_core.asm" as tcp

if_arch x86
    bits 64
end

// Compile-time architectural & wire-protocol proofs
assert tcp.TcpSock.SIZE == 96
assert tcp.TcpState__Listen == 6
assert tcp.TcpState__SynRcvd == 7
assert pnet.NETD_OP_LISTEN == 7
assert pnet.NETD_OP_ACCEPT == 8
assert pnet.NETD_OP_UNLISTEN == 9
assert pnet.NETD_FLAG_CAN_LISTEN == 1

struct TestArena, layout=c
    sock:      u8[tcp.TcpSock.SIZE]
    bargs:     u8[tcp.TcpBuildArgs.SIZE]
    parsed:    u8[tcp.TcpParsed.SIZE]
    frame_buf: u8[256]
    fail_buf:  u8[8]
end

BSS_SIZE       = TestArena.SIZE
SYNRCVD_RTO_NS = 500000000
MSG_PASS_LEN   = 97
MSG_FAIL_LEN   = 33

if_abi darwin_a64
ehdr:
    emit mo_exe.hdr_minimal_bss(entry=_start, base=ehdr, text_end=text_end, file_end=file_end, bss_size=BSS_SIZE, uuid0=0x6e657464, uuid1=0x6c697374, uuid2=0x74657374, uuid3=0x30303031)
else
ehdr:
    emit elf_exe.wx(entry=_start, text_end=file_end, mem_end=file_end + BSS_SIZE)
end

contract host_write
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract host_exit
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract fail_step
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract run_all_tests
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

align 4
_start:
if_arch aarch64
    bl run_all_tests
    bl host_exit
else
    and rsp, -16
    call run_all_tests
    mov rdi, rax
    call host_exit
end

align 4
host_write:
if_abi darwin_a64
    mov x16, dsys.SYS_WRITE
    svc 0x80
    ret
elseif_arch aarch64
    mov x8, 64
    svc 0
    ret
else
    mov eax, 1
    syscall
    ret
end

align 4
host_exit:
if_abi darwin_a64
    mov x16, dsys.SYS_EXIT
    svc 0x80
    ret
elseif_arch aarch64
    mov x8, 94
    svc 0
    ret
else
    mov eax, 231
    syscall
    ret
end

// fail_step(arg0=u32 step_id 1..99)
align 4
fail_step:
    do
        let code_s @ abi.s0
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, align 16
            code_s := a0
            a0 = 2
            addr @a1, msg_fail
            a2 = MSG_FAIL_LEN
            invoke host_write

            addr @a1, bss_base
            movi @t0, TestArena.fail_buf
            a1 += t0
            t0 := code_s
            t1 = 0
            while t0 >=u 10 do
                t0 -= 10
                t1 += 1
            end
            t1 += 48
            mem8[a1 + 0] = t1
            t0 += 48
            mem8[a1 + 1] = t0
            t0 = 10
            mem8[a1 + 2] = t0

            a0 = 2
            a2 = 3
            invoke host_write

            a0 = 1
            invoke host_exit
        end
        ret
    end

align 4
run_all_tests:
    do
        let arena @ abi.s0, sk @ abi.s1, ba @ abi.s2, pr @ abi.s3, fb @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
            addr @arena, bss_base
            sk := arena
            movi @t0, TestArena.sock
            sk += t0
            ba := arena
            movi @t0, TestArena.bargs
            ba += t0
            pr := arena
            movi @t0, TestArena.parsed
            pr += t0
            fb := arena
            movi @t0, TestArena.frame_buf
            fb += t0

            // ---- Check 1: Build & parse inbound SYN frame (client 10.0.2.2:54321 -> server 10.0.2.15:8080) ----
            a0 := ba
            a1 = tcp.TcpBuildArgs.SIZE
            invoke tcp.zero_bytes
            addr @t0, peer_mac
            mem64[ba + tcp.TcpBuildArgs.my_mac] = t0
            addr @t0, srv_mac
            mem64[ba + tcp.TcpBuildArgs.dst_mac] = t0
            movi @t0, tcp.GATEWAY_IP_NBO
            mem32[ba + tcp.TcpBuildArgs.my_ip] = t0:32
            movi @t0, tcp.GUEST_IP_NBO
            mem32[ba + tcp.TcpBuildArgs.dst_ip] = t0:32
            movi @t0, 0x1000
            mem32[ba + tcp.TcpBuildArgs.seq] = t0:32
            t0 = 0
            mem32[ba + tcp.TcpBuildArgs.ack] = t0:32
            mem32[ba + tcp.TcpBuildArgs.plen] = t0:32
            movi @t0, 54321
            mem16[ba + tcp.TcpBuildArgs.sport] = t0
            movi @t0, 8080
            mem16[ba + tcp.TcpBuildArgs.dport] = t0
            movi @t0, 32768
            mem16[ba + tcp.TcpBuildArgs.wnd] = t0
            t0 = 1
            mem16[ba + tcp.TcpBuildArgs.ip_id] = t0
            t0 = tcp.TCP_SYN
            mem8[ba + tcp.TcpBuildArgs.flags] = t0

            a0 := fb
            a1 := ba
            invoke tcp.tcp_build_frame
            if r0 ~= 54 then
                a0 = 1
                invoke fail_step
            end

            a0 := fb
            a1 := r0
            movi @a2, tcp.GUEST_IP_NBO
            a3 := pr
            invoke tcp.tcp_parse_frame
            if r0 ~= 1 then
                a0 = 1
                invoke fail_step
            end
            t0 = mem8[pr + tcp.TcpParsed.flags]
            if t0 ~= tcp.TCP_SYN then
                a0 = 1
                invoke fail_step
            end
            t0 = mem16[pr + tcp.TcpParsed.dport]
            movi @t1, 8080
            if t0 ~= t1 then
                a0 = 1
                invoke fail_step
            end

            // ---- Check 2: Initialize SynRcvd child & verify SYN+ACK wire frame round-trip ----
            a0 := sk
            a1 = tcp.TcpSock.SIZE
            invoke tcp.zero_bytes
            t0 = tcp.TcpState__SynRcvd
            mem32[sk + tcp.TcpSock.state] = t0:32
            movi @t0, 8080
            mem16[sk + tcp.TcpSock.local_port] = t0
            movi @t0, 54321
            mem16[sk + tcp.TcpSock.remote_port] = t0
            movi @t0, tcp.GATEWAY_IP_NBO
            mem32[sk + tcp.TcpSock.remote_ip] = t0:32
            movi @t0, 0x2000
            mem32[sk + tcp.TcpSock.snd_una] = t0:32
            mem32[sk + tcp.TcpSock.retx_seq] = t0:32
            movi @t0, 0x2001
            mem32[sk + tcp.TcpSock.snd_nxt] = t0:32
            movi @t0, 0x1001
            mem32[sk + tcp.TcpSock.rcv_nxt] = t0:32
            movi @t0, tcp.TCP_RCV_WND
            mem32[sk + tcp.TcpSock.rcv_wnd] = t0:32
            movi @t0, 1000000000
            mem64[sk + tcp.TcpSock.deadline_ns] = t0

            // Build server SYN+ACK and parse from client perspective
            addr @t0, srv_mac
            mem64[ba + tcp.TcpBuildArgs.my_mac] = t0
            addr @t0, peer_mac
            mem64[ba + tcp.TcpBuildArgs.dst_mac] = t0
            movi @t0, tcp.GUEST_IP_NBO
            mem32[ba + tcp.TcpBuildArgs.my_ip] = t0:32
            movi @t0, tcp.GATEWAY_IP_NBO
            mem32[ba + tcp.TcpBuildArgs.dst_ip] = t0:32
            movi @t0, 0x2000
            mem32[ba + tcp.TcpBuildArgs.seq] = t0:32
            movi @t0, 0x1001
            mem32[ba + tcp.TcpBuildArgs.ack] = t0:32
            movi @t0, 8080
            mem16[ba + tcp.TcpBuildArgs.sport] = t0
            movi @t0, 54321
            mem16[ba + tcp.TcpBuildArgs.dport] = t0
            t0 = tcp.TCP_SYN | tcp.TCP_ACK
            mem8[ba + tcp.TcpBuildArgs.flags] = t0

            a0 := fb
            a1 := ba
            invoke tcp.tcp_build_frame
            a0 := fb
            a1 := r0
            movi @a2, tcp.GATEWAY_IP_NBO
            a3 := pr
            invoke tcp.tcp_parse_frame
            if r0 ~= 1 then
                a0 = 2
                invoke fail_step
            end
            t0 = mem8[pr + tcp.TcpParsed.flags]
            t1 = tcp.TCP_SYN | tcp.TCP_ACK
            if t0 ~= t1 then
                a0 = 2
                invoke fail_step
            end

            // ---- Check 3: Duplicate SYN in SynRcvd -> ACT_SEND_SYN_ACK & stays SynRcvd ----
            a0 := pr
            a1 = tcp.TcpParsed.SIZE
            invoke tcp.zero_bytes
            t0 = tcp.TCP_SYN
            mem8[pr + tcp.TcpParsed.flags] = t0
            movi @t0, 0x1000
            mem32[pr + tcp.TcpParsed.seq] = t0:32
            a0 := sk
            a1 := pr
            invoke tcp.tcp_sock_on_rx
            movi @t1, tcp.ACT_SEND_SYN_ACK
            if r0:32 ~= t1:32 then
                a0 = 3
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.state]
            if t0:32 ~= tcp.TcpState__SynRcvd then
                a0 = 3
                invoke fail_step
            end

            // ---- Check 4: Invalid ACK (ack != snd_nxt) in SynRcvd -> ignored (0) ----
            t0 = tcp.TCP_ACK
            mem8[pr + tcp.TcpParsed.flags] = t0
            movi @t0, 0x1001
            mem32[pr + tcp.TcpParsed.seq] = t0:32
            movi @t0, 0x9999
            mem32[pr + tcp.TcpParsed.ack] = t0:32
            a0 := sk
            a1 := pr
            invoke tcp.tcp_sock_on_rx
            if r0:32 ~= 0 then
                a0 = 4
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.state]
            if t0:32 ~= tcp.TcpState__SynRcvd then
                a0 = 4
                invoke fail_step
            end

            // ---- Check 5: Valid final ACK in SynRcvd -> Established + ACT_ACCEPTED ----
            movi @t0, 0x2001
            mem32[pr + tcp.TcpParsed.ack] = t0:32
            a0 := sk
            a1 := pr
            invoke tcp.tcp_sock_on_rx
            movi @t1, tcp.ACT_ACCEPTED
            if r0:32 ~= t1:32 then
                a0 = 5
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.state]
            if t0:32 ~= tcp.TcpState__Established then
                a0 = 5
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.snd_una]
            movi @t1, 0x2001
            if t0:32 ~= t1:32 then
                a0 = 5
                invoke fail_step
            end
            t0 = mem64[sk + tcp.TcpSock.deadline_ns]
            if t0 ~= 0 then
                a0 = 5
                invoke fail_step
            end

            // ---- Check 6: Final ACK with piggybacked payload -> ACT_ACCEPTED | ACT_DELIVER_DATA | ACT_SEND_ACK ----
            t0 = tcp.TcpState__SynRcvd
            mem32[sk + tcp.TcpSock.state] = t0:32
            movi @t0, 0x2000
            mem32[sk + tcp.TcpSock.snd_una] = t0:32
            movi @t0, 0x2001
            mem32[sk + tcp.TcpSock.snd_nxt] = t0:32
            movi @t0, 0x1001
            mem32[sk + tcp.TcpSock.rcv_nxt] = t0:32
            t0 = 16
            mem32[pr + tcp.TcpParsed.pay_len] = t0:32
            a0 := sk
            a1 := pr
            invoke tcp.tcp_sock_on_rx
            movi @t1, tcp.ACT_ACCEPTED | tcp.ACT_DELIVER_DATA | tcp.ACT_SEND_ACK
            if r0:32 ~= t1:32 then
                a0 = 6
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.state]
            if t0:32 ~= tcp.TcpState__Established then
                a0 = 6
                invoke fail_step
            end

            // ---- Check 7: RST in SynRcvd -> Closed + ACT_PEER_RST | ACT_SOCK_CLOSED ----
            a0 := sk
            a1 = tcp.TcpSock.SIZE
            invoke tcp.zero_bytes
            t0 = tcp.TcpState__SynRcvd
            mem32[sk + tcp.TcpSock.state] = t0:32
            movi @t0, 1000000000
            mem64[sk + tcp.TcpSock.deadline_ns] = t0
            a0 := pr
            a1 = tcp.TcpParsed.SIZE
            invoke tcp.zero_bytes
            t0 = tcp.TCP_RST
            mem8[pr + tcp.TcpParsed.flags] = t0
            a0 := sk
            a1 := pr
            invoke tcp.tcp_sock_on_rx
            movi @t1, tcp.ACT_PEER_RST | tcp.ACT_SOCK_CLOSED
            if r0:32 ~= t1:32 then
                a0 = 7
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.state]
            if t0:32 ~= tcp.TcpState__Closed then
                a0 = 7
                invoke fail_step
            end
            t0 = mem64[sk + tcp.TcpSock.deadline_ns]
            if t0 ~= 0 then
                a0 = 7
                invoke fail_step
            end

            // ---- Check 8: SynRcvd tick BEFORE deadline -> 0 (no-op) ----
            a0 := sk
            a1 = tcp.TcpSock.SIZE
            invoke tcp.zero_bytes
            t0 = tcp.TcpState__SynRcvd
            mem32[sk + tcp.TcpSock.state] = t0:32
            movi @t0, 1000000000
            mem64[sk + tcp.TcpSock.deadline_ns] = t0

            a0 := sk
            movi @a1, 999999999
            movi @a2, SYNRCVD_RTO_NS
            invoke tcp.tcp_sock_on_tick
            if r0:32 ~= 0 then
                a0 = 8
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.retx_count]
            if t0:32 ~= 0 then
                a0 = 8
                invoke fail_step
            end

            // ---- Check 9: SynRcvd 3 retries -> ACT_SEND_SYN_ACK x3, retx_count == 1, 2, 3 ----
            // Retry 1 @ t = 1.0s -> deadline = 1.5s
            a0 := sk
            movi @a1, 1000000000
            movi @a2, SYNRCVD_RTO_NS
            invoke tcp.tcp_sock_on_tick
            movi @t1, tcp.ACT_SEND_SYN_ACK
            if r0:32 ~= t1:32 then
                a0 = 9
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.retx_count]
            if t0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            t0 = mem64[sk + tcp.TcpSock.deadline_ns]
            movi @t1, 1500000000
            if t0 ~= t1 then
                a0 = 9
                invoke fail_step
            end

            // Retry 2 @ t = 1.5s -> deadline = 2.0s
            a0 := sk
            movi @a1, 1500000000
            movi @a2, SYNRCVD_RTO_NS
            invoke tcp.tcp_sock_on_tick
            movi @t1, tcp.ACT_SEND_SYN_ACK
            if r0:32 ~= t1:32 then
                a0 = 9
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.retx_count]
            if t0:32 ~= 2 then
                a0 = 9
                invoke fail_step
            end

            // Retry 3 @ t = 2.0s -> deadline = 2.5s
            a0 := sk
            movi @a1, 2000000000
            movi @a2, SYNRCVD_RTO_NS
            invoke tcp.tcp_sock_on_tick
            movi @t1, tcp.ACT_SEND_SYN_ACK
            if r0:32 ~= t1:32 then
                a0 = 9
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.retx_count]
            if t0:32 ~= 3 then
                a0 = 9
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.state]
            if t0:32 ~= tcp.TcpState__SynRcvd then
                a0 = 9
                invoke fail_step
            end

            // ---- Check 10: 4th expiry (retx_count > 3) -> Closed + ACT_SOCK_CLOSED ----
            a0 := sk
            movi @a1, 2500000000
            movi @a2, SYNRCVD_RTO_NS
            invoke tcp.tcp_sock_on_tick
            movi @t1, tcp.ACT_SOCK_CLOSED
            if r0:32 ~= t1:32 then
                a0 = 10
                invoke fail_step
            end
            t0:32 = mem32[sk + tcp.TcpSock.state]
            if t0:32 ~= tcp.TcpState__Closed then
                a0 = 10
                invoke fail_step
            end
            t0 = mem64[sk + tcp.TcpSock.deadline_ns]
            if t0 ~= 0 then
                a0 = 10
                invoke fail_step
            end

            // All 10 checks passed!
            a0 = 1
            addr @a1, msg_pass
            a2 = MSG_PASS_LEN
            invoke host_write
            r0 = 0
        end
        ret
    end

emit mem.text
emit tcp.text

align 16
peer_mac: byte 0x52, 0x54, 0x00, 0x12, 0x34, 0x56
srv_mac:  byte 0x52, 0x54, 0x00, 0xab, 0xcd, 0xef

msg_pass:
    byte "[NETD LISTEN HOST TEST] ALL 10 CHECKS PASSED (SYN, SYNACK, DUP_SYN, ACCEPTED, RST, 3-RETRY, 96B)\n"
msg_pass_end:
assert (msg_pass_end - msg_pass) == MSG_PASS_LEN

msg_fail:
    byte "[NETD LISTEN HOST TEST] FAIL at: "
msg_fail_end:
assert (msg_fail_end - msg_fail) == MSG_FAIL_LEN

text_end:
if_abi darwin_a64
    align 0x4000
else
    align 0x1000
end
file_end:
bss_base:
