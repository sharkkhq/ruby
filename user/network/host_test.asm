// user/network/host_test.asm — Native Linux x86_64 Host Unit Test for user/network/tcp_core.asm
// Build: /home/sky/Projects/kyogre/kyogre build --target sysv_x64 --emit obj -o build/network_host_test.o user/network/host_test.asm
//        ld -o build/network_host_test build/network_host_test.o
// Run:   ./build/network_host_test

import "user/lib/console_messages.asm" as pcon
import "user/lib/network_messages.asm" as pnet
import "user/network/tcp_core.asm" as tcp

bits 64
export _start

region rodata, alloc, align=8
    // RFC 1071 §3 canonical 8-byte vector: sum=0xddf2, ~sum=0x220d
    vec_rfc1071:
        byte 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7

    // RFC 1071 / IPv4 20-byte header with checksum=0 -> expected 0xb861
    vec_ipv4_hdr:
        byte 0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00
        byte 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01
        byte 0xc0, 0xa8, 0x00, 0xc7

    // Odd-length 3-byte vector: 0x0102 + 0x0300 = 0x0402 -> ~sum = 0xfbfd
    vec_odd3:
        byte 0x01, 0x02, 0x03

    mac_guest:
        byte 0x52, 0x54, 0x00, 0x12, 0x34, 0x56
    mac_gw:
        byte 0x52, 0x55, 0x0a, 0x00, 0x02, 0x02

    str_host:
        byte "example.com"
    str_http:
        byte "HTTP/1.1 200 OK"

    // Synthetic DNS A-record response for "example.com" (txid=0x1234, compressed answer 0xC00C -> 93.184.216.34)
    vec_dns_resp:
        byte 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00
        byte 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00
        byte 0x00, 0x01, 0x00, 0x01
        byte 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04
        byte 93, 184, 216, 34

    msg_pass: byte "[NETD HOST TEST] ALL 20 CHECKS PASSED (RFC1071, ARP, ARP_LRU, TCP, BACKPRESSURE, PROTO_V2, UDP, MTU, LOOPBACK, RING, ARP_STAGE, DNS, SNTP)\n"
    msg_pass_end:
    MSG_PASS_LEN = msg_pass_end - msg_pass
    msg_fail: byte "[NETD HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 31
end

region bss, alloc, write, nobits, align=16
    ipv4_copy:  reserve u8[32]
    arp_tbl:    reserve u8[tcp.ArpEntry.SIZE * tcp.ARP_CAP]
    mac_out:    reserve u8[8]
    mac_tmp:    reserve u8[8]
    tx_buf:     reserve u8[2048]
    rx_buf:     reserve u8[2048]
    tcp_args:   reserve u8[tcp.TcpBuildArgs.SIZE]
    tcp_parsed: reserve u8[tcp.TcpParsed.SIZE]
    tcp_sock:   reserve u8[tcp.TcpSock.SIZE]
    udp_args:   reserve u8[tcp.UdpBuildArgs.SIZE]
    udp_parsed: reserve u8[tcp.UdpParsed.SIZE]
    dns_buf:    reserve u8[128]
    sntp_buf:   reserve u8[64]
    req_hdr:    reserve u8[pnet.NetReqHdr.SIZE]
    resp_hdr:   reserve u8[pnet.NetRespHdr.SIZE]
    stat_pay:   reserve u8[pnet.NetStatusPayload.SIZE]
    mtu_pay:    reserve u8[1536]
    udp_socks_t: reserve u8[tcp.UdpSock.SIZE * 8]
    ring_hdr_t: reserve u8[tcp.UdpRingHdr.SIZE]
    ring_slot_t: reserve u8[tcp.UdpRingSlot.SIZE]
    arp_stage_t: reserve u8[tcp.UdpArpStage.SIZE * tcp.UDP_ARP_STAGE_CAP]
    fail_ch:    reserve u8[4]
end

region text, alloc, exec, align=16
    fail_step:
        // rdi = ASCII step char
        lea rsi, [rip + fail_ch]
        mov byte [rsi], dil
        mov byte [rsi + 1], 10
        mov eax, 1                  // sys_write
        mov edi, 2                  // stderr
        lea rsi, [rip + msg_fail]
        mov edx, MSG_FAIL_LEN
        syscall
        mov eax, 1
        mov edi, 2
        lea rsi, [rip + fail_ch]
        mov edx, 2
        syscall
        mov eax, 60                 // sys_exit
        mov edi, 1
        syscall

_start:
    // Align stack to 16 bytes for System V ABI calls
    and rsp, -16

    // ---- Test 1: RFC 1071 §3 8-byte checksum vector -> 0x220d ----
    lea rdi, [rip + vec_rfc1071]
    mov esi, 8
    call tcp.ipv4_checksum
    cmp eax, 0x220d
    je .t2
    mov edi, '1'
    jmp fail_step

.t2:
    // ---- Test 2: IPv4 20-byte header checksum -> 0xb861, then verify -> 0 ----
    lea rdi, [rip + vec_ipv4_hdr]
    mov esi, 20
    call tcp.ipv4_checksum
    cmp eax, 0xb861
    je .t2b
    mov edi, '2'
    jmp fail_step

.t2b:
    lea rdi, [rip + ipv4_copy]
    lea rsi, [rip + vec_ipv4_hdr]
    mov edx, 20
    call tcp.copy_bytes
    lea rdi, [rip + ipv4_copy]
    mov byte [rdi + 10], 0xb8
    mov byte [rdi + 11], 0x61
    mov esi, 20
    call tcp.ipv4_checksum
    test eax, eax
    jz .t3
    mov edi, '2'
    jmp fail_step

.t3:
    // ---- Test 3: Odd-length 3-byte checksum -> 0xfbfd ----
    lea rdi, [rip + vec_odd3]
    mov esi, 3
    call tcp.ipv4_checksum
    cmp eax, 0xfbfd
    je .t4
    mov edi, '3'
    jmp fail_step

.t4:
    // ---- Test 4: next_hop_ip routing ----
    mov edi, tcp.DNS_IP_NBO         // 10.0.2.3 -> direct
    call tcp.next_hop_ip
    cmp eax, tcp.DNS_IP_NBO
    je .t4b
    mov edi, '4'
    jmp fail_step
.t4b:
    mov edi, 0x01010101             // 1.1.1.1 -> gateway 10.0.2.2
    call tcp.next_hop_ip
    cmp eax, tcp.GATEWAY_IP_NBO
    je .t5
    mov edi, '4'
    jmp fail_step

.t5:
    // ---- Test 5: ARP Request build + ARP handle RX + ARP table lookup ----
    lea rdi, [rip + rx_buf]
    lea rsi, [rip + mac_gw]
    mov edx, tcp.GATEWAY_IP_NBO
    mov ecx, tcp.GUEST_IP_NBO
    call tcp.arp_build_request
    cmp eax, 42
    je .t5b
    mov edi, '5'
    jmp fail_step
.t5b:
    lea rdi, [rip + arp_tbl]
    lea rsi, [rip + rx_buf]
    mov edx, 42
    lea rcx, [rip + tx_buf]
    lea r8, [rip + mac_guest]
    mov r9d, tcp.GUEST_IP_NBO
    call tcp.arp_handle_rx
    cmp eax, 42
    je .t5c
    mov edi, '5'
    jmp fail_step
.t5c:
    lea rdi, [rip + tx_buf]
    cmp byte [rdi + 21], 2
    je .t5d
    mov edi, '5'
    jmp fail_step
.t5d:
    lea rdi, [rip + arp_tbl]
    mov esi, tcp.GATEWAY_IP_NBO
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    cmp eax, 1
    je .t5e
    mov edi, '5'
    jmp fail_step
.t5e:
    lea rdi, [rip + mac_out]
    cmp byte [rdi + 5], 0x02
    je .t6
    mov edi, '5'
    jmp fail_step

.t6:
    // ---- Test 6: TCP SYN build + parse + checksum tamper detection ----
    lea rdi, [rip + tcp_args]
    lea rax, [rip + mac_guest]
    mov [rdi + tcp.TcpBuildArgs.my_mac], rax
    lea rax, [rip + mac_gw]
    mov [rdi + tcp.TcpBuildArgs.dst_mac], rax
    mov qword [rdi + tcp.TcpBuildArgs.payload], 0
    mov dword [rdi + tcp.TcpBuildArgs.my_ip], tcp.GUEST_IP_NBO
    mov dword [rdi + tcp.TcpBuildArgs.dst_ip], 0x22d8b85d       // 93.184.216.34
    mov dword [rdi + tcp.TcpBuildArgs.seq], 1000
    mov dword [rdi + tcp.TcpBuildArgs.ack], 0
    mov dword [rdi + tcp.TcpBuildArgs.plen], 0
    mov word [rdi + tcp.TcpBuildArgs.sport], 49152
    mov word [rdi + tcp.TcpBuildArgs.dport], 80
    mov word [rdi + tcp.TcpBuildArgs.wnd], 16384
    mov word [rdi + tcp.TcpBuildArgs.ip_id], 1
    mov byte [rdi + tcp.TcpBuildArgs.flags], tcp.TCP_SYN

    lea rdi, [rip + tx_buf]
    lea rsi, [rip + tcp_args]
    call tcp.tcp_build_frame
    cmp eax, 54
    je .t6b
    mov edi, '6'
    jmp fail_step
.t6b:
    lea rdi, [rip + tx_buf]
    mov esi, 54
    mov edx, 0x22d8b85d
    lea rcx, [rip + tcp_parsed]
    call tcp.tcp_parse_frame
    cmp eax, 1
    je .t6c
    mov edi, '6'
    jmp fail_step
.t6c:
    lea rdi, [rip + tcp_parsed]
    cmp dword [rdi + tcp.TcpParsed.seq], 1000
    jne .t6_fail
    cmp word [rdi + tcp.TcpParsed.sport], 49152
    jne .t6_fail
    cmp word [rdi + tcp.TcpParsed.dport], 80
    jne .t6_fail
    // Tamper 1 bit in TCP header -> MUST fail checksum!
    lea rdi, [rip + tx_buf]
    xor byte [rdi + 40], 1
    mov esi, 54
    mov edx, 0x22d8b85d
    lea rcx, [rip + tcp_parsed]
    call tcp.tcp_parse_frame
    test eax, eax
    jz .t7
.t6_fail:
    mov edi, '6'
    jmp fail_step

.t7:
    // ---- Test 7: TCP 3-way handshake SYN_SENT -> ESTABLISHED ----
    lea rdi, [rip + tcp_sock]
    mov dword [rdi + tcp.TcpSock.state], tcp.TcpState__SynSent
    mov dword [rdi + tcp.TcpSock.snd_una], 1000
    mov dword [rdi + tcp.TcpSock.snd_nxt], 1001
    mov dword [rdi + tcp.TcpSock.rcv_nxt], 0

    lea rdi, [rip + tcp_args]
    lea rax, [rip + mac_gw]
    mov [rdi + tcp.TcpBuildArgs.my_mac], rax
    lea rax, [rip + mac_guest]
    mov [rdi + tcp.TcpBuildArgs.dst_mac], rax
    mov qword [rdi + tcp.TcpBuildArgs.payload], 0
    mov dword [rdi + tcp.TcpBuildArgs.my_ip], 0x22d8b85d
    mov dword [rdi + tcp.TcpBuildArgs.dst_ip], tcp.GUEST_IP_NBO
    mov dword [rdi + tcp.TcpBuildArgs.seq], 5000
    mov dword [rdi + tcp.TcpBuildArgs.ack], 1001
    mov dword [rdi + tcp.TcpBuildArgs.plen], 0
    mov word [rdi + tcp.TcpBuildArgs.sport], 80
    mov word [rdi + tcp.TcpBuildArgs.dport], 49152
    mov word [rdi + tcp.TcpBuildArgs.wnd], 65535
    mov word [rdi + tcp.TcpBuildArgs.ip_id], 2
    mov byte [rdi + tcp.TcpBuildArgs.flags], tcp.TCP_SYN | tcp.TCP_ACK

    lea rdi, [rip + rx_buf]
    lea rsi, [rip + tcp_args]
    call tcp.tcp_build_frame
    lea rdi, [rip + rx_buf]
    mov esi, eax
    mov edx, tcp.GUEST_IP_NBO
    lea rcx, [rip + tcp_parsed]
    call tcp.tcp_parse_frame
    cmp eax, 1
    jne .t7_fail

    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_SEND_ACK | tcp.ACT_CONNECTED
    jne .t7_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__Established
    jne .t7_fail
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 5001
    je .t8
.t7_fail:
    mov edi, '7'
    jmp fail_step

.t8:
    // ---- Test 8: In-order RX data delivery + out-of-order rejection + TX ACK ----
    lea rdi, [rip + tcp_args]
    lea rax, [rip + str_http]
    mov [rdi + tcp.TcpBuildArgs.payload], rax
    mov dword [rdi + tcp.TcpBuildArgs.seq], 5001
    mov dword [rdi + tcp.TcpBuildArgs.ack], 1001
    mov dword [rdi + tcp.TcpBuildArgs.plen], 15
    mov byte [rdi + tcp.TcpBuildArgs.flags], tcp.TCP_PSH | tcp.TCP_ACK
    lea rdi, [rip + rx_buf]
    lea rsi, [rip + tcp_args]
    call tcp.tcp_build_frame
    lea rdi, [rip + rx_buf]
    mov esi, eax
    mov edx, tcp.GUEST_IP_NBO
    lea rcx, [rip + tcp_parsed]
    call tcp.tcp_parse_frame
    cmp eax, 1
    jne .t8_fail
    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_DELIVER_DATA | tcp.ACT_SEND_ACK
    jne .t8_fail
    // Exact backpressure: rcv_nxt MUST NOT advance before tcp_sock_commit_rx!
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 5001
    jne .t8_fail
    // Commit all 15 bytes written (got_fin=0) -> rcv_nxt advances to 5016
    mov esi, 15
    mov edx, 15
    xor ecx, ecx
    call tcp.tcp_sock_commit_rx
    test eax, eax
    jnz .t8_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 5016
    jne .t8_fail

    // Out-of-order segment (seq=5100) must NOT deliver data, only ACT_SEND_ACK!
    lea rdi, [rip + tcp_parsed]
    mov dword [rdi + tcp.TcpParsed.seq], 5100
    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_SEND_ACK
    jne .t8_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 5016
    jne .t8_fail

    // TX ACK advancing snd_una -> ACT_TX_FREED
    lea rdi, [rip + tcp_sock]
    mov dword [rdi + tcp.TcpSock.snd_nxt], 1021
    lea rdi, [rip + tcp_parsed]
    mov dword [rdi + tcp.TcpParsed.pay_len], 0
    mov dword [rdi + tcp.TcpParsed.seq], 5016
    mov dword [rdi + tcp.TcpParsed.ack], 1021
    mov byte [rdi + tcp.TcpParsed.flags], tcp.TCP_ACK
    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_TX_FREED
    je .t9
.t8_fail:
    mov edi, '8'
    jmp fail_step

.t9:
    // ---- Test 9: Peer FIN -> commit_rx -> CLOSE_WAIT, then RST -> CLOSED ----
    lea rdi, [rip + tcp_parsed]
    mov dword [rdi + tcp.TcpParsed.seq], 5016
    mov dword [rdi + tcp.TcpParsed.ack], 1021
    mov dword [rdi + tcp.TcpParsed.pay_len], 0
    mov byte [rdi + tcp.TcpParsed.flags], tcp.TCP_FIN | tcp.TCP_ACK
    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_PEER_FIN | tcp.ACT_SEND_ACK
    jne .t9_fail
    // Before commit_rx, state is still ESTABLISHED and rcv_nxt is still 5016
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__Established
    jne .t9_fail
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 5016
    jne .t9_fail
    // Commit pure FIN (pay_len=0, written=0, got_fin=1) -> ACT_PEER_FIN, CLOSE_WAIT, rcv_nxt=5017
    xor esi, esi
    xor edx, edx
    mov ecx, 1
    call tcp.tcp_sock_commit_rx
    cmp eax, tcp.ACT_PEER_FIN
    jne .t9_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__CloseWait
    jne .t9_fail
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 5017
    jne .t9_fail

    // RST after clean FIN -> TCP_CLOSED without ACT_PEER_RST (preserves unread buffered bytes!)
    lea rdi, [rip + tcp_parsed]
    mov byte [rdi + tcp.TcpParsed.flags], tcp.TCP_RST
    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_SOCK_CLOSED
    jne .t9_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__Closed
    jne .t9_fail

    // RST before FIN -> ACT_PEER_RST | ACT_SOCK_CLOSED
    lea rdi, [rip + tcp_sock]
    mov dword [rdi + tcp.TcpSock.state], tcp.TcpState__Established
    mov dword [rdi + tcp.TcpSock.peer_fin], 0
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_PEER_RST | tcp.ACT_SOCK_CLOSED
    jne .t9_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__Closed
    je .t10
.t9_fail:
    mov edi, '9'
    jmp fail_step

.t10:
    // ---- Test 10: DNS query build + UDP frame round-trip ----
    lea rdi, [rip + dns_buf]
    mov esi, 128
    mov edx, 0x1234
    lea rcx, [rip + str_host]
    mov r8d, 11
    call tcp.dns_build_query_a
    cmp eax, 29
    jne .t10_fail

    lea rdi, [rip + udp_args]
    lea rax, [rip + mac_guest]
    mov [rdi + tcp.UdpBuildArgs.my_mac], rax
    lea rax, [rip + mac_gw]
    mov [rdi + tcp.UdpBuildArgs.dst_mac], rax
    lea rax, [rip + dns_buf]
    mov [rdi + tcp.UdpBuildArgs.payload], rax
    mov dword [rdi + tcp.UdpBuildArgs.my_ip], tcp.GUEST_IP_NBO
    mov dword [rdi + tcp.UdpBuildArgs.dst_ip], tcp.DNS_IP_NBO
    mov dword [rdi + tcp.UdpBuildArgs.plen], 29
    mov word [rdi + tcp.UdpBuildArgs.sport], 50000
    mov word [rdi + tcp.UdpBuildArgs.dport], 53
    mov word [rdi + tcp.UdpBuildArgs.ip_id], 7
    lea rdi, [rip + tx_buf]
    lea rsi, [rip + udp_args]
    call tcp.udp_build_frame
    cmp eax, 71
    jne .t10_fail

    lea rdi, [rip + tx_buf]
    mov esi, 71
    mov edx, tcp.DNS_IP_NBO
    lea rcx, [rip + udp_parsed]
    call tcp.udp_parse_frame
    cmp eax, 1
    jne .t10_fail
    lea rdi, [rip + udp_parsed]
    cmp word [rdi + tcp.UdpParsed.dport], 53
    jne .t10_fail
    cmp dword [rdi + tcp.UdpParsed.pay_len], 29
    je .t11
.t10_fail:
    mov edi, 'A'
    jmp fail_step

.t11:
    // ---- Test 11: DNS A-record response parse (compressed 0xC00C -> 93.184.216.34) ----
    lea rdi, [rip + vec_dns_resp]
    mov esi, 45
    mov edx, 0x1234
    call tcp.dns_parse_response_a
    cmp eax, 0x22d8b85d             // 93.184.216.34 NBO
    je .t12
    mov edi, 'B'
    jmp fail_step

.t12:
    // ---- Test 12: SNTP v4 request build + response parse ----
    lea rdi, [rip + sntp_buf]
    call tcp.sntp_build_request
    cmp eax, 48
    jne .t12_fail
    lea rdi, [rip + sntp_buf]
    cmp byte [rdi], 0x23
    jne .t12_fail

    // Simulate SNTP server response: mode=4 (0x24), tx timestamp = 2208988800 + 1700000000 = 0xE8FE6F80
    mov byte [rdi], 0x24
    mov byte [rdi + 40], 0xe8
    mov byte [rdi + 41], 0xfe
    mov byte [rdi + 42], 0x6f
    mov byte [rdi + 43], 0x80
    mov esi, 48
    call tcp.sntp_parse_response
    mov ecx, 1700000000
    cmp rax, rcx
    je .t13
.t12_fail:
    mov edi, 'C'
    jmp fail_step

.t13:
    // ---- Test 13: network_messages.asm v2 & console_messages.asm struct layouts / field round-trip ----
    mov eax, pnet.NetReqHdr.SIZE
    cmp eax, 24
    jne .t13_fail
    mov eax, pnet.NetRespHdr.SIZE
    cmp eax, 24
    jne .t13_fail
    mov eax, pnet.NetStatusPayload.SIZE
    cmp eax, 16
    jne .t13_fail
    mov eax, pnet.NETD_PROTO_VERSION
    cmp eax, 2
    jne .t13_fail
    mov eax, pnet.NETD_OP_CANCEL
    cmp eax, 5
    jne .t13_fail
    mov eax, pcon.H_NETD_CTL0
    cmp eax, (1 << 16) | 4
    jne .t13_fail
    mov eax, pcon.H_NETD_CTL1
    cmp eax, (1 << 16) | 5
    jne .t13_fail

    // Pack & verify NetReqHdr / NetRespHdr / NetStatusPayload fields
    lea rdi, [rip + req_hdr]
    mov dword [rdi + pnet.NetReqHdr.magic], pnet.NETD_PROTO_MAGIC
    mov word [rdi + pnet.NetReqHdr.version], pnet.NETD_PROTO_VERSION
    mov word [rdi + pnet.NetReqHdr.op], pnet.NETD_OP_CANCEL
    mov dword [rdi + pnet.NetReqHdr.req_id], 0x12345678
    mov dword [rdi + pnet.NetReqHdr.arg0], 0x00000042
    cmp dword [rdi + 0], 0x4E455444
    jne .t13_fail
    cmp word [rdi + 4], 2
    jne .t13_fail
    cmp word [rdi + 6], 5
    jne .t13_fail
    cmp dword [rdi + 8], 0x12345678
    jne .t13_fail
    cmp dword [rdi + 20], 0x42
    jne .t13_fail

    lea rdi, [rip + stat_pay]
    mov byte [rdi + pnet.NetStatusPayload.link_up], 1
    mov byte [rdi + pnet.NetStatusPayload.active_tcp], 2
    mov dword [rdi + pnet.NetStatusPayload.local_ip], tcp.GUEST_IP_NBO
    mov dword [rdi + pnet.NetStatusPayload.gw_ip], tcp.GATEWAY_IP_NBO
    cmp byte [rdi + 6], 1
    jne .t13_fail
    cmp byte [rdi + 7], 2
    jne .t13_fail
    cmp dword [rdi + 8], tcp.GUEST_IP_NBO
    jne .t13_fail
    cmp dword [rdi + 12], tcp.GATEWAY_IP_NBO
    je .t14
.t13_fail:
    mov edi, 'D'
    jmp fail_step

.t14:
    // ---- Test 14: Exact RX backpressure (tcp_sock_commit_rx partial/zero writes + deferred FIN) ----
    lea rdi, [rip + tcp_sock]
    mov esi, tcp.TcpSock.SIZE
    call tcp.zero_bytes
    lea rdi, [rip + tcp_sock]
    mov dword [rdi + tcp.TcpSock.state], tcp.TcpState__Established
    mov dword [rdi + tcp.TcpSock.snd_una], 2000
    mov dword [rdi + tcp.TcpSock.snd_nxt], 2000
    mov dword [rdi + tcp.TcpSock.rcv_nxt], 7000
    mov dword [rdi + tcp.TcpSock.rcv_wnd], tcp.TCP_RCV_WND

    // Feed 15-byte in-order segment WITH piggybacked FIN (PSH|FIN|ACK)
    lea rdi, [rip + tcp_parsed]
    mov dword [rdi + tcp.TcpParsed.seq], 7000
    mov dword [rdi + tcp.TcpParsed.ack], 2000
    mov dword [rdi + tcp.TcpParsed.pay_len], 15
    mov byte [rdi + tcp.TcpParsed.flags], tcp.TCP_PSH | tcp.TCP_FIN | tcp.TCP_ACK
    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_DELIVER_DATA | tcp.ACT_PEER_FIN | tcp.ACT_SEND_ACK
    jne .t14_fail
    // rcv_nxt MUST still be 7000 and peer_fin MUST still be 0!
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 7000
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.peer_fin], 0
    jne .t14_fail

    // Case 14a: ERR_AGAIN (written = 0 of 15, got_fin = 1) -> rcv_nxt stays 7000, rx_stalled=1, rcv_wnd=0, FIN deferred!
    mov esi, 15
    xor edx, edx
    mov ecx, 1
    call tcp.tcp_sock_commit_rx
    test eax, eax
    jnz .t14_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 7000
    jne .t14_fail
    cmp byte [rdi + tcp.TcpSock.rx_stalled], 1
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.rcv_wnd], 0
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.peer_fin], 0
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__Established
    jne .t14_fail

    // Case 14b: Partial write (written = 6 of 15, got_fin = 1) -> rcv_nxt advances ONLY by 6 (7006), FIN STILL deferred!
    mov esi, 15
    mov edx, 6
    mov ecx, 1
    call tcp.tcp_sock_commit_rx
    test eax, eax
    jnz .t14_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 7006
    jne .t14_fail
    cmp byte [rdi + tcp.TcpSock.rx_stalled], 1
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.rcv_wnd], 0
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.peer_fin], 0
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__Established
    jne .t14_fail

    // Case 14c: Sender retransmits remaining 9 bytes + FIN starting at seq=7006; ByteStream accepts all 9 bytes!
    lea rdi, [rip + tcp_parsed]
    mov dword [rdi + tcp.TcpParsed.seq], 7006
    mov dword [rdi + tcp.TcpParsed.pay_len], 9
    mov byte [rdi + tcp.TcpParsed.flags], tcp.TCP_FIN | tcp.TCP_ACK
    lea rdi, [rip + tcp_sock]
    lea rsi, [rip + tcp_parsed]
    call tcp.tcp_sock_on_rx
    cmp eax, tcp.ACT_DELIVER_DATA | tcp.ACT_PEER_FIN | tcp.ACT_SEND_ACK
    jne .t14_fail
    lea rdi, [rip + tcp_sock]
    mov esi, 9
    mov edx, 9
    mov ecx, 1
    call tcp.tcp_sock_commit_rx
    cmp eax, tcp.ACT_PEER_FIN
    jne .t14_fail
    lea rdi, [rip + tcp_sock]
    cmp dword [rdi + tcp.TcpSock.rcv_nxt], 7016       // 7006 + 9 + 1 (FIN)
    jne .t14_fail
    cmp byte [rdi + tcp.TcpSock.rx_stalled], 0
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.rcv_wnd], tcp.TCP_RCV_WND
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.peer_fin], 1
    jne .t14_fail
    cmp dword [rdi + tcp.TcpSock.state], tcp.TcpState__CloseWait
    je .t15
.t14_fail:
    mov edi, 'E'
    jmp fail_step

.t15:
    // ---- Test 15: ARP table overflow does NOT clobber slot 0 (gateway) & evicts oldest (LRU) ----
    lea rdi, [rip + arp_tbl]
    mov esi, tcp.ArpEntry.SIZE * tcp.ARP_CAP
    call tcp.zero_bytes

    // Insert default gateway into slot 0
    lea rdi, [rip + arp_tbl]
    mov esi, tcp.GATEWAY_IP_NBO
    lea rdx, [rip + mac_gw]
    call tcp.arp_insert

    // Fill remaining ARP_CAP - 1 slots (1..31) with 10.0.2.(16+i)
    mov r12d, 1
.t15_fill:
    cmp r12d, tcp.ARP_CAP
    jae .t15_filled
    lea rax, [rip + mac_tmp]
    mov byte [rax + 0], 0x02
    mov byte [rax + 1], 0x00
    mov byte [rax + 2], 0x00
    mov byte [rax + 3], 0x00
    mov byte [rax + 4], 0x01
    mov byte [rax + 5], r12b
    mov esi, r12d
    add esi, 16
    shl esi, 24
    or esi, 0x0002000a              // 10.0.2.(16+i) in NBO
    lea rdi, [rip + arp_tbl]
    lea rdx, [rip + mac_tmp]
    call tcp.arp_insert
    inc r12d
    jmp .t15_fill

.t15_filled:
    // Touch gateway via arp_lookup (refreshes LRU recency for slot 0!)
    lea rdi, [rip + arp_tbl]
    mov esi, tcp.GATEWAY_IP_NBO
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    cmp eax, 1
    jne .t15_fail

    // Overflow #1: insert 10.0.2.100 -> must NOT clobber gateway, must evict oldest unused (10.0.2.17)
    lea rax, [rip + mac_tmp]
    mov byte [rax + 4], 0xaa
    mov byte [rax + 5], 0x64
    lea rdi, [rip + arp_tbl]
    mov esi, 0x6402000a             // 10.0.2.100
    lea rdx, [rip + mac_tmp]
    call tcp.arp_insert

    // Gateway MUST still be cached with mac_gw[5] == 0x02
    lea rdi, [rip + arp_tbl]
    mov esi, tcp.GATEWAY_IP_NBO
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    cmp eax, 1
    jne .t15_fail
    lea rdi, [rip + mac_out]
    cmp byte [rdi + 5], 0x02
    jne .t15_fail

    // Overflow #1 IP (10.0.2.100) MUST be cached with mac_tmp[5] == 0x64
    lea rdi, [rip + arp_tbl]
    mov esi, 0x6402000a
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    cmp eax, 1
    jne .t15_fail
    lea rdi, [rip + mac_out]
    cmp byte [rdi + 5], 0x64
    jne .t15_fail

    // Oldest unused IP (10.0.2.17, slot 1) MUST have been evicted
    lea rdi, [rip + arp_tbl]
    mov esi, 0x1102000a             // 10.0.2.17
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    test eax, eax
    jnz .t15_fail

    // Overflow #2: insert 10.0.2.101 -> must keep gateway AND 10.0.2.100, and evict 10.0.2.18
    lea rax, [rip + mac_tmp]
    mov byte [rax + 4], 0xaa
    mov byte [rax + 5], 0x65
    lea rdi, [rip + arp_tbl]
    mov esi, 0x6502000a             // 10.0.2.101
    lea rdx, [rip + mac_tmp]
    call tcp.arp_insert

    lea rdi, [rip + arp_tbl]
    mov esi, tcp.GATEWAY_IP_NBO
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    cmp eax, 1
    jne .t15_fail

    lea rdi, [rip + arp_tbl]
    mov esi, 0x6402000a
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    cmp eax, 1
    jne .t15_fail

    lea rdi, [rip + arp_tbl]
    mov esi, 0x6502000a
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    cmp eax, 1
    jne .t15_fail
    lea rdi, [rip + mac_out]
    cmp byte [rdi + 5], 0x65
    jne .t15_fail

    lea rdi, [rip + arp_tbl]
    mov esi, 0x1202000a             // 10.0.2.18
    lea rdx, [rip + mac_out]
    call tcp.arp_lookup
    test eax, eax
    jz .t16
.t15_fail:
    mov edi, 'F'
    jmp fail_step

.t16:
    // ---- Test 16: UDP v2 wire protocol & struct size invariants (TcpSock == 96 preserved!) ----
    mov eax, tcp.TcpSock.SIZE
    cmp eax, 96
    jne .t16_fail
    mov eax, pnet.NetUdpRingHdr.SIZE
    cmp eax, 128
    jne .t16_fail
    mov eax, pnet.NetUdpRingHdr.tx_read_idx
    cmp eax, 64
    jne .t16_fail
    mov eax, pnet.NetUdpRingSlot.SIZE
    cmp eax, 1536
    jne .t16_fail
    mov eax, pnet.NetUdpRingSlot.payload
    cmp eax, 16
    jne .t16_fail
    mov eax, tcp.UdpSock.SIZE
    cmp eax, 32
    jne .t16_fail
    mov eax, tcp.UdpRxNode.SIZE
    cmp eax, 1536
    jne .t16_fail
    mov eax, tcp.UdpArpStage.SIZE
    cmp eax, 1536
    jne .t16_fail
    mov eax, pnet.NETD_OP_UDP_BIND
    cmp eax, 10
    jne .t16_fail
    mov eax, pnet.NETD_OP_UDP_SENDTO
    cmp eax, 11
    jne .t16_fail
    mov eax, pnet.NETD_OP_UDP_RECVFROM
    cmp eax, 12
    jne .t16_fail
    mov eax, pnet.NETD_OP_UDP_CLOSE
    cmp eax, 13
    jne .t16_fail
    mov eax, pnet.NETD_OP_UDP_KICK
    cmp eax, 14
    jne .t16_fail
    mov eax, pnet.NETD_UDP_MAX_PAYLOAD
    cmp eax, 1472
    jne .t16_fail
    mov eax, pnet.NETD_UDP_RING_VMO_SIZE
    cmp eax, 102400
    je .t17
.t16_fail:
    mov edi, 'G'
    jmp fail_step

.t17:
    // ---- Test 17: Full-MTU (1400 B & 1472 B) UDP frame round-trip + tamper detection ----
    lea rdi, [rip + mtu_pay]
    xor ecx, ecx
.t17_fill:
    cmp ecx, 1472
    jae .t17_filled
    mov eax, ecx
    imul eax, 37
    xor eax, 0x5A
    mov byte [rdi + rcx], al
    inc ecx
    jmp .t17_fill
.t17_filled:
    // 1472 B payload -> 14 + 20 + 8 + 1472 = 1514 B Ethernet frame
    lea rdi, [rip + udp_args]
    lea rax, [rip + mac_guest]
    mov [rdi + tcp.UdpBuildArgs.my_mac], rax
    lea rax, [rip + mac_gw]
    mov [rdi + tcp.UdpBuildArgs.dst_mac], rax
    lea rax, [rip + mtu_pay]
    mov [rdi + tcp.UdpBuildArgs.payload], rax
    mov dword [rdi + tcp.UdpBuildArgs.my_ip], tcp.GUEST_IP_NBO
    mov dword [rdi + tcp.UdpBuildArgs.dst_ip], tcp.GATEWAY_IP_NBO
    mov dword [rdi + tcp.UdpBuildArgs.plen], 1472
    mov word [rdi + tcp.UdpBuildArgs.sport], 55000
    mov word [rdi + tcp.UdpBuildArgs.dport], 4433
    mov word [rdi + tcp.UdpBuildArgs.ip_id], 99

    lea rdi, [rip + tx_buf]
    lea rsi, [rip + udp_args]
    call tcp.udp_build_frame
    cmp eax, 1514
    jne .t17_fail

    lea rdi, [rip + tx_buf]
    mov esi, 1514
    mov edx, tcp.GATEWAY_IP_NBO
    lea rcx, [rip + udp_parsed]
    call tcp.udp_parse_frame
    cmp eax, 1
    jne .t17_fail
    lea rdi, [rip + udp_parsed]
    cmp dword [rdi + tcp.UdpParsed.pay_len], 1472
    jne .t17_fail
    cmp word [rdi + tcp.UdpParsed.sport], 55000
    jne .t17_fail
    cmp word [rdi + tcp.UdpParsed.dport], 4433
    jne .t17_fail

    // Verify last byte of 1472 B payload matches
    mov ecx, dword [rdi + tcp.UdpParsed.pay_off]
    lea rax, [rip + tx_buf]
    movzx edx, byte [rax + rcx + 1471]
    lea rsi, [rip + mtu_pay]
    movzx eax, byte [rsi + 1471]
    cmp edx, eax
    jne .t17_fail

    // Tamper 1 bit in last payload byte -> MUST fail UDP checksum!
    lea rdi, [rip + tx_buf]
    xor byte [rdi + 1513], 1
    mov esi, 1514
    mov edx, tcp.GATEWAY_IP_NBO
    lea rcx, [rip + udp_parsed]
    call tcp.udp_parse_frame
    test eax, eax
    jz .t18
.t17_fail:
    mov edi, 'H'
    jmp fail_step

.t18:
    // ---- Test 18: Loopback classifier + UdpSock port-in-use & exact-over-wildcard RX matching ----
    mov edi, tcp.LOOPBACK_IP_NBO    // 127.0.0.1
    mov esi, tcp.GUEST_IP_NBO
    call tcp.udp_is_loopback_dst
    cmp eax, 1
    jne .t18_fail

    mov edi, 0x2A00007F             // 127.0.0.42
    mov esi, tcp.GUEST_IP_NBO
    call tcp.udp_is_loopback_dst
    cmp eax, 1
    jne .t18_fail

    mov edi, tcp.GUEST_IP_NBO       // local IP -> loopback
    mov esi, tcp.GUEST_IP_NBO
    call tcp.udp_is_loopback_dst
    cmp eax, 1
    jne .t18_fail

    mov edi, tcp.GATEWAY_IP_NBO     // external 10.0.2.2 -> not loopback
    mov esi, tcp.GUEST_IP_NBO
    call tcp.udp_is_loopback_dst
    test eax, eax
    jnz .t18_fail

    // Populate udp_socks_t: slot 1 = wildcard 0.0.0.0:9000, slot 3 = exact 127.0.0.1:9000, slot 2 = inactive:9001
    lea rdi, [rip + udp_socks_t]
    mov esi, tcp.UdpSock.SIZE * 8
    call tcp.zero_bytes

    lea rdi, [rip + udp_socks_t]
    // slot 1: wildcard port 9000
    lea rax, [rdi + tcp.UdpSock.SIZE * 1]
    mov dword [rax + tcp.UdpSock.bind_ip], 0
    mov word [rax + tcp.UdpSock.local_port], 9000
    mov byte [rax + tcp.UdpSock.flags], tcp.UDP_SOCK_FLAG_ACTIVE

    // slot 2: inactive port 9001
    lea rax, [rdi + tcp.UdpSock.SIZE * 2]
    mov word [rax + tcp.UdpSock.local_port], 9001
    mov byte [rax + tcp.UdpSock.flags], 0

    // slot 3: exact 127.0.0.1:9000
    lea rax, [rdi + tcp.UdpSock.SIZE * 3]
    mov dword [rax + tcp.UdpSock.bind_ip], tcp.LOOPBACK_IP_NBO
    mov word [rax + tcp.UdpSock.local_port], 9000
    mov byte [rax + tcp.UdpSock.flags], tcp.UDP_SOCK_FLAG_ACTIVE

    // port_in_use(9000) == 1, port_in_use(9001) == 0
    lea rdi, [rip + udp_socks_t]
    mov esi, 8
    mov edx, 9000
    call tcp.udp_sock_port_in_use
    cmp eax, 1
    jne .t18_fail
    lea rdi, [rip + udp_socks_t]
    mov esi, 8
    mov edx, 9001
    call tcp.udp_sock_port_in_use
    test eax, eax
    jnz .t18_fail

    // find_rx(127.0.0.1, 9000) MUST prefer exact slot 3 over wildcard slot 1!
    lea rdi, [rip + udp_socks_t]
    mov esi, 8
    mov edx, tcp.LOOPBACK_IP_NBO
    mov ecx, 9000
    call tcp.udp_sock_find_rx
    cmp eax, 3
    jne .t18_fail

    // find_rx(10.0.2.15, 9000) falls back to wildcard slot 1!
    lea rdi, [rip + udp_socks_t]
    mov esi, 8
    mov edx, tcp.GUEST_IP_NBO
    mov ecx, 9000
    call tcp.udp_sock_find_rx
    cmp eax, 1
    jne .t18_fail

    // find_rx(127.0.0.1, 9001) -> UDP_RX_NONE (0xFFFFFFFF)
    lea rdi, [rip + udp_socks_t]
    mov esi, 8
    mov edx, tcp.LOOPBACK_IP_NBO
    mov ecx, 9001
    call tcp.udp_sock_find_rx
    cmp eax, tcp.UDP_RX_NONE
    je .t19
.t18_fail:
    mov edi, 'I'
    jmp fail_step

.t19:
    // ---- Test 19: Lock-free shared UDP ring init, wrap-safe avail/space, hostile clamp, slot write ----
    lea rdi, [rip + ring_hdr_t]
    mov esi, 32
    call tcp.udp_ring_init
    lea rdi, [rip + ring_hdr_t]
    cmp dword [rdi + tcp.UdpRingHdr.magic], tcp.UDP_RING_MAGIC
    jne .t19_fail
    cmp dword [rdi + tcp.UdpRingHdr.version], tcp.UDP_RING_VERSION
    jne .t19_fail
    cmp dword [rdi + tcp.UdpRingHdr.tx_cap], 32
    jne .t19_fail
    cmp dword [rdi + tcp.UdpRingHdr.rx_cap], 32
    jne .t19_fail
    cmp dword [rdi + tcp.UdpRingHdr.slot_stride], 1536
    jne .t19_fail

    // Wrap-safe tx_avail: snap_tx_wr=5, srv_tx_rd=0xFFFFFFF5 -> diff = 16
    mov edi, 5
    mov esi, 0xFFFFFFF5
    mov edx, 32
    call tcp.udp_ring_tx_avail
    cmp eax, 16
    jne .t19_fail

    // Exact full ring: diff == cap (32) -> returns 32
    mov edi, 32
    mov esi, 0
    mov edx, 32
    call tcp.udp_ring_tx_avail
    cmp eax, 32
    jne .t19_fail

    // Hostile tx_write_idx jumping ahead by 99999 -> MUST return protocol-violation sentinel UDP_RING_TX_OVERRUN (0xFFFFFFFF, 0 replay)!
    mov edi, 99999
    mov esi, 0
    mov edx, 32
    call tcp.udp_ring_tx_avail
    cmp eax, tcp.UDP_RING_TX_OVERRUN
    jne .t19_fail

    // Hostile tx_write_idx wraparound backwards (0xFFFFFFFF with srv_tx_rd=0) -> MUST return UDP_RING_TX_OVERRUN (0xFFFFFFFF, 0 replay)!
    mov edi, 0xFFFFFFFF
    mov esi, 0
    mov edx, 32
    call tcp.udp_ring_tx_avail
    cmp eax, tcp.UDP_RING_TX_OVERRUN
    jne .t19_fail

    // Wrap-safe rx_has_space: used = 31 -> 1; used = 32 -> 0
    mov edi, 15
    mov esi, 0xFFFFFFF0             // 15 - (-16) = 31 < 32
    mov edx, 32
    call tcp.udp_ring_rx_has_space
    cmp eax, 1
    jne .t19_fail

    mov edi, 16
    mov esi, 0xFFFFFFF0             // 16 - (-16) = 32 >= 32 (full!)
    mov edx, 32
    call tcp.udp_ring_rx_has_space
    test eax, eax
    jnz .t19_fail

    // udp_ring_slot_write: 1472 B succeeds, 1473 B rejected!
    lea rdi, [rip + ring_slot_t]
    mov esi, 7                      // sock_id
    mov edx, tcp.LOOPBACK_IP_NBO
    mov ecx, 12345
    lea r8, [rip + mtu_pay]
    mov r9d, 1472
    call tcp.udp_ring_slot_write
    cmp eax, 1
    jne .t19_fail
    lea rdi, [rip + ring_slot_t]
    cmp dword [rdi + tcp.UdpRingSlot.sock_id], 7
    jne .t19_fail
    cmp word [rdi + tcp.UdpRingSlot.pay_len], 1472
    jne .t19_fail
    movzx eax, byte [rdi + tcp.UdpRingSlot.payload + 1471]
    lea rsi, [rip + mtu_pay]
    movzx edx, byte [rsi + 1471]
    cmp eax, edx
    jne .t19_fail

    lea rdi, [rip + ring_slot_t]
    mov esi, 7
    mov edx, tcp.LOOPBACK_IP_NBO
    mov ecx, 12345
    lea r8, [rip + mtu_pay]
    mov r9d, 1473
    call tcp.udp_ring_slot_write
    test eax, eax
    jz .t20
.t19_fail:
    mov edi, 'J'
    jmp fail_step

.t20:
    // ---- Test 20: RFC 1122 ARP-miss staging pool (8 slots, oldest-seq eviction, expired reuse) ----
    lea rdi, [rip + arp_stage_t]
    mov esi, tcp.UdpArpStage.SIZE * tcp.UDP_ARP_STAGE_CAP
    call tcp.zero_bytes

    // Fill all 8 slots with active future expiry (1000..1007) and seq (10..17), except slot 4 has oldest seq=5
    xor r12d, r12d
.t20_fill:
    cmp r12d, tcp.UDP_ARP_STAGE_CAP
    jae .t20_filled
    mov eax, r12d
    imul eax, tcp.UdpArpStage.SIZE
    lea rdi, [rip + arp_stage_t]
    add rdi, rax
    mov qword [rdi + tcp.UdpArpStage.expiry_ns], 2000
    lea eax, [r12d + 10]
    cmp r12d, 4
    jne .t20_seq_ok
    mov eax, 5                      // slot 4 is oldest seq!
.t20_seq_ok:
    mov dword [rdi + tcp.UdpArpStage.seq], eax
    inc r12d
    jmp .t20_fill
.t20_filled:
    // At now_ns=1000 (none expired) -> MUST evict oldest seq (slot 4)!
    lea rdi, [rip + arp_stage_t]
    mov esi, tcp.UDP_ARP_STAGE_CAP
    mov edx, 1000
    call tcp.udp_arp_stage_alloc
    cmp eax, 4
    jne .t20_fail

    // Mark slot 2 expired (expiry_ns=500 <= now_ns=1000) -> MUST reuse expired slot 2 before evicting live slots!
    mov eax, 2
    imul eax, tcp.UdpArpStage.SIZE
    lea rdi, [rip + arp_stage_t]
    mov qword [rdi + rax + tcp.UdpArpStage.expiry_ns], 500
    mov esi, tcp.UDP_ARP_STAGE_CAP
    mov edx, 1000
    call tcp.udp_arp_stage_alloc
    cmp eax, 2
    je .all_ok
.t20_fail:
    mov edi, 'K'
    jmp fail_step

.all_ok:
    mov eax, 1                      // sys_write
    mov edi, 1                      // stdout
    lea rsi, [rip + msg_pass]
    mov edx, MSG_PASS_LEN
    syscall
    mov eax, 60                     // sys_exit
    xor edi, edi
    syscall

emit tcp.text
end
