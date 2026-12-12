// user/http/host_test.asm — Native Linux x86_64 Host Unit Test for user/http/http_core.asm
// Build: ../sapphire/sapphire build --target sysv_x64 --emit obj -I . -I /home/sky/Projects/sapphire -o /tmp/opencode/http_host_test.o user/http/host_test.asm
//        ld -o /tmp/opencode/http_host_test /tmp/opencode/http_host_test.o
// Run:   /tmp/opencode/http_host_test

import "user/lib/http_messages.asm" as phttp
import "user/http/http_core.asm" as core

bits 64
export _start

region rodata, alloc, align=8
    // ---- URL test vectors ----
    url_http_def:       byte "http://example.com"
    URL_HTTP_DEF_LEN    = 18
    url_https_full:     byte "https://api.example.com/v1/items?a=1#frag"
    URL_HTTPS_FULL_LEN  = 41
    url_ipv4_port:      byte "http://93.184.216.34:8080/test"
    URL_IPV4_PORT_LEN   = 30
    url_slirp:          byte "https://10.0.2.2/"
    URL_SLIRP_LEN       = 17
    url_bad_crlf:       byte "http://example.com/a", 13, 10, "X-Evil: 1"
    URL_BAD_CRLF_LEN    = 31
    url_bad_userinfo:   byte "http://user:pass@example.com/"
    URL_BAD_UI_LEN      = 29
    url_bad_empty_host: byte "http:///path"
    URL_BAD_EH_LEN      = 12
    url_bad_port0:      byte "http://example.com:0/"
    URL_BAD_P0_LEN      = 21
    url_bad_port_hi:    byte "http://example.com:70000/"
    URL_BAD_PHI_LEN     = 25
    url_bad_port_alpha: byte "http://example.com:abc/"
    URL_BAD_PA_LEN      = 23
    url_bad_scheme:     byte "ftp://example.com/"
    URL_BAD_SCH_LEN     = 18

    // Expected strings
    exp_host_ex:        byte "example.com"
    exp_host_api:       byte "api.example.com"
    exp_path_v1:        byte "/v1/items?a=1"

    // Extra headers for format_http_request
    hdr_accept:         byte "Accept: */*", 13, 10
    HDR_ACCEPT_LEN      = 13
    hdr_ctype:          byte "Content-Type: text/plain", 13, 10
    HDR_CTYPE_LEN       = 26
    hdr_bad_blank:      byte "X-A: 1", 13, 10, 13, 10, "GET /admin HTTP/1.1", 13, 10
    HDR_BAD_BLANK_LEN   = 31
    hdr_bad_lf:         byte "X-A: 1", 10, "X-B: 2", 13, 10
    HDR_BAD_LF_LEN      = 15
    hdr_bad_nocolon:    byte "MalformedHeader", 13, 10
    HDR_BAD_NC_LEN      = 17

    exp_get_req:        byte "GET /v1/items?a=1 HTTP/1.1", 13, 10
                        byte "Host: api.example.com", 13, 10
                        byte "User-Agent: RubyOS/1.0", 13, 10
                        byte "Connection: close", 13, 10
                        byte "Accept: */*", 13, 10, 13, 10
    exp_get_req_end:
    EXP_GET_REQ_LEN     = exp_get_req_end - exp_get_req

    exp_post_req:       byte "POST /test HTTP/1.1", 13, 10
                        byte "Host: 93.184.216.34:8080", 13, 10
                        byte "User-Agent: RubyOS/1.0", 13, 10
                        byte "Connection: close", 13, 10
                        byte "Content-Length: 13", 13, 10
                        byte "Content-Type: text/plain", 13, 10, 13, 10
    exp_post_req_end:
    EXP_POST_REQ_LEN    = exp_post_req_end - exp_post_req

    // HTTP/1.1 response test vectors
    resp_cl:            byte "HTTP/1.1 200 OK", 13, 10
                        byte "Content-Type: text/plain", 13, 10
                        byte "Content-Length: 11", 13, 10
                        byte 13, 10
                        byte "hello world"
    resp_cl_end:
    RESP_CL_LEN         = resp_cl_end - resp_cl
    exp_body_cl:        byte "hello world"

    resp_chunked:       byte "HTTP/1.1 200 OK", 13, 10
                        byte "Transfer-Encoding: chunked", 13, 10
                        byte 13, 10
                        byte "4", 13, 10, "Wiki", 13, 10
                        byte "5", 13, 10, "pedia", 13, 10
                        byte "E", 13, 10, " in", 13, 10, 13, 10, "chunks.", 13, 10
                        byte "0", 13, 10, 13, 10
    resp_chunked_end:
    RESP_CHUNKED_LEN    = resp_chunked_end - resp_chunked
    exp_body_chunked:   byte "Wikipedia in", 13, 10, 13, 10, "chunks."
    exp_body_ch_end:
    EXP_BODY_CH_LEN     = exp_body_ch_end - exp_body_chunked

    resp_eof:           byte "HTTP/1.0 200 OK", 13, 10
                        byte "Connection: close", 13, 10
                        byte 13, 10
                        byte "eof-data"
    resp_eof_end:
    RESP_EOF_LEN        = resp_eof_end - resp_eof
    exp_body_eof:       byte "eof-data"

    resp_redir_ok:      byte "HTTP/1.1 302 Found", 13, 10
                        byte "Location: https://example.com/new", 13, 10
                        byte "Content-Length: 0", 13, 10, 13, 10
    resp_redir_ok_end:
    RESP_REDIR_OK_LEN   = resp_redir_ok_end - resp_redir_ok
    exp_loc_ok:         byte "https://example.com/new"

    resp_redir_down:    byte "HTTP/1.1 301 Moved", 13, 10
                        byte "Location: http://evil.example.com/pwn", 13, 10
                        byte "Content-Length: 0", 13, 10, 13, 10
    resp_redir_dn_end:
    RESP_REDIR_DN_LEN   = resp_redir_dn_end - resp_redir_down

    resp_cl_big:        byte "HTTP/1.1 200 OK", 13, 10
                        byte "Content-Length: 100", 13, 10, 13, 10
                        byte "0123456789"
    resp_cl_big_end:
    RESP_CL_BIG_LEN     = resp_cl_big_end - resp_cl_big

    resp_ch_big:        byte "HTTP/1.1 200 OK", 13, 10
                        byte "Transfer-Encoding: chunked", 13, 10, 13, 10
                        byte "A", 13, 10, "0123456789", 13, 10
                        byte "0", 13, 10, 13, 10
    resp_ch_big_end:
    RESP_CH_BIG_LEN     = resp_ch_big_end - resp_ch_big

    msg_pass: byte "[HTTP HOST TEST] ALL 20 CHECKS PASSED (URL, SSRF, REQ_FMT, CL, CHUNKED_1B, EOF, REDIR, DOWNGRADE, LIMIT)\n"
    MSG_PASS_LEN = 105
    msg_fail: byte "[HTTP HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 31

    emit core.rodata
end

region bss, alloc, write, nobits, align=16
    parsed_url:   reserve u8[core.ParsedUrl.SIZE]
    fmt_args:     reserve u8[core.HttpReqFmtArgs.SIZE]
    req_buf:      reserve u8[1024]
    parser:       reserve u8[core.HttpRespParser.SIZE]
    body_buf:     reserve u8[1024]
    written_out:  reserve u8[8]
    fail_buf:     reserve u8[4]
end

region text, alloc, exec, align=16
    fail_step:
        // rdi = 2-char ASCII step code in low 16 bits (lo=char0, hi=char1)
        lea rsi, [rip + fail_buf]
        mov byte [rsi], dil
        shr rdi, 8
        mov byte [rsi + 1], dil
        mov byte [rsi + 2], 10
        mov eax, 1
        mov edi, 2
        lea rsi, [rip + msg_fail]
        mov edx, MSG_FAIL_LEN
        syscall
        mov eax, 1
        mov edi, 2
        lea rsi, [rip + fail_buf]
        mov edx, 3
        syscall
        mov eax, 60
        mov edi, 1
        syscall

    // mem_eq(rdi=a, rsi=b, rdx=len) -> rax=1 if equal else 0
    mem_eq:
        xor ecx, ecx
    .me_lp:
        cmp rcx, rdx
        jae .me_ok
        mov al, byte [rdi + rcx]
        cmp al, byte [rsi + rcx]
        jne .me_no
        inc rcx
        jmp .me_lp
    .me_ok:
        mov eax, 1
        ret
    .me_no:
        xor eax, eax
        ret

_start:
    and rsp, -16

    // ---- Check 01: parse_url http://example.com (default port 80, default path "/") ----
    lea rdi, [rip + url_http_def]
    mov esi, URL_HTTP_DEF_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    test eax, eax
    jz .c01_ok
    mov edi, 0x3130                 // "01"
    jmp fail_step
.c01_ok:
    lea rbx, [rip + parsed_url]
    cmp byte [rbx + core.ParsedUrl.is_https], 0
    jne .c01_f
    cmp word [rbx + core.ParsedUrl.port], 80
    jne .c01_f
    cmp dword [rbx + core.ParsedUrl.host_len], 11
    jne .c01_f
    cmp dword [rbx + core.ParsedUrl.path_len], 1
    jne .c01_f
    cmp byte [rbx + core.ParsedUrl.path], '/'
    jne .c01_f
    cmp byte [rbx + core.ParsedUrl.has_ipv4], 0
    jne .c01_f
    lea rdi, [rbx + core.ParsedUrl.host]
    lea rsi, [rip + exp_host_ex]
    mov edx, 11
    call mem_eq
    cmp eax, 1
    je .c02
.c01_f:
    mov edi, 0x3130
    jmp fail_step

.c02:
    // ---- Check 02: parse_url https://api.example.com/v1/items?a=1#frag ----
    lea rdi, [rip + url_https_full]
    mov esi, URL_HTTPS_FULL_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    test eax, eax
    jnz .c02_f
    lea rbx, [rip + parsed_url]
    cmp byte [rbx + core.ParsedUrl.is_https], 1
    jne .c02_f
    cmp word [rbx + core.ParsedUrl.port], 443
    jne .c02_f
    cmp dword [rbx + core.ParsedUrl.host_len], 15
    jne .c02_f
    cmp dword [rbx + core.ParsedUrl.path_len], 13
    jne .c02_f
    lea rdi, [rbx + core.ParsedUrl.host]
    lea rsi, [rip + exp_host_api]
    mov edx, 15
    call mem_eq
    cmp eax, 1
    jne .c02_f
    lea rdi, [rbx + core.ParsedUrl.path]
    lea rsi, [rip + exp_path_v1]
    mov edx, 13
    call mem_eq
    cmp eax, 1
    je .c03
.c02_f:
    mov edi, 0x3230                 // "02"
    jmp fail_step

.c03:
    // ---- Check 03: format_http_request GET (uses parsed_url from Check 02) ----
    lea rbx, [rip + fmt_args]
    lea rax, [rip + parsed_url]
    mov qword [rbx + core.HttpReqFmtArgs.url], rax
    lea rax, [rip + hdr_accept]
    mov qword [rbx + core.HttpReqFmtArgs.extra_hdrs], rax
    mov dword [rbx + core.HttpReqFmtArgs.extra_hdrs_len], HDR_ACCEPT_LEN
    mov dword [rbx + core.HttpReqFmtArgs.method], core.METHOD_GET
    mov dword [rbx + core.HttpReqFmtArgs.body_len], 0
    mov rdi, rbx
    lea rsi, [rip + req_buf]
    mov edx, 1024
    call core.format_http_request
    cmp eax, EXP_GET_REQ_LEN
    jne .c03_f
    lea rdi, [rip + req_buf]
    lea rsi, [rip + exp_get_req]
    mov edx, EXP_GET_REQ_LEN
    call mem_eq
    cmp eax, 1
    je .c04
.c03_f:
    mov edi, 0x3330                 // "03"
    jmp fail_step

.c04:
    // ---- Check 04: parse_url IPv4 literal + custom port (93.184.216.34:8080) ----
    lea rdi, [rip + url_ipv4_port]
    mov esi, URL_IPV4_PORT_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    test eax, eax
    jnz .c04_f
    lea rbx, [rip + parsed_url]
    cmp byte [rbx + core.ParsedUrl.has_ipv4], 1
    jne .c04_f
    cmp dword [rbx + core.ParsedUrl.ipv4_be], 0x22d8b85d
    jne .c04_f
    cmp word [rbx + core.ParsedUrl.port], 8080
    je .c05
.c04_f:
    mov edi, 0x3430                 // "04"
    jmp fail_step

.c05:
    // ---- Check 05: format_http_request POST + custom port + Content-Length ----
    lea rbx, [rip + fmt_args]
    lea rax, [rip + parsed_url]
    mov qword [rbx + core.HttpReqFmtArgs.url], rax
    lea rax, [rip + hdr_ctype]
    mov qword [rbx + core.HttpReqFmtArgs.extra_hdrs], rax
    mov dword [rbx + core.HttpReqFmtArgs.extra_hdrs_len], HDR_CTYPE_LEN
    mov dword [rbx + core.HttpReqFmtArgs.method], core.METHOD_POST
    mov dword [rbx + core.HttpReqFmtArgs.body_len], 13
    mov rdi, rbx
    lea rsi, [rip + req_buf]
    mov edx, 1024
    call core.format_http_request
    cmp eax, EXP_POST_REQ_LEN
    jne .c05_f
    lea rdi, [rip + req_buf]
    lea rsi, [rip + exp_post_req]
    mov edx, EXP_POST_REQ_LEN
    call mem_eq
    cmp eax, 1
    je .c06
.c05_f:
    mov edi, 0x3530                 // "05"
    jmp fail_step

.c06:
    // ---- Check 06: parse_url rejects CRLF injection ----
    lea rdi, [rip + url_bad_crlf]
    mov esi, URL_BAD_CRLF_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    cmp eax, 0
    jl .c07
    mov edi, 0x3630                 // "06"
    jmp fail_step

.c07:
    // ---- Check 07: parse_url rejects userinfo '@' ----
    lea rdi, [rip + url_bad_userinfo]
    mov esi, URL_BAD_UI_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    cmp eax, 0
    jl .c08
    mov edi, 0x3730                 // "07"
    jmp fail_step

.c08:
    // ---- Check 08: parse_url rejects empty host, bad ports, non-http scheme ----
    lea rdi, [rip + url_bad_empty_host]
    mov esi, URL_BAD_EH_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    cmp eax, 0
    jge .c08_f
    lea rdi, [rip + url_bad_port0]
    mov esi, URL_BAD_P0_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    cmp eax, 0
    jge .c08_f
    lea rdi, [rip + url_bad_port_hi]
    mov esi, URL_BAD_PHI_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    cmp eax, 0
    jge .c08_f
    lea rdi, [rip + url_bad_port_alpha]
    mov esi, URL_BAD_PA_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    cmp eax, 0
    jge .c08_f
    lea rdi, [rip + url_bad_scheme]
    mov esi, URL_BAD_SCH_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    cmp eax, 0
    jl .c09
.c08_f:
    mov edi, 0x3830                 // "08"
    jmp fail_step

.c09:
    // ---- Check 09: is_private_ipv4 blocks all RFC1918/loopback/CGNAT/link-local/multicast/reserved ----
    mov edi, 0x00000000             // 0.0.0.0
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0x0202000a             // 10.0.2.2 (QEMU SLIRP)
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0x01004064             // 100.64.0.1 (CGNAT)
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0xfeff7f64             // 100.127.255.254 (CGNAT upper)
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0x0100007f             // 127.0.0.1 (loopback)
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0xfea9fea9             // 169.254.169.254 (cloud metadata)
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0x010010ac             // 172.16.0.1
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0xfeff1fac             // 172.31.255.254
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0x0101a8c0             // 192.168.1.1
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0x010000e0             // 224.0.0.1 (multicast)
    call core.is_private_ipv4
    cmp eax, 1
    jne .c09_f
    mov edi, 0xffffffff             // 255.255.255.255 (broadcast/240/4)
    call core.is_private_ipv4
    cmp eax, 1
    je .c10
.c09_f:
    mov edi, 0x3930                 // "09"
    jmp fail_step

.c10:
    // ---- Check 10: is_private_ipv4 allows public IPs ----
    mov edi, 0x01010101             // 1.1.1.1
    call core.is_private_ipv4
    test eax, eax
    jnz .c10_f
    mov edi, 0x22d8b85d             // 93.184.216.34
    call core.is_private_ipv4
    test eax, eax
    jnz .c10_f
    mov edi, 0x08080808             // 8.8.8.8
    call core.is_private_ipv4
    test eax, eax
    jnz .c10_f
    mov edi, 0xffff3f64             // 100.63.255.255 (below CGNAT)
    call core.is_private_ipv4
    test eax, eax
    jnz .c10_f
    mov edi, 0x010020ac             // 172.32.0.1 (above 172.16/12)
    call core.is_private_ipv4
    test eax, eax
    jz .c11
.c10_f:
    mov edi, 0x3031                 // "10"
    jmp fail_step

.c11:
    // ---- Check 11: format_http_request rejects CRLF smuggling (blank line, bare LF, no colon) ----
    lea rdi, [rip + url_http_def]
    mov esi, URL_HTTP_DEF_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    lea rbx, [rip + fmt_args]
    lea rax, [rip + parsed_url]
    mov qword [rbx + core.HttpReqFmtArgs.url], rax
    mov dword [rbx + core.HttpReqFmtArgs.method], core.METHOD_GET
    mov dword [rbx + core.HttpReqFmtArgs.body_len], 0

    lea rax, [rip + hdr_bad_blank]
    mov qword [rbx + core.HttpReqFmtArgs.extra_hdrs], rax
    mov dword [rbx + core.HttpReqFmtArgs.extra_hdrs_len], HDR_BAD_BLANK_LEN
    mov rdi, rbx
    lea rsi, [rip + req_buf]
    mov edx, 1024
    call core.format_http_request
    cmp eax, 0
    jge .c11_f

    lea rax, [rip + hdr_bad_lf]
    mov qword [rbx + core.HttpReqFmtArgs.extra_hdrs], rax
    mov dword [rbx + core.HttpReqFmtArgs.extra_hdrs_len], HDR_BAD_LF_LEN
    mov rdi, rbx
    lea rsi, [rip + req_buf]
    mov edx, 1024
    call core.format_http_request
    cmp eax, 0
    jge .c11_f

    lea rax, [rip + hdr_bad_nocolon]
    mov qword [rbx + core.HttpReqFmtArgs.extra_hdrs], rax
    mov dword [rbx + core.HttpReqFmtArgs.extra_hdrs_len], HDR_BAD_NC_LEN
    mov rdi, rbx
    lea rsi, [rip + req_buf]
    mov edx, 1024
    call core.format_http_request
    cmp eax, 0
    jl .c12
.c11_f:
    mov edi, 0x3131                 // "11"
    jmp fail_step

.c12:
    // ---- Check 12: HttpRespParser Content-Length response ----
    lea rdi, [rip + parser]
    mov esi, 1024
    xor edx, edx
    xor ecx, ecx
    call core.resp_parser_init

    lea rdi, [rip + parser]
    lea rsi, [rip + resp_cl]
    mov edx, RESP_CL_LEN
    lea rcx, [rip + body_buf]
    mov r8d, 1024
    lea r9, [rip + written_out]
    call core.resp_parser_feed
    cmp eax, core.HTTP_PARSE_DONE
    jne .c12_f
    lea rbx, [rip + parser]
    cmp word [rbx + core.HttpRespParser.status_code], 200
    jne .c12_f
    cmp qword [rbx + core.HttpRespParser.body_received], 11
    jne .c12_f
    cmp dword [rip + written_out], 11
    jne .c12_f
    cmp dword [rbx + core.HttpRespParser.hdrs_len], 0
    je .c12_f
    lea rdi, [rip + body_buf]
    lea rsi, [rip + exp_body_cl]
    mov edx, 11
    call mem_eq
    cmp eax, 1
    je .c13
.c12_f:
    mov edi, 0x3231                 // "12"
    jmp fail_step

.c13:
    // ---- Check 13: HttpRespParser multi-chunk Transfer-Encoding: chunked split across 1-byte reads ----
    lea rdi, [rip + parser]
    mov esi, 1024
    xor edx, edx
    xor ecx, ecx
    call core.resp_parser_init

    xor r12d, r12d                  // input offset
    xor r13d, r13d                  // total body written
.c13_lp:
    cmp r12d, RESP_CHUNKED_LEN
    jae .c13_f
    lea rdi, [rip + parser]
    lea rsi, [rip + resp_chunked]
    add rsi, r12
    mov edx, 1
    lea rcx, [rip + body_buf]
    add rcx, r13
    mov r8d, 1024
    sub r8d, r13d
    lea r9, [rip + written_out]
    call core.resp_parser_feed
    mov r14d, dword [rip + written_out]
    add r13d, r14d
    inc r12d
    cmp eax, 0
    jl .c13_f
    cmp eax, core.HTTP_PARSE_DONE
    jne .c13_lp
    // Verify complete decoded body
    cmp r12d, RESP_CHUNKED_LEN
    jne .c13_f
    cmp r13d, EXP_BODY_CH_LEN
    jne .c13_f
    lea rdi, [rip + body_buf]
    lea rsi, [rip + exp_body_chunked]
    mov edx, EXP_BODY_CH_LEN
    call mem_eq
    cmp eax, 1
    je .c14
.c13_f:
    mov edi, 0x3331                 // "13"
    jmp fail_step

.c14:
    // ---- Check 14: HttpRespParser EOF-delimited Connection: close ----
    lea rdi, [rip + parser]
    mov esi, 1024
    xor edx, edx
    xor ecx, ecx
    call core.resp_parser_init

    lea rdi, [rip + parser]
    lea rsi, [rip + resp_eof]
    mov edx, RESP_EOF_LEN
    lea rcx, [rip + body_buf]
    mov r8d, 1024
    lea r9, [rip + written_out]
    call core.resp_parser_feed
    test eax, eax
    jnz .c14_f
    lea rdi, [rip + parser]
    call core.resp_parser_eof
    cmp eax, core.HTTP_PARSE_DONE
    jne .c14_f
    cmp dword [rip + written_out], 8
    jne .c14_f
    lea rdi, [rip + body_buf]
    lea rsi, [rip + exp_body_eof]
    mov edx, 8
    call mem_eq
    cmp eax, 1
    je .c15
.c14_f:
    mov edi, 0x3431                 // "14"
    jmp fail_step

.c15:
    // ---- Check 15: HttpRespParser HTTPS -> HTTPS Location redirect allowed ----
    lea rdi, [rip + parser]
    mov esi, 1024
    xor edx, edx
    mov ecx, 1                      // req_is_https = 1
    call core.resp_parser_init

    lea rdi, [rip + parser]
    lea rsi, [rip + resp_redir_ok]
    mov edx, RESP_REDIR_OK_LEN
    lea rcx, [rip + body_buf]
    mov r8d, 1024
    lea r9, [rip + written_out]
    call core.resp_parser_feed
    cmp eax, core.HTTP_PARSE_DONE
    jne .c15_f
    lea rbx, [rip + parser]
    cmp word [rbx + core.HttpRespParser.status_code], 302
    jne .c15_f
    cmp byte [rbx + core.HttpRespParser.has_location], 1
    jne .c15_f
    cmp dword [rbx + core.HttpRespParser.loc_len], 23
    jne .c15_f
    lea rdi, [rbx + core.HttpRespParser.location]
    lea rsi, [rip + exp_loc_ok]
    mov edx, 23
    call mem_eq
    cmp eax, 1
    je .c16
.c15_f:
    mov edi, 0x3531                 // "15"
    jmp fail_step

.c16:
    // ---- Check 16: HttpRespParser rejects HTTPS -> HTTP downgrade redirect ----
    lea rdi, [rip + parser]
    mov esi, 1024
    xor edx, edx
    mov ecx, 1                      // req_is_https = 1
    call core.resp_parser_init

    lea rdi, [rip + parser]
    lea rsi, [rip + resp_redir_down]
    mov edx, RESP_REDIR_DN_LEN
    lea rcx, [rip + body_buf]
    mov r8d, 1024
    lea r9, [rip + written_out]
    call core.resp_parser_feed
    cmp eax, core.HTTP_ERR_ACCESS
    je .c17
    mov edi, 0x3631                 // "16"
    jmp fail_step

.c17:
    // ---- Check 17: HttpRespParser rejects Content-Length > max_body_bytes ----
    lea rdi, [rip + parser]
    mov esi, 16                     // max_body_bytes = 16
    xor edx, edx
    xor ecx, ecx
    call core.resp_parser_init

    lea rdi, [rip + parser]
    lea rsi, [rip + resp_cl_big]
    mov edx, RESP_CL_BIG_LEN
    lea rcx, [rip + body_buf]
    mov r8d, 1024
    lea r9, [rip + written_out]
    call core.resp_parser_feed
    cmp eax, core.HTTP_ERR_RANGE
    je .c18
    mov edi, 0x3731                 // "17"
    jmp fail_step

.c18:
    // ---- Check 18: HttpRespParser rejects chunked body > max_body_bytes ----
    lea rdi, [rip + parser]
    mov esi, 5                      // max_body_bytes = 5, chunk has 10 bytes
    xor edx, edx
    xor ecx, ecx
    call core.resp_parser_init

    lea rdi, [rip + parser]
    lea rsi, [rip + resp_ch_big]
    mov edx, RESP_CH_BIG_LEN
    lea rcx, [rip + body_buf]
    mov r8d, 1024
    lea r9, [rip + written_out]
    call core.resp_parser_feed
    cmp eax, core.HTTP_ERR_RANGE
    je .c19
    mov edi, 0x3831                 // "18"
    jmp fail_step

.c19:
    // ---- Check 19: parse_url SLIRP 10.0.2.2 IPv4 literal + blocked by is_private_ipv4 ----
    lea rdi, [rip + url_slirp]
    mov esi, URL_SLIRP_LEN
    lea rdx, [rip + parsed_url]
    call core.parse_url
    test eax, eax
    jnz .c19_f
    lea rbx, [rip + parsed_url]
    cmp byte [rbx + core.ParsedUrl.has_ipv4], 1
    jne .c19_f
    mov edi, dword [rbx + core.ParsedUrl.ipv4_be]
    call core.is_private_ipv4
    cmp eax, 1
    je .c20
.c19_f:
    mov edi, 0x3931                 // "19"
    jmp fail_step

.c20:
    // ---- Check 20: Wire protocol struct size invariants ----
    mov eax, phttp.HttpReqHdr.SIZE
    cmp eax, 32
    jne .c20_f
    mov eax, phttp.HttpRespHdr.SIZE
    cmp eax, 24
    je .all_pass
.c20_f:
    mov edi, 0x3032                 // "20"
    jmp fail_step

.all_pass:
    mov eax, 1                      // sys_write
    mov edi, 1                      // stdout
    lea rsi, [rip + msg_pass]
    mov edx, MSG_PASS_LEN
    syscall
    mov eax, 60                     // sys_exit
    xor edi, edi
    syscall

    emit core.text
end
