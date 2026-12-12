// user/http/host_test.asm — Deterministic Cross-OS Dual-Arch Host Unit Test for user/http/http_core.asm
// Exercises all 20 checks: URL parsing, SSRF private/public IPv4 classification, HTTP/1.1 request formatting,
// CRLF smuggling rejection, Content-Length, 1-byte split Transfer-Encoding: chunked, EOF-delimited body,
// HTTPS->HTTPS redirect, HTTPS->HTTP downgrade rejection, body size limits, and wire struct size proofs.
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
import "user/lib/http_messages.asm" as phttp
import "user/http/http_core.asm" as core

if_arch x86
    bits 64
end

// Compile-time wire protocol struct size proofs (Check 20)
assert phttp.HttpReqHdr.SIZE == 32
assert phttp.HttpRespHdr.SIZE == 24

struct TestArena, layout=c
    parsed_url:   u8[core.ParsedUrl.SIZE]
    pad0:         u8[8]
    fmt_args:     u8[core.HttpReqFmtArgs.SIZE]
    pad1:         u8[8]
    req_buf:      u8[1024]
    parser:       u8[core.HttpRespParser.SIZE]
    pad2:         u8[8]
    body_buf:     u8[1024]
    written_out:  u64
    fail_buf:     u8[8]
end

BSS_SIZE     = TestArena.SIZE
MSG_PASS_LEN = 105
MSG_FAIL_LEN = 31

URL_HTTP_DEF_LEN    = 18
URL_HTTPS_FULL_LEN  = 41
URL_IPV4_PORT_LEN   = 30
URL_SLIRP_LEN       = 17
URL_BAD_CRLF_LEN    = 31
URL_BAD_UI_LEN      = 29
URL_BAD_EH_LEN      = 12
URL_BAD_P0_LEN      = 21
URL_BAD_PHI_LEN     = 25
URL_BAD_PA_LEN      = 23
URL_BAD_SCH_LEN     = 18
HDR_ACCEPT_LEN      = 13
HDR_CTYPE_LEN       = 26
HDR_BAD_BLANK_LEN   = 31
HDR_BAD_LF_LEN      = 15
HDR_BAD_NC_LEN      = 17
EXP_GET_REQ_LEN     = 109
EXP_POST_REQ_LEN    = 138
RESP_CL_LEN         = 76
RESP_CHUNKED_LEN    = 90
EXP_BODY_CH_LEN     = 23
RESP_EOF_LEN        = 46
RESP_REDIR_OK_LEN   = 76
RESP_REDIR_DN_LEN   = 80
RESP_CL_BIG_LEN     = 50
RESP_CH_BIG_LEN     = 67

if_abi darwin_a64
ehdr:
    emit mo_exe.hdr_minimal_bss(entry=_start, base=ehdr, text_end=text_end, file_end=file_end, bss_size=BSS_SIZE, uuid0=0x70747468, uuid1=0x74736f68, uuid2=0x74736574, uuid3=0x30303031)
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
        let arena @ abi.s0, p_url @ abi.s1, p_fmt @ abi.s2, p_prs @ abi.s3, i_off @ abi.s4, o_off @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
            addr @arena, bss_base
            p_url := arena
            movi @t0, TestArena.parsed_url
            p_url += t0
            p_fmt := arena
            movi @t0, TestArena.fmt_args
            p_fmt += t0
            p_prs := arena
            movi @t0, TestArena.parser
            p_prs += t0

            // ---- Check 01: parse_url http://example.com (default port 80, default path "/") ----
            addr @a0, url_http_def
            a1 = URL_HTTP_DEF_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 ~= 0 then
                a0 = 1
                invoke fail_step
            end
            t0 = mem8[p_url + core.ParsedUrl.is_https]
            if t0 ~= 0 then
                a0 = 1
                invoke fail_step
            end
            t0 = mem16[p_url + core.ParsedUrl.port]
            if t0 ~= 80 then
                a0 = 1
                invoke fail_step
            end
            t0:32 = mem32[p_url + core.ParsedUrl.host_len]
            if t0 ~= 11 then
                a0 = 1
                invoke fail_step
            end
            t0:32 = mem32[p_url + core.ParsedUrl.path_len]
            if t0 ~= 1 then
                a0 = 1
                invoke fail_step
            end
            t0 = mem8[p_url + core.ParsedUrl.path]
            if t0 ~= '/' then
                a0 = 1
                invoke fail_step
            end
            t0 = mem8[p_url + core.ParsedUrl.has_ipv4]
            if t0 ~= 0 then
                a0 = 1
                invoke fail_step
            end
            a0 := p_url
            movi @t0, core.ParsedUrl.host
            a0 += t0
            addr @a1, exp_host_ex
            a2 = 11
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 1
                invoke fail_step
            end

            // ---- Check 02: parse_url https://api.example.com/v1/items?a=1#frag ----
            addr @a0, url_https_full
            a1 = URL_HTTPS_FULL_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 ~= 0 then
                a0 = 2
                invoke fail_step
            end
            t0 = mem8[p_url + core.ParsedUrl.is_https]
            if t0 ~= 1 then
                a0 = 2
                invoke fail_step
            end
            t0 = mem16[p_url + core.ParsedUrl.port]
            if t0 ~= 443 then
                a0 = 2
                invoke fail_step
            end
            t0:32 = mem32[p_url + core.ParsedUrl.host_len]
            if t0 ~= 15 then
                a0 = 2
                invoke fail_step
            end
            t0:32 = mem32[p_url + core.ParsedUrl.path_len]
            if t0 ~= 13 then
                a0 = 2
                invoke fail_step
            end
            a0 := p_url
            movi @t0, core.ParsedUrl.host
            a0 += t0
            addr @a1, exp_host_api
            a2 = 15
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 2
                invoke fail_step
            end
            a0 := p_url
            movi @t0, core.ParsedUrl.path
            a0 += t0
            addr @a1, exp_path_v1
            a2 = 13
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 2
                invoke fail_step
            end

            // ---- Check 03: format_http_request GET (uses parsed_url from Check 02) ----
            mem64[p_fmt + core.HttpReqFmtArgs.url] = p_url
            addr @t0, hdr_accept
            mem64[p_fmt + core.HttpReqFmtArgs.extra_hdrs] = t0
            t0 = HDR_ACCEPT_LEN
            mem32[p_fmt + core.HttpReqFmtArgs.extra_hdrs_len] = t0:32
            t0 = core.METHOD_GET
            mem32[p_fmt + core.HttpReqFmtArgs.method] = t0:32
            t0 = 0
            mem32[p_fmt + core.HttpReqFmtArgs.body_len] = t0:32
            a0 := p_fmt
            a1 := arena
            movi @t0, TestArena.req_buf
            a1 += t0
            a2 = 1024
            invoke core.format_http_request
            if r0:32 ~= EXP_GET_REQ_LEN then
                a0 = 3
                invoke fail_step
            end
            a0 := arena
            movi @t0, TestArena.req_buf
            a0 += t0
            addr @a1, exp_get_req
            a2 = EXP_GET_REQ_LEN
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 3
                invoke fail_step
            end

            // ---- Check 04: parse_url IPv4 literal + custom port (93.184.216.34:8080) ----
            addr @a0, url_ipv4_port
            a1 = URL_IPV4_PORT_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 ~= 0 then
                a0 = 4
                invoke fail_step
            end
            t0 = mem8[p_url + core.ParsedUrl.has_ipv4]
            if t0 ~= 1 then
                a0 = 4
                invoke fail_step
            end
            t0:32 = mem32[p_url + core.ParsedUrl.ipv4_be]
            movi @t1, 0x22d8b85d
            if t0:32 ~= t1:32 then
                a0 = 4
                invoke fail_step
            end
            t0 = mem16[p_url + core.ParsedUrl.port]
            movi @t1, 8080
            if t0 ~= t1 then
                a0 = 4
                invoke fail_step
            end

            // ---- Check 05: format_http_request POST + custom port + Content-Length ----
            mem64[p_fmt + core.HttpReqFmtArgs.url] = p_url
            addr @t0, hdr_ctype
            mem64[p_fmt + core.HttpReqFmtArgs.extra_hdrs] = t0
            t0 = HDR_CTYPE_LEN
            mem32[p_fmt + core.HttpReqFmtArgs.extra_hdrs_len] = t0:32
            t0 = core.METHOD_POST
            mem32[p_fmt + core.HttpReqFmtArgs.method] = t0:32
            t0 = 13
            mem32[p_fmt + core.HttpReqFmtArgs.body_len] = t0:32
            a0 := p_fmt
            a1 := arena
            movi @t0, TestArena.req_buf
            a1 += t0
            a2 = 1024
            invoke core.format_http_request
            if r0:32 ~= EXP_POST_REQ_LEN then
                a0 = 5
                invoke fail_step
            end
            a0 := arena
            movi @t0, TestArena.req_buf
            a0 += t0
            addr @a1, exp_post_req
            a2 = EXP_POST_REQ_LEN
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 5
                invoke fail_step
            end

            // ---- Check 06: parse_url rejects CRLF injection ----
            addr @a0, url_bad_crlf
            a1 = URL_BAD_CRLF_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 >=s 0 then
                a0 = 6
                invoke fail_step
            end

            // ---- Check 07: parse_url rejects userinfo '@' ----
            addr @a0, url_bad_userinfo
            a1 = URL_BAD_UI_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 >=s 0 then
                a0 = 7
                invoke fail_step
            end

            // ---- Check 08: parse_url rejects empty host, bad ports, non-http scheme ----
            addr @a0, url_bad_empty_host
            a1 = URL_BAD_EH_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 >=s 0 then
                a0 = 8
                invoke fail_step
            end
            addr @a0, url_bad_port0
            a1 = URL_BAD_P0_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 >=s 0 then
                a0 = 8
                invoke fail_step
            end
            addr @a0, url_bad_port_hi
            a1 = URL_BAD_PHI_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 >=s 0 then
                a0 = 8
                invoke fail_step
            end
            addr @a0, url_bad_port_alpha
            a1 = URL_BAD_PA_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 >=s 0 then
                a0 = 8
                invoke fail_step
            end
            addr @a0, url_bad_scheme
            a1 = URL_BAD_SCH_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 >=s 0 then
                a0 = 8
                invoke fail_step
            end

            // ---- Check 09: is_private_ipv4 blocks RFC1918/loopback/CGNAT/link-local/multicast/reserved ----
            movi @a0, 0x00000000
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0x0202000a
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0x01004064
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0xfeff7f64
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0x0100007f
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0xfea9fea9
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0x010010ac
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0xfeff1fac
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0x0101a8c0
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0x010000e0
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end
            movi @a0, 0xffffffff
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 9
                invoke fail_step
            end

            // ---- Check 10: is_private_ipv4 allows public IPs ----
            movi @a0, 0x01010101
            invoke core.is_private_ipv4
            if r0:32 ~= 0 then
                a0 = 10
                invoke fail_step
            end
            movi @a0, 0x22d8b85d
            invoke core.is_private_ipv4
            if r0:32 ~= 0 then
                a0 = 10
                invoke fail_step
            end
            movi @a0, 0x08080808
            invoke core.is_private_ipv4
            if r0:32 ~= 0 then
                a0 = 10
                invoke fail_step
            end
            movi @a0, 0xffff3f64
            invoke core.is_private_ipv4
            if r0:32 ~= 0 then
                a0 = 10
                invoke fail_step
            end
            movi @a0, 0x010020ac
            invoke core.is_private_ipv4
            if r0:32 ~= 0 then
                a0 = 10
                invoke fail_step
            end

            // ---- Check 11: format_http_request rejects CRLF smuggling ----
            addr @a0, url_http_def
            a1 = URL_HTTP_DEF_LEN
            a2 := p_url
            invoke core.parse_url
            mem64[p_fmt + core.HttpReqFmtArgs.url] = p_url
            t0 = core.METHOD_GET
            mem32[p_fmt + core.HttpReqFmtArgs.method] = t0:32
            t0 = 0
            mem32[p_fmt + core.HttpReqFmtArgs.body_len] = t0:32

            addr @t0, hdr_bad_blank
            mem64[p_fmt + core.HttpReqFmtArgs.extra_hdrs] = t0
            t0 = HDR_BAD_BLANK_LEN
            mem32[p_fmt + core.HttpReqFmtArgs.extra_hdrs_len] = t0:32
            a0 := p_fmt
            a1 := arena
            movi @t0, TestArena.req_buf
            a1 += t0
            a2 = 1024
            invoke core.format_http_request
            if r0:32 >=s 0 then
                a0 = 11
                invoke fail_step
            end

            addr @t0, hdr_bad_lf
            mem64[p_fmt + core.HttpReqFmtArgs.extra_hdrs] = t0
            t0 = HDR_BAD_LF_LEN
            mem32[p_fmt + core.HttpReqFmtArgs.extra_hdrs_len] = t0:32
            a0 := p_fmt
            a1 := arena
            movi @t0, TestArena.req_buf
            a1 += t0
            a2 = 1024
            invoke core.format_http_request
            if r0:32 >=s 0 then
                a0 = 11
                invoke fail_step
            end

            addr @t0, hdr_bad_nocolon
            mem64[p_fmt + core.HttpReqFmtArgs.extra_hdrs] = t0
            t0 = HDR_BAD_NC_LEN
            mem32[p_fmt + core.HttpReqFmtArgs.extra_hdrs_len] = t0:32
            a0 := p_fmt
            a1 := arena
            movi @t0, TestArena.req_buf
            a1 += t0
            a2 = 1024
            invoke core.format_http_request
            if r0:32 >=s 0 then
                a0 = 11
                invoke fail_step
            end

            // ---- Check 12: HttpRespParser Content-Length response ----
            a0 := p_prs
            a1 = 1024
            a2 = 0
            a3 = 0
            invoke core.resp_parser_init

            a0 := p_prs
            addr @a1, resp_cl
            a2 = RESP_CL_LEN
            a3 := arena
            movi @t0, TestArena.body_buf
            a3 += t0
            a4 = 1024
            a5 := arena
            movi @t0, TestArena.written_out
            a5 += t0
            invoke core.resp_parser_feed
            if r0:32 ~= core.HTTP_PARSE_DONE then
                a0 = 12
                invoke fail_step
            end
            t0 = mem16[p_prs + core.HttpRespParser.status_code]
            if t0 ~= 200 then
                a0 = 12
                invoke fail_step
            end
            t0 = mem64[p_prs + core.HttpRespParser.body_received]
            if t0 ~= 11 then
                a0 = 12
                invoke fail_step
            end
            t1 := arena
            movi @t0, TestArena.written_out
            t1 += t0
            t0:32 = mem32[t1]
            if t0 ~= 11 then
                a0 = 12
                invoke fail_step
            end
            t0:32 = mem32[p_prs + core.HttpRespParser.hdrs_len]
            if t0 == 0 then
                a0 = 12
                invoke fail_step
            end
            a0 := arena
            movi @t0, TestArena.body_buf
            a0 += t0
            addr @a1, exp_body_cl
            a2 = 11
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 12
                invoke fail_step
            end

            // ---- Check 13: HttpRespParser multi-chunk chunked split across 1-byte reads ----
            a0 := p_prs
            a1 = 1024
            a2 = 0
            a3 = 0
            invoke core.resp_parser_init

            i_off = 0
            o_off = 0
            while i_off <=u RESP_CHUNKED_LEN do
                if i_off >=u RESP_CHUNKED_LEN then
                    a0 = 13
                    invoke fail_step
                end
                a0 := p_prs
                addr @a1, resp_chunked
                a1 += i_off
                a2 = 1
                a3 := arena
                movi @t0, TestArena.body_buf
                a3 += t0
                a3 += o_off
                a4 = 1024
                a4 -= o_off
                a5 := arena
                movi @t0, TestArena.written_out
                a5 += t0
                invoke core.resp_parser_feed
                t1 := arena
                movi @t0, TestArena.written_out
                t1 += t0
                t0:32 = mem32[t1]
                o_off += t0
                i_off += 1
                if r0:32 <s 0 then
                    a0 = 13
                    invoke fail_step
                end
                if r0:32 == core.HTTP_PARSE_DONE then
                    break
                end
            end
            if i_off ~= RESP_CHUNKED_LEN then
                a0 = 13
                invoke fail_step
            end
            if o_off ~= EXP_BODY_CH_LEN then
                a0 = 13
                invoke fail_step
            end
            a0 := arena
            movi @t0, TestArena.body_buf
            a0 += t0
            addr @a1, exp_body_chunked
            a2 = EXP_BODY_CH_LEN
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 13
                invoke fail_step
            end

            // ---- Check 14: HttpRespParser EOF-delimited Connection: close ----
            a0 := p_prs
            a1 = 1024
            a2 = 0
            a3 = 0
            invoke core.resp_parser_init

            a0 := p_prs
            addr @a1, resp_eof
            a2 = RESP_EOF_LEN
            a3 := arena
            movi @t0, TestArena.body_buf
            a3 += t0
            a4 = 1024
            a5 := arena
            movi @t0, TestArena.written_out
            a5 += t0
            invoke core.resp_parser_feed
            if r0:32 ~= 0 then
                a0 = 14
                invoke fail_step
            end
            a0 := p_prs
            invoke core.resp_parser_eof
            if r0:32 ~= core.HTTP_PARSE_DONE then
                a0 = 14
                invoke fail_step
            end
            t1 := arena
            movi @t0, TestArena.written_out
            t1 += t0
            t0:32 = mem32[t1]
            if t0 ~= 8 then
                a0 = 14
                invoke fail_step
            end
            a0 := arena
            movi @t0, TestArena.body_buf
            a0 += t0
            addr @a1, exp_body_eof
            a2 = 8
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 14
                invoke fail_step
            end

            // ---- Check 15: HttpRespParser HTTPS -> HTTPS Location redirect allowed ----
            a0 := p_prs
            a1 = 1024
            a2 = 0
            a3 = 1
            invoke core.resp_parser_init

            a0 := p_prs
            addr @a1, resp_redir_ok
            a2 = RESP_REDIR_OK_LEN
            a3 := arena
            movi @t0, TestArena.body_buf
            a3 += t0
            a4 = 1024
            a5 := arena
            movi @t0, TestArena.written_out
            a5 += t0
            invoke core.resp_parser_feed
            if r0:32 ~= core.HTTP_PARSE_DONE then
                a0 = 15
                invoke fail_step
            end
            t0 = mem16[p_prs + core.HttpRespParser.status_code]
            if t0 ~= 302 then
                a0 = 15
                invoke fail_step
            end
            t0 = mem8[p_prs + core.HttpRespParser.has_location]
            if t0 ~= 1 then
                a0 = 15
                invoke fail_step
            end
            t0:32 = mem32[p_prs + core.HttpRespParser.loc_len]
            if t0 ~= 23 then
                a0 = 15
                invoke fail_step
            end
            a0 := p_prs
            movi @t0, core.HttpRespParser.location
            a0 += t0
            addr @a1, exp_loc_ok
            a2 = 23
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 15
                invoke fail_step
            end

            // ---- Check 16: HttpRespParser rejects HTTPS -> HTTP downgrade redirect ----
            a0 := p_prs
            a1 = 1024
            a2 = 0
            a3 = 1
            invoke core.resp_parser_init

            a0 := p_prs
            addr @a1, resp_redir_down
            a2 = RESP_REDIR_DN_LEN
            a3 := arena
            movi @t0, TestArena.body_buf
            a3 += t0
            a4 = 1024
            a5 := arena
            movi @t0, TestArena.written_out
            a5 += t0
            invoke core.resp_parser_feed
            movi @t1, core.HTTP_ERR_ACCESS
            if r0:32 ~= t1:32 then
                a0 = 16
                invoke fail_step
            end

            // ---- Check 17: HttpRespParser rejects Content-Length > max_body_bytes ----
            a0 := p_prs
            a1 = 16
            a2 = 0
            a3 = 0
            invoke core.resp_parser_init

            a0 := p_prs
            addr @a1, resp_cl_big
            a2 = RESP_CL_BIG_LEN
            a3 := arena
            movi @t0, TestArena.body_buf
            a3 += t0
            a4 = 1024
            a5 := arena
            movi @t0, TestArena.written_out
            a5 += t0
            invoke core.resp_parser_feed
            movi @t1, core.HTTP_ERR_RANGE
            if r0:32 ~= t1:32 then
                a0 = 17
                invoke fail_step
            end

            // ---- Check 18: HttpRespParser rejects chunked body > max_body_bytes ----
            a0 := p_prs
            a1 = 5
            a2 = 0
            a3 = 0
            invoke core.resp_parser_init

            a0 := p_prs
            addr @a1, resp_ch_big
            a2 = RESP_CH_BIG_LEN
            a3 := arena
            movi @t0, TestArena.body_buf
            a3 += t0
            a4 = 1024
            a5 := arena
            movi @t0, TestArena.written_out
            a5 += t0
            invoke core.resp_parser_feed
            movi @t1, core.HTTP_ERR_RANGE
            if r0:32 ~= t1:32 then
                a0 = 18
                invoke fail_step
            end

            // ---- Check 19: parse_url SLIRP 10.0.2.2 IPv4 literal + blocked by is_private_ipv4 ----
            addr @a0, url_slirp
            a1 = URL_SLIRP_LEN
            a2 := p_url
            invoke core.parse_url
            if r0:32 ~= 0 then
                a0 = 19
                invoke fail_step
            end
            t0 = mem8[p_url + core.ParsedUrl.has_ipv4]
            if t0 ~= 1 then
                a0 = 19
                invoke fail_step
            end
            a0:32 = mem32[p_url + core.ParsedUrl.ipv4_be]
            invoke core.is_private_ipv4
            if r0:32 ~= 1 then
                a0 = 19
                invoke fail_step
            end

            // ---- Check 20: Wire protocol struct size invariants (also compile-time asserted) ----
            a0 = 1
            addr @a1, msg_pass
            a2 = MSG_PASS_LEN
            invoke host_write
            r0 = 0
        end
        ret
    end

emit mem.text
emit core.text

align 8
// ---- URL test vectors ----
url_http_def:       byte "http://example.com"
url_https_full:     byte "https://api.example.com/v1/items?a=1#frag"
url_ipv4_port:      byte "http://93.184.216.34:8080/test"
url_slirp:          byte "https://10.0.2.2/"
url_bad_crlf:       byte "http://example.com/a", 13, 10, "X-Evil: 1"
url_bad_userinfo:   byte "http://user:pass@example.com/"
url_bad_empty_host: byte "http:///path"
url_bad_port0:      byte "http://example.com:0/"
url_bad_port_hi:    byte "http://example.com:70000/"
url_bad_port_alpha: byte "http://example.com:abc/"
url_bad_scheme:     byte "ftp://example.com/"

exp_host_ex:        byte "example.com"
exp_host_api:       byte "api.example.com"
exp_path_v1:        byte "/v1/items?a=1"

hdr_accept:         byte "Accept: */*", 13, 10
hdr_ctype:          byte "Content-Type: text/plain", 13, 10
hdr_bad_blank:      byte "X-A: 1", 13, 10, 13, 10, "GET /admin HTTP/1.1", 13, 10
hdr_bad_lf:         byte "X-A: 1", 10, "X-B: 2", 13, 10
hdr_bad_nocolon:    byte "MalformedHeader", 13, 10

exp_get_req:        byte "GET /v1/items?a=1 HTTP/1.1", 13, 10
                    byte "Host: api.example.com", 13, 10
                    byte "User-Agent: RubyOS/1.0", 13, 10
                    byte "Connection: close", 13, 10
                    byte "Accept: */*", 13, 10, 13, 10
exp_get_req_end:
assert (exp_get_req_end - exp_get_req) == EXP_GET_REQ_LEN

exp_post_req:       byte "POST /test HTTP/1.1", 13, 10
                    byte "Host: 93.184.216.34:8080", 13, 10
                    byte "User-Agent: RubyOS/1.0", 13, 10
                    byte "Connection: close", 13, 10
                    byte "Content-Length: 13", 13, 10
                    byte "Content-Type: text/plain", 13, 10, 13, 10
exp_post_req_end:
assert (exp_post_req_end - exp_post_req) == EXP_POST_REQ_LEN

resp_cl:            byte "HTTP/1.1 200 OK", 13, 10
                    byte "Content-Type: text/plain", 13, 10
                    byte "Content-Length: 11", 13, 10
                    byte 13, 10
                    byte "hello world"
resp_cl_end:
assert (resp_cl_end - resp_cl) == RESP_CL_LEN
exp_body_cl:        byte "hello world"

resp_chunked:       byte "HTTP/1.1 200 OK", 13, 10
                    byte "Transfer-Encoding: chunked", 13, 10
                    byte 13, 10
                    byte "4", 13, 10, "Wiki", 13, 10
                    byte "5", 13, 10, "pedia", 13, 10
                    byte "E", 13, 10, " in", 13, 10, 13, 10, "chunks.", 13, 10
                    byte "0", 13, 10, 13, 10
resp_chunked_end:
assert (resp_chunked_end - resp_chunked) == RESP_CHUNKED_LEN
exp_body_chunked:   byte "Wikipedia in", 13, 10, 13, 10, "chunks."
exp_body_ch_end:
assert (exp_body_ch_end - exp_body_chunked) == EXP_BODY_CH_LEN

resp_eof:           byte "HTTP/1.0 200 OK", 13, 10
                    byte "Connection: close", 13, 10
                    byte 13, 10
                    byte "eof-data"
resp_eof_end:
assert (resp_eof_end - resp_eof) == RESP_EOF_LEN
exp_body_eof:       byte "eof-data"

resp_redir_ok:      byte "HTTP/1.1 302 Found", 13, 10
                    byte "Location: https://example.com/new", 13, 10
                    byte "Content-Length: 0", 13, 10, 13, 10
resp_redir_ok_end:
assert (resp_redir_ok_end - resp_redir_ok) == RESP_REDIR_OK_LEN
exp_loc_ok:         byte "https://example.com/new"

resp_redir_down:    byte "HTTP/1.1 301 Moved", 13, 10
                    byte "Location: http://evil.example.com/pwn", 13, 10
                    byte "Content-Length: 0", 13, 10, 13, 10
resp_redir_dn_end:
assert (resp_redir_dn_end - resp_redir_down) == RESP_REDIR_DN_LEN

resp_cl_big:        byte "HTTP/1.1 200 OK", 13, 10
                    byte "Content-Length: 100", 13, 10, 13, 10
                    byte "0123456789"
resp_cl_big_end:
assert (resp_cl_big_end - resp_cl_big) == RESP_CL_BIG_LEN

resp_ch_big:        byte "HTTP/1.1 200 OK", 13, 10
                    byte "Transfer-Encoding: chunked", 13, 10, 13, 10
                    byte "A", 13, 10, "0123456789", 13, 10
                    byte "0", 13, 10, 13, 10
resp_ch_big_end:
assert (resp_ch_big_end - resp_ch_big) == RESP_CH_BIG_LEN

msg_pass:
    byte "[HTTP HOST TEST] ALL 20 CHECKS PASSED (URL, SSRF, REQ_FMT, CL, CHUNKED_1B, EOF, REDIR, DOWNGRADE, LIMIT)\n"
msg_pass_end:
assert (msg_pass_end - msg_pass) == MSG_PASS_LEN

msg_fail:
    byte "[HTTP HOST TEST] FAIL at step: "
msg_fail_end:
assert (msg_fail_end - msg_fail) == MSG_FAIL_LEN

emit core.rodata

text_end:
if_abi darwin_a64
    align 0x4000
else
    align 0x1000
end
file_end:
bss_base:
