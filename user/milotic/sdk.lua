-- user/milotic/sdk.lua — Ruby / Emerald Kahlua App SDK Extensions (embedded RO in milotic.exe)
-- Loaded immediately after user/lib/milotic/kahlua/sdk_ui.lua (which defines portable ui, window,
-- base app.toast/every/close, and fallback clipboard). Plain KTable objects, zero setmetatable.

local _clip_providers = nil
local _drag_providers = nil
local _clip_local_id = 0
local _drag_local_id = 0
local _clip_offer = { id = 0, is_local = false, types = {}, type_set = {} }
local _pending_xfers = {}
local _next_req_tag = 1
local _pending_http = {}
local _next_http_id = 1
local _HTTP_METHODS = { GET = 0, POST = 1, PUT = 2, DELETE = 3, HEAD = 4 }

local function _parse_mime_csv(csv)
    local list = {}
    local set = {}
    if type(csv) ~= "string" or #csv == 0 then
        return list, set
    end
    local pos = 1
    local len = #csv
    local n = 0
    while pos <= len do
        local comma = string.find(csv, ",", pos, true)
        local part
        if comma then
            part = string.sub(csv, pos, comma - 1)
            pos = comma + 1
        else
            part = string.sub(csv, pos, len)
            pos = len + 1
        end
        if #part > 0 then
            n = n + 1
            list[n] = part
            set[part] = true
        end
    end
    return list, set
end

local function _providers_to_csv(providers)
    if type(providers) ~= "table" then return "" end
    local list = {}
    local n = 0
    for k, _ in pairs(providers) do
        if type(k) == "string" and #k > 0 and n < 8 then
            n = n + 1
            list[n] = k
        end
    end
    if n == 0 then return "" end
    return table.concat(list, ",")
end

local function _eval_provider(prov, mime)
    if type(prov) == "function" then
        local ok, val = pcall(prov, mime)
        if not ok then return nil end
        return val
    end
    return prov
end

-- ---- Ruby / Emerald Application Extensions (extends portable `app` from sdk_ui.lua) ----

app = app or {}
app.open = function(self, bundle, arg) return ui_launch_app(bundle, arg) end
app.launch_arg = function(self) return ui_launch_args() end
app.info = function(self) return ui_sys_info() end
app.notify = function(self, t, b, icon) return ui_notify(t, b, icon) end
app.set_keymap = function(self, id) ui_set_keymap(id); return self end
app.keymap = function(self) return ui_get_keymap() end
app.lock = function(self) return ui_lock_session() end

local function _split_pipe(s)
    local out = {}
    local n = 0
    local pos = 1
    local len = #s
    while true do
        local sep = string.find(s, "|", pos, true)
        n = n + 1
        if sep then
            out[n] = string.sub(s, pos, sep - 1)
            pos = sep + 1
        else
            out[n] = string.sub(s, pos, len)
            break
        end
    end
    return out
end

local function _bad_user_arg(s)
    if type(s) ~= "string" then return false end
    return string.find(s, "|", 1, true) ~= nil or string.find(s, "\n", 1, true) ~= nil or string.find(s, "\r", 1, true) ~= nil
end

function ui_user_info()
    local st, rep = __user_op(0, "")
    if st ~= 0 or type(rep) ~= "string" or #rep == 0 then return nil end
    local f = _split_pipe(rep)
    return {
        name = f[1] or "",
        display_name = f[2] or "",
        role = f[3] or "standard",
        has_password = (f[4] == "1"),
        auto_login = (f[5] == "1"),
    }
end

function ui_user_list()
    local out = {}
    local st, rep = __user_op(3, "")
    if st ~= 0 or type(rep) ~= "string" or #rep == 0 then return out end
    local n = 0
    local pos = 1
    local len = #rep
    while pos <= len do
        local nl = string.find(rep, "\n", pos, true)
        local line
        if nl then
            line = string.sub(rep, pos, nl - 1)
            pos = nl + 1
        else
            line = string.sub(rep, pos, len)
            pos = len + 1
        end
        if #line > 0 then
            local f = _split_pipe(line)
            n = n + 1
            out[n] = {
                name = f[1] or "",
                display_name = f[2] or "",
                role = f[3] or "standard",
                has_password = (f[4] == "1"),
            }
        end
    end
    return out
end

function ui_user_passwd(old_pw, new_pw)
    local o = tostring(old_pw or "")
    local n = tostring(new_pw or "")
    if _bad_user_arg(o) or _bad_user_arg(n) or (#o + #n + 1 > 243) then
        return false, "invalid"
    end
    local st, rep = __user_op(1, o .. "|" .. n)
    if st == 0 then return true, nil end
    if st < 0 then return false, "timeout" end
    return false, (type(rep) == "string" and #rep > 0) and rep or "denied"
end

function ui_user_create(name, display, role, pw)
    local u = tostring(name or "")
    local d = tostring(display or "")
    local r = tostring(role or "standard")
    local p = tostring(pw or "")
    if _bad_user_arg(u) or _bad_user_arg(d) or _bad_user_arg(r) or _bad_user_arg(p) or (#u + #d + #r + #p + 3 > 243) then
        return false, "invalid"
    end
    local st, rep = __user_op(2, u .. "|" .. d .. "|" .. r .. "|" .. p)
    if st == 0 then return true, nil end
    if st < 0 then return false, "timeout" end
    return false, (type(rep) == "string" and #rep > 0) and rep or "denied"
end

users = {
    info = function(self) return ui_user_info() end,
    list = function(self) return ui_user_list() end,
    set_password = function(self, old_pw, new_pw) return ui_user_passwd(old_pw, new_pw) end,
    create = function(self, name, display, role, pw) return ui_user_create(name, display, role, pw) end,
}

fs = {
    list = function(self, p) return ui_list_dir(p) end,
    read = function(self, p) return fs_read(p) end,
    write = function(self, p, d) return fs_write(p, d) end,
    stat = function(self, p) return fs_stat(p) end,
    mkdir = function(self, p) return fs_mkdir(p) end,
    copy = function(self, a, b) return fs_copy(a, b) end,
    rename = function(self, a, b) return fs_rename(a, b) end,
    delete = function(self, p) return fs_delete(p) end,
    volume = function(self) return fs_volume_info() end,
}

-- ---- Zero-Copy Reader & Typed DataOffer Objects ----

local function _r_size(self) return self._size end
local function _r_read(self, off, len) return __reader_read(self.id, off or 0, len or 3840) end
local function _r_load_media(self, node_id) return __reader_load_media(self.id, node_id) end
local function _r_close(self) return __reader_close(self.id) end

local function _new_reader(rid, kind, size_bytes)
    return {
        id = rid,
        kind = kind,
        _size = size_bytes or 0,
        size = _r_size,
        read = _r_read,
        load_media = _r_load_media,
        close = _r_close,
    }
end

local function _offer_types(self) return self._types end
local function _offer_has(self, mime) return self._type_set[mime] == true end
local function _offer_get(self, mime, cb)
    if type(cb) ~= "function" then return false end
    if self._legacy_map then
        cb(self._legacy_map[mime])
        return true
    end
    if self.is_local and _drag_providers and _drag_providers[mime] ~= nil then
        cb(_eval_provider(_drag_providers[mime], mime))
        return true
    end
    if not self.id or self.id == 0 then
        cb(nil, "no_offer")
        return false
    end
    local tag = _next_req_tag
    _next_req_tag = tag + 1
    _pending_xfers[tag] = cb
    if not __data_request(self.id, mime, tag) then
        _pending_xfers[tag] = nil
        cb(nil, "busy")
        return false
    end
    return true
end

-- ---- Clipboard & Drag Facades ----

clipboard = {
    offer = function(self, providers)
        local csv = _providers_to_csv(providers)
        if #csv == 0 then return false end
        _clip_providers = providers
        local list, set = _parse_mime_csv(csv)
        _clip_offer = { id = 0, is_local = true, types = list, type_set = set }
        return __data_offer(1, csv, "", "")
    end,
    set = function(self, text)
        local s = tostring(text or "")
        ui_clipboard_copy(s)
        return self:offer({ ["text/plain"] = s })
    end,
    types = function(self) return _clip_offer.types end,
    has = function(self, mime) return _clip_offer.type_set[mime] == true end,
    get = function(self, mime_or_cb, cb)
        local mime = mime_or_cb
        if type(mime_or_cb) == "function" then
            cb = mime_or_cb
            mime = "text/plain"
        end
        if type(cb) ~= "function" then return false end
        if _clip_offer.is_local and _clip_providers and _clip_providers[mime] ~= nil then
            cb(_eval_provider(_clip_providers[mime], mime))
            return true
        end
        if _clip_offer.id == 0 then
            cb(nil, "empty")
            return false
        end
        local tag = _next_req_tag
        _next_req_tag = tag + 1
        _pending_xfers[tag] = cb
        if not __data_request(_clip_offer.id, mime, tag) then
            _pending_xfers[tag] = nil
            cb(nil, "busy")
            return false
        end
        return true
    end,
}

drag = {
    start = function(self, providers, opts)
        local csv = _providers_to_csv(providers)
        if #csv == 0 then return false end
        _drag_providers = providers
        local icon = (type(opts) == "table" and opts.icon) or ""
        local label = (type(opts) == "table" and opts.label) or ""
        local count = (type(opts) == "table" and type(opts.count) == "number" and opts.count) or 0
        return __data_offer(2, csv, icon, label, count)
    end,
    file = function(self, path, opts)
        return self:start({
            ["ruby/storage-file"] = { file = path },
            ["ruby/file-path"] = path,
            ["text/plain"] = path,
        }, opts)
    end,
    path = function(self, kind, path, count)
        return __drag_legacy(kind, path, count)
    end,
}

-- ---- Internal Runner Hooks ----

function __sdk_on_clip_offer(offer_id, mime_csv, is_local)
    local list, set = _parse_mime_csv(mime_csv)
    _clip_offer = { id = offer_id, is_local = is_local == true, types = list, type_set = set }
    if is_local then _clip_local_id = offer_id end
end

function __sdk_on_drop_offer(offer_id, mime_csv, x_pt, y_pt, is_local)
    local list, set = _parse_mime_csv(mime_csv)
    if is_local then _drag_local_id = offer_id end
    if type(on_drop) ~= "function" then return end
    local offer = {
        id = offer_id,
        x = x_pt,
        y = y_pt,
        is_local = is_local == true,
        _types = list,
        _type_set = set,
        types = _offer_types,
        has = _offer_has,
        get = _offer_get,
    }
    on_drop(offer, x_pt, y_pt)
end

function __sdk_on_legacy_drop(kind, payload, x_pt, y_pt)
    if type(on_drop) ~= "function" then return end
    local list = {}
    local set = {}
    local lmap = {}
    if kind == 1 then
        list[1] = "ruby/app-bundle"; set["ruby/app-bundle"] = true; lmap["ruby/app-bundle"] = payload
        list[2] = "text/plain";      set["text/plain"] = true;      lmap["text/plain"] = payload
    elseif kind == 2 then
        list[1] = "ruby/file-path";  set["ruby/file-path"] = true;  lmap["ruby/file-path"] = payload
        list[2] = "text/plain";      set["text/plain"] = true;      lmap["text/plain"] = payload
    else
        list[1] = "text/plain";      set["text/plain"] = true;      lmap["text/plain"] = payload
    end
    local offer = {
        id = 0,
        x = x_pt,
        y = y_pt,
        is_local = false,
        _types = list,
        _type_set = set,
        _legacy_map = lmap,
        types = _offer_types,
        has = _offer_has,
        get = _offer_get,
    }
    on_drop(offer, x_pt, y_pt)
end

function __sdk_fulfill_offer(offer_id, mime)
    local prov = nil
    if offer_id == _clip_local_id and _clip_providers then
        prov = _clip_providers[mime]
    elseif offer_id == _drag_local_id and _drag_providers then
        prov = _drag_providers[mime]
    end
    if prov == nil and _drag_providers then prov = _drag_providers[mime] end
    if prov == nil and _clip_providers then prov = _clip_providers[mime] end
    if prov == nil then return end
    local val = _eval_provider(prov, mime)
    if type(val) == "table" and type(val.file) == "string" then
        __data_reply_file(val.file)
    elseif val ~= nil then
        __data_reply_inline(tostring(val))
    end
end

function __sdk_on_transfer_done(req_tag, mode, val1, val2)
    local cb = _pending_xfers[req_tag]
    _pending_xfers[req_tag] = nil
    if type(cb) ~= "function" then return end
    if mode == "inline" then
        cb(val1)
    elseif mode == "file" or mode == "vmo" then
        cb(_new_reader(val1, mode, val2))
    else
        cb(nil, val2)
    end
end

-- ---- Async HTTP/HTTPS Client Facade (`net:get`, `net:post`, `net:fetch`) ----

local function _trim_ws(s)
    local a = 1
    local b = #s
    while a <= b do
        local c = string.byte(s, a)
        if c ~= 32 and c ~= 9 and c ~= 13 and c ~= 10 then break end
        a = a + 1
    end
    while b >= a do
        local c = string.byte(s, b)
        if c ~= 32 and c ~= 9 and c ~= 13 and c ~= 10 then break end
        b = b - 1
    end
    if a > b then return "" end
    return string.sub(s, a, b)
end

local function _parse_http_headers(raw)
    local tbl = {}
    if type(raw) ~= "string" or #raw == 0 then return tbl end
    local pos = 1
    local len = #raw
    while pos <= len do
        local nl = string.find(raw, "\n", pos, true)
        local line
        if nl then
            line = string.sub(raw, pos, nl - 1)
            pos = nl + 1
        else
            line = string.sub(raw, pos, len)
            pos = len + 1
        end
        local colon = string.find(line, ":", 1, true)
        if colon and colon > 1 then
            local k = string.lower(_trim_ws(string.sub(line, 1, colon - 1)))
            local v = _trim_ws(string.sub(line, colon + 1))
            if #k > 0 then
                tbl[k] = v
            end
        end
    end
    return tbl
end

local function _format_http_headers(hdrs)
    if type(hdrs) == "string" then return hdrs end
    if type(hdrs) ~= "table" then return "" end
    local lines = {}
    local n = 0
    for k, v in pairs(hdrs) do
        if type(k) == "string" and #k > 0 and v ~= nil then
            n = n + 1
            lines[n] = k .. ": " .. tostring(v) .. "\r\n"
        end
    end
    if n == 0 then return "" end
    return table.concat(lines)
end

function _sdk_on_http_response(req_id, err_code, http_status, headers_str, body_str)
    local cb = _pending_http[req_id]
    _pending_http[req_id] = nil
    if type(cb) ~= "function" then return end
    local e = err_code or 0
    local st = http_status or 0
    cb({
        ok = (e == 0 and st >= 200 and st < 400),
        status = st,
        err = e,
        headers = _parse_http_headers(headers_str),
        body = body_str or "",
    })
end

function _sdk_on_http_raw(hdr_bytes, headers_str, body_str)
    if type(hdr_bytes) ~= "string" or #hdr_bytes < 16 then return end
    local s0, s1 = string.byte(hdr_bytes, 7, 8)
    local r0, r1, r2, r3 = string.byte(hdr_bytes, 9, 12)
    local e0, e1, e2, e3 = string.byte(hdr_bytes, 13, 16)
    local status = s0 + s1 * 256
    local req_id = r0 + r1 * 256 + r2 * 65536 + r3 * 16777216
    local err_u = e0 + e1 * 256 + e2 * 65536 + e3 * 16777216
    local err_c = (err_u >= 2147483648) and (err_u - 4294967296) or err_u
    _sdk_on_http_response(req_id, err_c, status, headers_str, body_str)
end

net = {
    fetch = function(self, opts, callback)
        if type(opts) == "string" then
            opts = { url = opts, method = "GET" }
        end
        if type(opts) ~= "table" or type(opts.url) ~= "string" or #opts.url == 0 then
            if type(callback) == "function" then
                callback({ ok = false, status = 0, err = -1, headers = {}, body = "" })
            end
            return false, -1
        end
        local mname = string.upper(tostring(opts.method or "GET"))
        local mcode = _HTTP_METHODS[mname]
        if mcode == nil then
            if type(callback) == "function" then
                callback({ ok = false, status = 0, err = -1, headers = {}, body = "" })
            end
            return false, -1
        end
        local hdrs_str = _format_http_headers(opts.headers)
        local body_str = (opts.body ~= nil) and tostring(opts.body) or ""
        local max_bytes = opts.max_bytes or 262144
        local req_id = _next_http_id
        _next_http_id = req_id + 1
        if type(callback) == "function" then
            _pending_http[req_id] = callback
        end
        local rc = ui_net_fetch(req_id, mcode, opts.url, hdrs_str, body_str, max_bytes)
        if rc ~= 0 then
            _pending_http[req_id] = nil
            if type(callback) == "function" then
                callback({ ok = false, status = 0, err = rc, headers = {}, body = "" })
            end
            return false, rc
        end
        return true, req_id
    end,
    get = function(self, url, callback)
        return self:fetch({ url = url, method = "GET" }, callback)
    end,
    post = function(self, url, body, headers_or_cb, cb)
        local hdrs = headers_or_cb
        if type(headers_or_cb) == "function" then
            cb = headers_or_cb
            hdrs = nil
        end
        return self:fetch({ url = url, method = "POST", headers = hdrs, body = body or "" }, cb)
    end,
}

-- ---- Multi-Core Isolated-VM Workers Facade (`workers:cores`, `workers:run`, `workers:map`, `workers:all`) ----

local _pending_workers = {}
local _next_worker_id = 1
local _worker_q = {}
local _worker_q_head = 1
local _worker_q_tail = 0
local _worker_inflight = 0

local function _enc_val(v, out, depth, seen)
    local t = type(v)
    if v == nil then
        out[#out + 1] = "\0"
    elseif t == "boolean" then
        out[#out + 1] = v and "\2" or "\1"
    elseif t == "number" then
        if math.type(v) == "integer" then
            out[#out + 1] = string.pack("<Bi8", 3, v)
        else
            out[#out + 1] = string.pack("<Bd", 4, v)
        end
    elseif t == "string" then
        out[#out + 1] = string.pack("<Bs4", 5, v)
    elseif t == "table" then
        if depth > 32 then error("workers: table nesting exceeds 32") end
        if seen[v] then error("workers: cyclic table cannot be transferred") end
        seen[v] = true
        out[#out + 1] = "\6"
        for k, val in pairs(v) do
            _enc_val(k, out, depth + 1, seen)
            _enc_val(val, out, depth + 1, seen)
        end
        seen[v] = nil
        out[#out + 1] = "\7"
    else
        error("workers: unsupported value type: " .. t)
    end
end

local function _worker_pack(v)
    local out = {}
    _enc_val(v, out, 0, {})
    return table.concat(out)
end

local function _dec_val(s, pos, depth)
    if depth > 32 then error("workers: decoded table nesting exceeds 32") end
    if pos > #s then return nil, pos end
    local tag = string.byte(s, pos)
    pos = pos + 1
    if tag == 0 then return nil, pos
    elseif tag == 1 then return false, pos
    elseif tag == 2 then return true, pos
    elseif tag == 3 then return string.unpack("<i8", s, pos)
    elseif tag == 4 then return string.unpack("<d", s, pos)
    elseif tag == 5 then return string.unpack("<s4", s, pos)
    elseif tag == 6 then
        local tbl = {}
        while pos <= #s do
            if string.byte(s, pos) == 7 then
                return tbl, pos + 1
            end
            local k, v
            k, pos = _dec_val(s, pos, depth + 1)
            v, pos = _dec_val(s, pos, depth + 1)
            if k ~= nil then tbl[k] = v end
        end
        error("workers: truncated table")
    else
        error("workers: invalid wire tag")
    end
end

local function _worker_unpack(s)
    if type(s) ~= "string" or #s == 0 then return nil end
    local val = _dec_val(s, 1, 0)
    return val
end

local function _workers_pump()
    while _worker_q_head <= _worker_q_tail do
        local item = _worker_q[_worker_q_head]
        if ui_worker_submit(item.id, item.code, item.arg, item.fuel) then
            _worker_q[_worker_q_head] = nil
            _worker_q_head = _worker_q_head + 1
            _worker_inflight = _worker_inflight + 1
            if _worker_q_head > _worker_q_tail then
                _worker_q_head = 1
                _worker_q_tail = 0
            end
        else
            break
        end
    end
end

function _sdk_on_worker_done()
    local job_id = _wrk_id
    local ok = _wrk_ok
    local raw = _wrk_res
    _wrk_id = nil
    _wrk_ok = nil
    _wrk_res = nil

    if _worker_inflight > 0 then
        _worker_inflight = _worker_inflight - 1
    end
    _workers_pump()

    local cb = _pending_workers[job_id]
    _pending_workers[job_id] = nil
    if type(cb) ~= "function" then return end

    if ok == 1 then
        local dec_ok, val = pcall(_worker_unpack, raw)
        if dec_ok then
            cb(val, nil)
        else
            cb(nil, tostring(val))
        end
    else
        cb(nil, (type(raw) == "string" and #raw > 0) and raw or "worker failed")
    end
end

local function _workers_run(code, arg, on_done, opts)
    if type(arg) == "function" then
        opts = on_done
        on_done = arg
        arg = nil
    end
    if type(code) ~= "string" then
        error("workers: expected Lua source string [[ ... ]]")
    end
    if #code == 0 or #code > 16384 then
        local msg = (#code == 0) and "workers: empty code string" or "workers: code exceeds 16 KiB limit"
        if type(on_done) == "function" then on_done(nil, msg) end
        return false, msg
    end
    local pack_ok, packed = pcall(_worker_pack, arg)
    if not pack_ok then
        local msg = tostring(packed)
        if type(on_done) == "function" then on_done(nil, msg) end
        return false, msg
    end
    if #packed > 65536 then
        local msg = "workers: argument exceeds 64 KiB limit"
        if type(on_done) == "function" then on_done(nil, msg) end
        return false, msg
    end

    local fuel = (type(opts) == "table" and opts.fuel) or 0
    local job_id = _next_worker_id
    _next_worker_id = job_id + 1
    if type(on_done) == "function" then
        _pending_workers[job_id] = on_done
    end

    if _worker_q_head > _worker_q_tail and ui_worker_submit(job_id, code, packed, fuel) then
        _worker_inflight = _worker_inflight + 1
        return true, job_id
    end
    if _worker_inflight == 0 and _worker_q_head > _worker_q_tail then
        _pending_workers[job_id] = nil
        if type(on_done) == "function" then on_done(nil, "workers: pool unavailable") end
        return false, "workers: pool unavailable"
    end

    _worker_q_tail = _worker_q_tail + 1
    _worker_q[_worker_q_tail] = { id = job_id, code = code, arg = packed, fuel = fuel }
    return true, job_id
end

local function _workers_map(items, code, on_done, opts)
    if type(items) ~= "table" then
        error("workers: expected items table")
    end
    if type(code) ~= "string" then
        error("workers: expected Lua source string [[ ... ]]")
    end
    local total = #items
    if total == 0 then
        if type(on_done) == "function" then on_done({}, nil) end
        return true
    end
    local results = {}
    local remaining = total
    local failed = false
    for i = 1, total do
        local idx = i
        _workers_run(code, items[idx], function(res, err)
            if failed then return end
            if err ~= nil then
                failed = true
                if type(on_done) == "function" then on_done(nil, err) end
                return
            end
            results[idx] = res
            remaining = remaining - 1
            if remaining == 0 and type(on_done) == "function" then
                on_done(results, nil)
            end
        end, opts)
    end
    return true
end

local function _workers_all(tasks, on_done, opts)
    if type(tasks) ~= "table" then
        error("workers: expected tasks table")
    end
    local total = #tasks
    if total == 0 then
        if type(on_done) == "function" then on_done({}, nil) end
        return true
    end
    for i = 1, total do
        local t = tasks[i]
        local c = (type(t) == "table") and (t.code or t[1]) or nil
        if type(c) ~= "string" then
            error("workers: expected Lua source string [[ ... ]]")
        end
    end
    local results = {}
    local remaining = total
    local failed = false
    for i = 1, total do
        local idx = i
        local t = tasks[idx]
        local tcode = t.code or t[1]
        local targ = t.arg
        if targ == nil then targ = t[2] end
        local topts = t.opts or opts
        _workers_run(tcode, targ, function(res, err)
            if failed then return end
            if err ~= nil then
                failed = true
                if type(on_done) == "function" then on_done(nil, err) end
                return
            end
            results[idx] = res
            remaining = remaining - 1
            if remaining == 0 and type(on_done) == "function" then
                on_done(results, nil)
            end
        end, topts)
    end
    return true
end

workers = {
    cores = function()
        return ui_worker_cores()
    end,
    run = function(a1, a2, a3, a4, a5)
        if a1 == workers then
            return _workers_run(a2, a3, a4, a5)
        end
        return _workers_run(a1, a2, a3, a4)
    end,
    map = function(a1, a2, a3, a4, a5)
        if a1 == workers then
            return _workers_map(a2, a3, a4, a5)
        end
        return _workers_map(a1, a2, a3, a4)
    end,
    all = function(a1, a2, a3, a4)
        if a1 == workers then
            return _workers_all(a2, a3, a4)
        end
        return _workers_all(a1, a2, a3)
    end,
}

-- ============================================================================
-- Multi-Window Process API (`app:new_window`, `w:get`, `app:windows`, `app:quit`)
-- ============================================================================

local _win_handles = {}
local _win_close_cbs = {}

local function _with_win(win_id, fn, a1, a2, a3, a4, a5)
    local prev = __win_select(win_id)
    if not prev then return nil end
    local ok, r = pcall(fn, a1, a2, a3, a4, a5)
    __win_select(prev)
    if not ok then error(r, 0) end
    return r
end

local function _ww_text(self, s) _with_win(self.win_id, ui_set_text, self.id, s); return self end
local function _ww_value(self, v) _with_win(self.win_id, ui_set_value, self.id, v); return self end
local function _ww_checked(self, b) _with_win(self.win_id, ui_set_checked, self.id, b); return self end
local function _ww_disabled(self, b) _with_win(self.win_id, ui_set_disabled, self.id, b); return self end
local function _ww_icon(self, n) _with_win(self.win_id, ui_set_icon, self.id, n); return self end
local function _ww_tooltip(self, s, o) _with_win(self.win_id, ui_set_tooltip, self.id, s, o); return self end
local function _ww_add_class(self, c) _with_win(self.win_id, ui_add_class, self.id, c); return self end
local function _ww_remove_class(self, c) _with_win(self.win_id, ui_remove_class, self.id, c); return self end
local function _ww_set_class(self, c, b) _with_win(self.win_id, ui_set_class, self.id, c, b); return self end
local function _ww_clear(self) _with_win(self.win_id, ui_clear, self.id); return self end
local function _ww_add(self, spec) return _with_win(self.win_id, ui_add, self.id, spec) end
local function _ww_focus(self) _with_win(self.win_id, ui_focus, self.id); return self end
local function _ww_scroll_to(self, y, x) _with_win(self.win_id, ui_scroll_to, self.id, y, x); return self end
local function _ww_graph(self, spec) _with_win(self.win_id, ui_set_graph, self.id, spec); return self end
local function _ww_load(self, path)
    if ui_load_media then return _with_win(self.win_id, ui_load_media, self.id, path) end
    return false
end
local function _ww_active(self, id) _with_win(self.win_id, ui_set_active, self.id, id); return self end

local function _win_get(self, id)
    local p = self._widgets[id]
    if p then return p end
    p = {
        win_id = self.win_id,
        id = id,
        text = _ww_text,
        value = _ww_value,
        checked = _ww_checked,
        disabled = _ww_disabled,
        icon = _ww_icon,
        tooltip = _ww_tooltip,
        add_class = _ww_add_class,
        remove_class = _ww_remove_class,
        set_class = _ww_set_class,
        clear = _ww_clear,
        add = _ww_add,
        focus = _ww_focus,
        scroll_to = _ww_scroll_to,
        graph = _ww_graph,
        load = _ww_load,
        active = _ww_active,
    }
    self._widgets[id] = p
    return p
end

local function _win_set_title(self, title)
    _with_win(self.win_id, ui_set_text, self._root_id or "window", title)
    return self
end
local function _win_set_size(self, w_pt, h_pt)
    _with_win(self.win_id, ui_set_window_size, w_pt, h_pt)
    return self
end
local function _win_minimize(self) __win_state(self.win_id, 1); return self end
local function _win_maximize(self) __win_state(self.win_id, 2); return self end
local function _win_restore(self) __win_state(self.win_id, 3); return self end
local function _win_toggle_max(self) __win_state(self.win_id, 4); return self end
local function _win_close(self) return __win_close(self.win_id) end
local function _win_is_open(self)
    local ids = __win_list()
    if type(ids) ~= "table" then return false end
    for i = 1, #ids do
        if ids[i] == self.win_id then return true end
    end
    return false
end
local function _win_dialog(self, spec) return _with_win(self.win_id, ui_show_dialog, spec) end
local function _win_menu(self, a1, a2, a3, a4) return _with_win(self.win_id, ui_show_menu, a1, a2, a3, a4) end
local function _win_popover(self, id, opts)
    if id == nil then return _with_win(self.win_id, ui_hide_popover) end
    return _with_win(self.win_id, ui_show_popover, id, opts)
end
local function _win_toast(self, msg, opts)
    if type(opts) == "number" then opts = { duration_ms = opts } end
    return _with_win(self.win_id, ui_show_toast, msg, opts)
end
local _picker_cb = nil
function __sdk_picker_cb(path)
    local fn = _picker_cb
    _picker_cb = nil
    if type(fn) == "function" then
        fn(path)
    end
end

local function _run_file_picker(mode, opts, cb, win_id)
    local dir = "/Home"
    local default_name = ""
    local title = ""
    local handler = cb
    if type(opts) == "function" then
        handler = opts
    elseif type(opts) == "string" then
        if mode == "save" and string.sub(opts, 1, 1) ~= "/" then
            default_name = opts
        else
            dir = opts
        end
    elseif type(opts) == "table" then
        if type(opts.dir) == "string" and #opts.dir > 0 then dir = opts.dir end
        if type(opts.default_name) == "string" then
            default_name = opts.default_name
        elseif type(opts.name) == "string" then
            default_name = opts.name
        end
        if type(opts.title) == "string" then title = opts.title end
        if handler == nil then
            handler = opts.on_select or opts.on_result or opts.callback or opts.cb
        end
    end
    local prev_cb = _picker_cb
    local set_cb = false
    local cb_name = ""
    if type(handler) == "function" then
        _picker_cb = handler
        set_cb = true
        cb_name = "__sdk_picker_cb"
    elseif type(handler) == "string" then
        cb_name = handler
    end
    local opened
    if win_id then
        opened = _with_win(win_id, ui_show_file_chooser, mode, dir, default_name, cb_name, title)
    else
        opened = ui_show_file_chooser(mode, dir, default_name, cb_name, title)
    end
    if set_cb and opened == false then
        _picker_cb = prev_cb
    end
    return opened
end

local function _win_pick_file(self, opts, cb) return _run_file_picker("open", opts, cb, self.win_id) end
local function _win_pick_folder(self, opts, cb) return _run_file_picker("folder", opts, cb, self.win_id) end
local function _win_save_file(self, opts, cb) return _run_file_picker("save", opts, cb, self.win_id) end

local function _win_set_menu(self, raw_menus)
    return __win_set_menu(raw_menus, self.win_id)
end

local function _wrap_win(win_id)
    if not win_id or win_id == 0 then return nil end
    local h = _win_handles[win_id]
    if h then return h end
    h = {
        win_id = win_id,
        id = win_id,
        _widgets = {},
        get = _win_get,
        set_title = _win_set_title,
        set_size = _win_set_size,
        minimize = _win_minimize,
        maximize = _win_maximize,
        restore = _win_restore,
        toggle_maximize = _win_toggle_max,
        close = _win_close,
        is_open = _win_is_open,
        dialog = _win_dialog,
        menu = _win_menu,
        popover = _win_popover,
        toast = _win_toast,
        pick_file = _win_pick_file,
        pick_folder = _win_pick_folder,
        save_file = _win_save_file,
        set_menu = _win_set_menu,
    }
    _win_handles[win_id] = h
    return h
end

function __sdk_on_win_closed(win_id)
    local cb = _win_close_cbs[win_id]
    _win_close_cbs[win_id] = nil
    _win_handles[win_id] = nil
    if _gmenu_prefs_win == win_id then _gmenu_prefs_win = nil end
    if _gmenu_help_win == win_id then _gmenu_help_win = nil end
    if type(cb) == "function" then
        cb(win_id)
    elseif type(cb) == "string" and _G[cb] then
        _G[cb](win_id)
    end
    -- Close auxiliary Preferences/Help windows if no user document windows remain
    -- (e.g., when main window 1 closes) so auxiliary windows never strand a process.
    if _gmenu_prefs_win ~= nil or _gmenu_help_win ~= nil then
        local ids = __win_list()
        if type(ids) == "table" and #ids > 0 then
            local has_user_win = false
            for i = 1, #ids do
                local id = ids[i]
                if id ~= win_id and id ~= _gmenu_prefs_win and id ~= _gmenu_help_win then
                    has_user_win = true
                    break
                end
            end
            if not has_user_win then
                local pw = _gmenu_prefs_win
                local hw = _gmenu_help_win
                _gmenu_prefs_win = nil
                _gmenu_help_win = nil
                if pw then __win_close(pw) end
                if hw then __win_close(hw) end
            end
        end
    end
end

app.new_window = function(self, opts)
    local spec = {}
    if type(opts) == "string" then
        spec.uiml = opts
    elseif type(opts) == "table" then
        spec.uiml = opts.uiml
        spec.css = opts.css
        spec.title = opts.title
        spec.width = opts.width
        spec.height = opts.height
        spec.min_width = opts.min_width
        spec.min_height = opts.min_height
        spec.resizable = opts.resizable
        spec.role = opts.role
        if type(opts.parent) == "table" then
            spec.parent = opts.parent.win_id
        elseif type(opts.parent) == "number" then
            spec.parent = opts.parent
        end
    end
    if not spec.uiml or spec.uiml == "" then
        spec.uiml = __win_bundle_view()
    end
    if not spec.uiml or spec.uiml == "" then
        return nil
    end
    local wid = __win_open(spec)
    if not wid then return nil end
    if type(opts) == "table" and opts.on_close then
        _win_close_cbs[wid] = opts.on_close
    end
    return _wrap_win(wid)
end

app.windows = function(self)
    local ids = __win_list()
    local out = {}
    if type(ids) == "table" then
        for i = 1, #ids do
            out[#out + 1] = _wrap_win(ids[i])
        end
    end
    return out
end

app.active_window = function(self)
    return _wrap_win(__win_active())
end

app.window = function(self, win_id)
    return _wrap_win(win_id)
end

app.quit = function(self)
    return __app_quit()
end

app.pick_file = function(self, opts, cb)
    return _run_file_picker("open", opts, cb, nil)
end

app.pick_folder = function(self, opts, cb)
    return _run_file_picker("folder", opts, cb, nil)
end

app.save_file = function(self, opts, cb)
    return _run_file_picker("save", opts, cb, nil)
end

-- ============================================================================
-- macOS-Style Global Menu Bar API (`app:menu`, `app:menu_set`) & Standard Features
-- ============================================================================

local _gmenu_configured = false
local _gmenu_spec = nil
local _gmenu_sections = nil
local _gmenu_by_key = {}
local _gmenu_by_id = {}
local _gmenu_sec_by_id = {}
local _gmenu_next_custom_id = 1000
_gmenu_prefs_win = nil
_gmenu_help_win = nil
local _gmenu_prefs_items = {}

local function _xml_esc(s)
    if type(s) ~= "string" then return "" end
    local out = {}
    for i = 1, #s do
        local c = string.sub(s, i, i)
        if c == "&" then out[#out + 1] = "&amp;"
        elseif c == "<" then out[#out + 1] = "&lt;"
        elseif c == ">" then out[#out + 1] = "&gt;"
        elseif c == '"' then out[#out + 1] = "&quot;"
        elseif c == "'" then out[#out + 1] = "&apos;"
        else out[#out + 1] = c end
    end
    return table.concat(out)
end

function __sdk_prefs_toggle(checked, node_id)
    local it = _gmenu_prefs_items[node_id]
    if not it then return end
    it.value = checked
    if type(it.on_change) == "function" then it.on_change(checked, it.key) end
    if _gmenu_spec and type(_gmenu_spec.preferences) == "table" and type(_gmenu_spec.preferences.on_change) == "function" then
        _gmenu_spec.preferences.on_change(it.key, checked)
    end
end

function __sdk_prefs_change(val, node_id)
    local it = _gmenu_prefs_items[node_id]
    if not it then return end
    it.value = val
    if type(it.on_change) == "function" then it.on_change(val, it.key) end
    if _gmenu_spec and type(_gmenu_spec.preferences) == "table" and type(_gmenu_spec.preferences.on_change) == "function" then
        _gmenu_spec.preferences.on_change(it.key, val)
    end
end

function __sdk_prefs_input(text, node_id)
    local it = _gmenu_prefs_items[node_id]
    if not it then return end
    it.value = text
    if type(it.on_change) == "function" then it.on_change(text, it.key) end
    if _gmenu_spec and type(_gmenu_spec.preferences) == "table" and type(_gmenu_spec.preferences.on_change) == "function" then
        _gmenu_spec.preferences.on_change(it.key, text)
    end
end

function __sdk_prefs_choice(idx, node_id)
    local it = _gmenu_prefs_items[node_id]
    if not it then return end
    local opts = type(it.options) == "table" and it.options or {}
    local opt_label = opts[idx + 1]
    it.value = idx
    if type(it.on_change) == "function" then it.on_change(idx, opt_label, it.key) end
    if _gmenu_spec and type(_gmenu_spec.preferences) == "table" and type(_gmenu_spec.preferences.on_change) == "function" then
        _gmenu_spec.preferences.on_change(it.key, idx, opt_label)
    end
end

local function _open_builtin_about()
    local info = __app_info() or {}
    local aname = (info.name and info.name ~= "") and info.name or "Application"
    local sum = (info.summary and info.summary ~= "") and info.summary or "Emerald Desktop Application"
    local aid = (info.identifier and info.identifier ~= "") and info.identifier or "ruby.app"
    local custom = _gmenu_spec and _gmenu_spec.about
    if type(custom) == "function" then
        custom()
        return
    end
    local title = (type(custom) == "table" and custom.title) or ("About " .. aname)
    local body = (type(custom) == "table" and custom.body) or (sum .. "\n\nIdentifier: " .. aid)
    ui_show_dialog({
        title = title,
        body = body,
        confirm_label = "OK",
        cancel_label = "",
    })
end

local function _open_builtin_preferences()
    local p = _gmenu_spec and _gmenu_spec.preferences
    if not p then return end
    if type(p) == "function" then
        p()
        return
    end
    if type(p) ~= "table" then return end
    if _gmenu_prefs_win then
        local existing = _wrap_win(_gmenu_prefs_win)
        if existing and existing:is_open() then
            existing:restore()
            return existing
        end
        _gmenu_prefs_win = nil
    end
    local info = __app_info() or {}
    local aname = (info.name and info.name ~= "") and info.name or "Application"
    local ptitle = p.title or (aname .. " Preferences")
    local pw = p.width or 460
    local ph = p.height or 340
    local uiml = p.uiml
    if not uiml then
        _gmenu_prefs_items = {}
        local parts = {}
        parts[#parts + 1] = '<window id="prefs_win" title="' .. _xml_esc(ptitle) .. '" width="' .. tostring(pw) .. '" height="' .. tostring(ph) .. '" min-width="340" min-height="220">'
        parts[#parts + 1] = '<header-bar />'
        parts[#parts + 1] = '<overlay><scroll-view class="prefs-scroll"><box class="col prefs-body">'
        local items = p.items or {}
        for i = 1, #items do
            local it = items[i]
            if it.type == "section" or (type(it.section) == "string" and it.section ~= "" and it.key == nil and it.type == nil) then
                local heading = _xml_esc(it.label or it.section or "")
                parts[#parts + 1] = '<label class="dim-label prefs-section">' .. heading .. '</label>'
            else
                if type(it.section) == "string" and it.section ~= "" then
                    parts[#parts + 1] = '<label class="dim-label prefs-section">' .. _xml_esc(it.section) .. '</label>'
                end
                local nid = "pref_item_" .. tostring(i)
                _gmenu_prefs_items[nid] = it
                local lbl = _xml_esc(it.label or it.key or ("Option " .. tostring(i)))
                local desc = it.description and _xml_esc(it.description) or nil
                parts[#parts + 1] = '<box class="row prefs-row"><box class="col prefs-meta"><label class="prefs-lbl">' .. lbl .. '</label>'
                if desc then
                    parts[#parts + 1] = '<label class="dim-label prefs-desc">' .. desc .. '</label>'
                end
                parts[#parts + 1] = '</box>'
                if it.type == "slider" then
                    local mn = tostring(it.min or 0)
                    local mx = tostring(it.max or 100)
                    local vl = tostring(it.value or it.min or 0)
                    parts[#parts + 1] = '<slider id="' .. nid .. '" class="prefs-slider" min="' .. mn .. '" max="' .. mx .. '" value="' .. vl .. '" on-change="__sdk_prefs_change" />'
                elseif it.type == "text" then
                    local vl = _xml_esc(tostring(it.value or ""))
                    parts[#parts + 1] = '<text-field id="' .. nid .. '" value="' .. vl .. '" on-input="__sdk_prefs_input" />'
                elseif it.type == "choice" then
                    local opts = type(it.options) == "table" and it.options or {}
                    local sel = 0
                    if type(it.value) == "number" then
                        sel = math.floor(it.value)
                        if sel < 0 then sel = 0 end
                        if #opts > 0 and sel >= #opts then sel = #opts - 1 end
                    elseif type(it.value) == "string" then
                        for oi = 1, #opts do
                            if opts[oi] == it.value then
                                sel = oi - 1
                                break
                            end
                        end
                    end
                    local esc_opts = {}
                    for oi = 1, #opts do
                        esc_opts[oi] = _xml_esc(tostring(opts[oi]))
                    end
                    parts[#parts + 1] = '<mode-buttons id="' .. nid .. '" items="' .. table.concat(esc_opts, "|") .. '" selected="' .. tostring(sel) .. '" on-change="__sdk_prefs_choice" />'
                else
                    local chk = it.value and ' checked="true"' or ''
                    parts[#parts + 1] = '<switch id="' .. nid .. '"' .. chk .. ' on-toggle="__sdk_prefs_toggle" />'
                end
                parts[#parts + 1] = '</box>'
            end
        end
        parts[#parts + 1] = '</box></scroll-view></overlay></window>'
        uiml = table.concat(parts)
    end
    local extra_css = (p.css or "") .. "\n.prefs-scroll { grow: 1; } .prefs-body { padding: 16pt; gap: 10pt; } .prefs-section { font-size: 11pt; font-weight: bold; margin: 6pt 0pt 0pt 2pt; } .prefs-row { align: center; justify: between; gap: 12pt; padding: 10pt 12pt; border: 1pt @border-subtle; border-radius: 8pt; background: @view-bg; } .prefs-meta { grow: 1; gap: 2pt; } .prefs-lbl { font-weight: bold; font-size: 13pt; } .prefs-desc { font-size: 11pt; text-overflow: wrap; } .prefs-slider { width: 120pt; }\n"
    local w = app:new_window({
        title = ptitle,
        uiml = uiml,
        css = extra_css,
        width = pw,
        height = ph,
        min_width = 340,
        min_height = 220,
    })
    if w then
        _gmenu_prefs_win = w.win_id
        if type(p.on_open) == "function" then p.on_open(w) end
    end
    return w
end

local function _open_builtin_help()
    local h = _gmenu_spec and _gmenu_spec.help
    if type(h) == "function" then
        h()
        return
    end
    if _gmenu_help_win then
        local existing = _wrap_win(_gmenu_help_win)
        if existing and existing:is_open() then
            existing:restore()
            return existing
        end
        _gmenu_help_win = nil
    end
    local info = __app_info() or {}
    local aname = (info.name and info.name ~= "") and info.name or "Application"
    local sum = (info.summary and info.summary ~= "") and info.summary or "Emerald Desktop Application"
    local htitle = (type(h) == "table" and h.title) or (aname .. " Help")
    local parts = {}
    parts[#parts + 1] = '<window id="help_win" title="' .. _xml_esc(htitle) .. '" width="480" height="380" min-width="340" min-height="240">'
    parts[#parts + 1] = '<header-bar />'
    parts[#parts + 1] = '<overlay><scroll-view class="help-scroll"><box class="col help-body">'
    parts[#parts + 1] = '<label class="help-h1">' .. _xml_esc(aname) .. '</label>'
    parts[#parts + 1] = '<label class="dim-label help-p">' .. _xml_esc(sum) .. '</label>'
    if type(h) == "table" and type(h.sections) == "table" then
        for i = 1, #h.sections do
            local sec = h.sections[i]
            if sec.heading then
                parts[#parts + 1] = '<label class="help-h2">' .. _xml_esc(sec.heading) .. '</label>'
            end
            if sec.body then
                parts[#parts + 1] = '<label class="help-p">' .. _xml_esc(sec.body) .. '</label>'
            end
        end
    end
    -- Auto-document active keyboard shortcuts from the app's live Global Menu!
    if _gmenu_sections then
        parts[#parts + 1] = '<label class="help-h2">Keyboard Shortcuts</label>'
        for si = 1, #_gmenu_sections do
            local s = _gmenu_sections[si]
            if s.visible ~= false and s.items then
                for ii = 1, #s.items do
                    local it = s.items[ii]
                    if it.visible ~= false and not it.separator and it.shortcut and it.shortcut ~= "" then
                        parts[#parts + 1] = '<box class="row help-sc-row"><label class="help-sc-lbl">' .. _xml_esc(it.label) .. '</label><label class="dim-label help-sc-key">' .. _xml_esc(it.shortcut) .. '</label></box>'
                    end
                end
            end
        end
    end
    parts[#parts + 1] = '</box></scroll-view></overlay></window>'
    local help_css = ".help-scroll { grow: 1; } .help-body { padding: 18pt; gap: 8pt; } .help-h1 { font-size: 18pt; font-weight: bold; } .help-h2 { font-size: 13pt; font-weight: bold; margin: 8pt 0pt 0pt 0pt; } .help-p { font-size: 12pt; text-overflow: wrap; } .help-sc-row { justify: between; align: center; padding: 6pt 10pt; border: 1pt @border-subtle; border-radius: 6pt; background: @view-bg; } .help-sc-lbl { font-size: 12pt; } .help-sc-key { font-size: 11pt; font-family: mono; }\n"
    local w = app:new_window({
        title = htitle,
        uiml = table.concat(parts),
        css = help_css,
        width = 480,
        height = 380,
        min_width = 340,
        min_height = 240,
    })
    if w then _gmenu_help_win = w.win_id end
    return w
end

local function _apply_std_override(item, ov)
    if ov == nil then return end
    if ov == false then
        item.visible = false
        item.enabled = false
    elseif ov == true then
        item.visible = true
        item.enabled = true
    elseif type(ov) == "function" then
        item.visible = true
        item.enabled = true
        item.on_action = ov
    elseif type(ov) == "table" then
        if ov.visible ~= nil then item.visible = ov.visible else item.visible = true end
        if ov.enabled ~= nil then item.enabled = ov.enabled else item.enabled = true end
        if ov.checked ~= nil then item.checked = ov.checked end
        if ov.destructive ~= nil then item.destructive = ov.destructive end
        if ov.label ~= nil then item.label = ov.label end
        if ov.shortcut ~= nil then item.shortcut = ov.shortcut end
        if ov.on_action ~= nil then item.on_action = ov.on_action end
    end
end

local function _publish_gmenu()
    if not _gmenu_sections then return false end
    -- Filter out leading/trailing/duplicate separators cleanly before wire serialization
    local out = {}
    for si = 1, #_gmenu_sections do
        local s = _gmenu_sections[si]
        if s.visible ~= false then
            local clean_items = {}
            local last_sep = true
            for ii = 1, #s.items do
                local it = s.items[ii]
                if it.visible ~= false then
                    if it.separator then
                        if not last_sep then
                            clean_items[#clean_items + 1] = { separator = true }
                            last_sep = true
                        end
                    else
                        clean_items[#clean_items + 1] = it
                        last_sep = false
                    end
                end
            end
            if #clean_items > 0 and clean_items[#clean_items].separator then
                clean_items[#clean_items] = nil
            end
            if #clean_items > 0 then
                out[#out + 1] = {
                    title = s.title,
                    app_title = s.app_title,
                    items = clean_items,
                }
            end
        end
    end
    return __win_set_menu(out)
end

local function _build_and_publish_menu(spec)
    _gmenu_configured = true
    _gmenu_spec = spec or {}
    _gmenu_by_key = {}
    _gmenu_by_id = {}
    _gmenu_sec_by_id = {}
    _gmenu_next_custom_id = 1000

    local info = __app_info() or {}
    local aname = (_gmenu_spec.app_name and _gmenu_spec.app_name ~= "") and _gmenu_spec.app_name or ((info.name and info.name ~= "") and info.name or "Application")
    local std = (type(_gmenu_spec.standard) == "table") and _gmenu_spec.standard or {}

    local function reg(key, def)
        _gmenu_by_key[key] = def
        if def.id then _gmenu_by_id[def.id] = def end
        return def
    end

    local function mk_sec(id, title, app_title, items)
        local sec = { id = id, title = title, app_title = app_title, visible = true, items = items }
        local sov = std[id]
        if sov == false then sec.visible = false
        elseif type(sov) == "table" and sov.visible == false then sec.visible = false end
        _gmenu_sec_by_id[id] = sec
        return sec
    end

    local is_resizable = (_gmenu_spec.resizable ~= false)
    local is_multi_win = (_gmenu_spec.single_window ~= true)

    -- 1. Primary App Menu (<AppName>, bold)
    local has_prefs = (_gmenu_spec.preferences ~= nil)
    local it_about = reg("app.about", { id = 1, label = "About " .. aname, visible = true, enabled = true, on_action = _open_builtin_about })
    local it_prefs = reg("app.preferences", { id = 2, label = "Preferences...", shortcut = "Ctrl+,", visible = has_prefs, enabled = has_prefs, on_action = _open_builtin_preferences })
    local it_hide  = reg("app.hide", { id = 3, label = "Minimize " .. aname, shortcut = "Ctrl+H", visible = false, enabled = false, on_action = function(w) if w then w:minimize() end end })
    local it_quit  = reg("app.quit", { id = 4, label = "Quit " .. aname, shortcut = "Ctrl+Q", visible = true, enabled = true, destructive = true, on_action = function() app:quit() end })
    local astd = (type(std.app) == "table") and std.app or {}
    _apply_std_override(it_about, std.about ~= nil and std.about or astd.about)
    _apply_std_override(it_prefs, std.preferences ~= nil and std.preferences or astd.preferences)
    _apply_std_override(it_hide,  std.hide ~= nil and std.hide or astd.hide)
    _apply_std_override(it_quit,  std.quit ~= nil and std.quit or astd.quit)
    local sec_app = mk_sec("app", aname, true, { it_about, it_prefs, { separator = true }, it_hide, { separator = true }, it_quit })

    -- 2. File Menu
    local it_newwin = reg("file.new_window", { id = 10, label = "New Window", shortcut = "Ctrl+N", visible = is_multi_win, enabled = is_multi_win, on_action = function() app:new_window({}) end })
    local it_newtab = reg("file.new_tab",    { id = 11, label = "New Tab", shortcut = "Ctrl+T", visible = false, enabled = false })
    local it_open   = reg("file.open",       { id = 12, label = "Open...", shortcut = "Ctrl+O", visible = false, enabled = false })
    local it_save   = reg("file.save",       { id = 13, label = "Save", shortcut = "Ctrl+S", visible = false, enabled = false })
    local it_saveas = reg("file.save_as",    { id = 14, label = "Save As...", shortcut = "Ctrl+Shift+S", visible = false, enabled = false })
    local it_closew = reg("file.close_window", { id = 15, label = "Close Window", shortcut = "Ctrl+W", visible = true, enabled = true, on_action = function(w) if w then w:close() else ui_close() end end })
    local fstd = (type(std.file) == "table") and std.file or {}
    _apply_std_override(it_newwin, std.new_window ~= nil and std.new_window or fstd.new_window)
    _apply_std_override(it_newtab, std.new_tab ~= nil and std.new_tab or fstd.new_tab)
    _apply_std_override(it_open,   std.open ~= nil and std.open or fstd.open)
    _apply_std_override(it_save,   std.save ~= nil and std.save or fstd.save)
    _apply_std_override(it_saveas, std.save_as ~= nil and std.save_as or fstd.save_as)
    _apply_std_override(it_closew, std.close_window ~= nil and std.close_window or fstd.close_window)
    local sec_file = mk_sec("file", "File", false, { it_newwin, it_newtab, it_open, { separator = true }, it_save, it_saveas, { separator = true }, it_closew })

    -- 3. Edit Menu
    local it_undo   = reg("edit.undo",       { id = 20, label = "Undo", shortcut = "Ctrl+Z", visible = false, enabled = false })
    local it_redo   = reg("edit.redo",       { id = 21, label = "Redo", shortcut = "Ctrl+Shift+Z", visible = false, enabled = false })
    local it_cut    = reg("edit.cut",        { id = 22, label = "Cut", shortcut = "Ctrl+X", visible = true, enabled = true, on_action = function() __edit_action("cut") end })
    local it_copy   = reg("edit.copy",       { id = 23, label = "Copy", shortcut = "Ctrl+C", visible = true, enabled = true, on_action = function() __edit_action("copy") end })
    local it_paste  = reg("edit.paste",      { id = 24, label = "Paste", shortcut = "Ctrl+V", visible = true, enabled = true, on_action = function() __edit_action("paste") end })
    local it_selall = reg("edit.select_all", { id = 25, label = "Select All", shortcut = "Ctrl+A", visible = true, enabled = true, on_action = function() __edit_action("select_all") end })
    local it_find   = reg("edit.find",       { id = 26, label = "Find...", shortcut = "Ctrl+F", visible = false, enabled = false })
    local estd = (type(std.edit) == "table") and std.edit or {}
    _apply_std_override(it_undo,   std.undo ~= nil and std.undo or estd.undo)
    _apply_std_override(it_redo,   std.redo ~= nil and std.redo or estd.redo)
    _apply_std_override(it_cut,    std.cut ~= nil and std.cut or estd.cut)
    _apply_std_override(it_copy,   std.copy ~= nil and std.copy or estd.copy)
    _apply_std_override(it_paste,  std.paste ~= nil and std.paste or estd.paste)
    _apply_std_override(it_selall, std.select_all ~= nil and std.select_all or estd.select_all)
    _apply_std_override(it_find,   std.find ~= nil and std.find or estd.find)
    local sec_edit = mk_sec("edit", "Edit", false, { it_undo, it_redo, { separator = true }, it_cut, it_copy, it_paste, it_selall, { separator = true }, it_find })

    -- 4. View Menu
    local it_zin     = reg("view.zoom_in",    { id = 30, label = "Zoom In", shortcut = "Ctrl++", visible = false, enabled = false })
    local it_zout    = reg("view.zoom_out",   { id = 31, label = "Zoom Out", shortcut = "Ctrl+-", visible = false, enabled = false })
    local it_zrst    = reg("view.zoom_reset", { id = 32, label = "Actual Size", shortcut = "Ctrl+0", visible = false, enabled = false })
    local it_sidebar = reg("view.sidebar",    { id = 33, label = "Toggle Sidebar", shortcut = "Ctrl+B", visible = false, enabled = false })
    local it_full    = reg("view.fullscreen", { id = 34, label = "Toggle Maximize", shortcut = "F11", visible = is_resizable, enabled = is_resizable, on_action = function(w) if w then w:toggle_maximize() end end })
    _gmenu_by_key["view.maximize"] = it_full
    local it_refresh = reg("view.refresh",    { id = 35, label = "Refresh", shortcut = "Ctrl+R", visible = false, enabled = false })
    local vstd = (type(std.view) == "table") and std.view or {}
    _apply_std_override(it_zin,     vstd.zoom_in)
    _apply_std_override(it_zout,    vstd.zoom_out)
    _apply_std_override(it_zrst,    vstd.zoom_reset)
    _apply_std_override(it_sidebar, vstd.sidebar)
    _apply_std_override(it_full,    vstd.fullscreen ~= nil and vstd.fullscreen or vstd.maximize)
    _apply_std_override(it_refresh, vstd.refresh)
    local sec_view = mk_sec("view", "View", false, { it_zin, it_zout, it_zrst, { separator = true }, it_sidebar, it_refresh, { separator = true }, it_full })

    -- 5. Window Menu
    local it_wmin  = reg("window.minimize", { id = 40, label = "Minimize", shortcut = "Ctrl+M", visible = true, enabled = true, on_action = function(w) if w then w:minimize() end end })
    local it_wzoom = reg("window.zoom",     { id = 41, label = "Maximize / Restore", visible = is_resizable, enabled = is_resizable, on_action = function(w) if w then w:toggle_maximize() end end })
    local it_wcls  = reg("window.close",    { id = 42, label = "Close Window", shortcut = "Ctrl+W", visible = true, enabled = true, on_action = function(w) if w then w:close() else ui_close() end end })
    local wstd = (type(std.window) == "table") and std.window or {}
    _apply_std_override(it_wmin,  wstd.minimize)
    _apply_std_override(it_wzoom, wstd.zoom)
    _apply_std_override(it_wcls,  wstd.close)
    local sec_win = mk_sec("window", "Window", false, { it_wmin, it_wzoom, { separator = true }, it_wcls })

    -- 6. Help Menu
    local it_help = reg("help.open", { id = 50, label = aname .. " Help", shortcut = "F1", visible = true, enabled = true, on_action = _open_builtin_help })
    local hstd = (type(std.help) == "table") and std.help or {}
    _apply_std_override(it_help, std.help_open or hstd.open)
    local sec_help = mk_sec("help", "Help", false, { it_help })

    local sections = { sec_app, sec_file, sec_edit, sec_view }

    -- Insert any per-app custom menus cleanly before Window & Help (macOS convention!)
    if type(_gmenu_spec.menus) == "table" then
        for ci = 1, #_gmenu_spec.menus do
            local cm = _gmenu_spec.menus[ci]
            if type(cm) == "table" and cm.title then
                local citems = {}
                local sid = cm.id or ("custom_" .. tostring(ci))
                if type(cm.items) == "table" then
                    for ii = 1, #cm.items do
                        local raw = cm.items[ii]
                        if raw.separator then
                            citems[#citems + 1] = { separator = true }
                        elseif raw.label then
                            local aid = raw.action_id
                            if not aid then
                                aid = _gmenu_next_custom_id
                                _gmenu_next_custom_id = _gmenu_next_custom_id + 1
                            end
                            local key = sid .. "." .. tostring(raw.id or ii)
                            local item = reg(key, {
                                id = aid,
                                label = raw.label,
                                shortcut = raw.shortcut,
                                visible = (raw.visible ~= false),
                                enabled = (raw.enabled ~= false),
                                checked = (raw.checked == true),
                                destructive = (raw.destructive == true),
                                on_action = raw.on_action,
                            })
                            citems[#citems + 1] = item
                        end
                    end
                end
                local csec = { id = sid, title = cm.title, app_title = false, visible = (cm.visible ~= false), items = citems }
                _gmenu_sec_by_id[sid] = csec
                sections[#sections + 1] = csec
            end
        end
    end

    sections[#sections + 1] = sec_win
    sections[#sections + 1] = sec_help
    _gmenu_sections = sections
    return _publish_gmenu()
end

app.menu = function(self, spec)
    return _build_and_publish_menu(spec)
end

app.menu_set = function(self, key, opts)
    if not _gmenu_sections then
        _build_and_publish_menu({})
    end
    local sec = _gmenu_sec_by_id[key]
    if sec then
        if type(opts) == "boolean" then
            sec.visible = opts
        elseif type(opts) == "table" then
            if opts.visible ~= nil then sec.visible = opts.visible end
            if opts.title ~= nil then sec.title = opts.title end
        end
        return _publish_gmenu()
    end
    local it = _gmenu_by_key[key]
    if not it then return false end
    if type(opts) == "boolean" then
        it.enabled = opts
    elseif type(opts) == "table" then
        if opts.visible ~= nil then it.visible = opts.visible end
        if opts.enabled ~= nil then it.enabled = opts.enabled end
        if opts.checked ~= nil then it.checked = opts.checked end
        if opts.destructive ~= nil then it.destructive = opts.destructive end
        if opts.label ~= nil then it.label = opts.label end
        if opts.shortcut ~= nil then it.shortcut = opts.shortcut end
        if opts.on_action ~= nil then it.on_action = opts.on_action end
    end
    return _publish_gmenu()
end

app.open_preferences = function(self) return _open_builtin_preferences() end
app.open_help = function(self) return _open_builtin_help() end
app.open_about = function(self) return _open_builtin_about() end

-- Lightweight flat TOML Preferences persistence helpers (`key = value`)
local function _toml_escape(s)
    local out = {}
    for i = 1, #s do
        local c = string.sub(s, i, i)
        if c == "\\" then out[#out + 1] = "\\\\"
        elseif c == '"' then out[#out + 1] = '\\"'
        elseif c == "\n" then out[#out + 1] = "\\n"
        elseif c == "\r" then out[#out + 1] = "\\r"
        elseif c == "\t" then out[#out + 1] = "\\t"
        else out[#out + 1] = c end
    end
    return table.concat(out)
end

local function _toml_parse_quoted(s)
    local out = {}
    local i = 2
    local len = #s
    while i <= len do
        local c = string.sub(s, i, i)
        if c == '"' then
            return table.concat(out)
        elseif c == "\\" and i < len then
            i = i + 1
            local e = string.sub(s, i, i)
            if e == "n" then out[#out + 1] = "\n"
            elseif e == "r" then out[#out + 1] = "\r"
            elseif e == "t" then out[#out + 1] = "\t"
            elseif e == '"' then out[#out + 1] = '"'
            elseif e == "\\" then out[#out + 1] = "\\"
            else out[#out + 1] = e end
        else
            out[#out + 1] = c
        end
        i = i + 1
    end
    return table.concat(out)
end

app.prefs_load = function(self, path)
    if type(path) ~= "string" or path == "" then return {} end
    local reader = ui_fs_read or fs_read
    if type(reader) ~= "function" then return {} end
    local ok, raw = pcall(reader, path)
    if not ok or type(raw) ~= "string" or raw == "" then return {} end
    local out = {}
    local pos = 1
    local len = #raw
    while pos <= len do
        local nl = string.find(raw, "\n", pos, true)
        local line
        if nl then
            line = string.sub(raw, pos, nl - 1)
            pos = nl + 1
        else
            line = string.sub(raw, pos, len)
            pos = len + 1
        end
        line = _trim_ws(line)
        if line ~= "" then
            local first = string.sub(line, 1, 1)
            if first ~= "#" and first ~= "[" then
                local eq = string.find(line, "=", 1, true)
                if eq then
                    local k = _trim_ws(string.sub(line, 1, eq - 1))
                    local v = _trim_ws(string.sub(line, eq + 1))
                    if k ~= "" and v ~= "" then
                        local vfirst = string.sub(v, 1, 1)
                        if vfirst == '"' then
                            out[k] = _toml_parse_quoted(v)
                        elseif vfirst == "'" then
                            local close = string.find(v, "'", 2, true)
                            out[k] = close and string.sub(v, 2, close - 1) or string.sub(v, 2)
                        else
                            local hash = string.find(v, "#", 1, true)
                            if hash then v = _trim_ws(string.sub(v, 1, hash - 1)) end
                            if v == "true" then
                                out[k] = true
                            elseif v == "false" then
                                out[k] = false
                            else
                                local num = tonumber(v)
                                if num ~= nil then
                                    out[k] = num
                                else
                                    out[k] = v
                                end
                            end
                        end
                    end
                end
            end
        end
    end
    return out
end

app.prefs_save = function(self, path, tbl)
    if type(path) ~= "string" or path == "" or type(tbl) ~= "table" then return false end
    local writer = ui_fs_write or fs_write
    if type(writer) ~= "function" then return false end
    local mkdir = ui_fs_mkdir or fs_mkdir
    if type(mkdir) == "function" then
        local last_slash = nil
        local idx = 1
        while true do
            local s = string.find(path, "/", idx, true)
            if not s then break end
            last_slash = s
            idx = s + 1
        end
        if last_slash and last_slash > 1 then
            pcall(mkdir, string.sub(path, 1, last_slash - 1))
        end
    end
    local keys = {}
    for k, v in pairs(tbl) do
        local tv = type(v)
        if type(k) == "string" and k ~= "" and (tv == "boolean" or tv == "number" or tv == "string") then
            keys[#keys + 1] = k
        end
    end
    table.sort(keys)
    local lines = {}
    for i = 1, #keys do
        local k = keys[i]
        local v = tbl[k]
        local tv = type(v)
        if tv == "boolean" then
            lines[#lines + 1] = k .. " = " .. (v and "true" or "false")
        elseif tv == "number" then
            lines[#lines + 1] = k .. " = " .. tostring(v)
        elseif tv == "string" then
            lines[#lines + 1] = k .. ' = "' .. _toml_escape(v) .. '"'
        end
    end
    local content = (#lines > 0) and (table.concat(lines, "\n") .. "\n") or ""
    local ok, res = pcall(writer, path, content)
    return ok and (res == true or res == 1)
end

function __sdk_init_default_menu()
    if not _gmenu_configured then
        _build_and_publish_menu({})
    end
end

function __sdk_on_menu_action(win_id, action_id)
    local it = _gmenu_by_id[action_id]
    if not it or it.visible == false or it.enabled == false then
        return
    end
    local w = _wrap_win(win_id)
    if type(it.on_action) == "function" then
        it.on_action(w, action_id)
    elseif type(it.on_action) == "string" and _G[it.on_action] then
        _G[it.on_action](w, action_id)
    end
end
