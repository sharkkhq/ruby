-- user/milotic/sdk.lua — Milotic Kahlua App SDK Prelude (embedded RO in milotic.exe)
-- Plain KTable objects with shared method functions (zero setmetatable, zero per-instance closures).

local _ui_cache = {}
local _clip_providers = nil
local _drag_providers = nil
local _clip_local_id = 0
local _drag_local_id = 0
local _clip_offer = { id = 0, is_local = false, types = {}, type_set = {} }
local _pending_xfers = {}
local _next_req_tag = 1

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

-- ---- Widget Proxy (`ui:get(id)`) ----

local function _w_text(self, s) ui_set_text(self.id, s); return self end
local function _w_value(self, v) ui_set_value(self.id, v); return self end
local function _w_checked(self, b) ui_set_checked(self.id, b); return self end
local function _w_disabled(self, b) ui_set_disabled(self.id, b); return self end
local function _w_icon(self, name) ui_set_icon(self.id, name); return self end
local function _w_tooltip(self, s, opts) ui_set_tooltip(self.id, s, opts); return self end
local function _w_add_class(self, c) ui_add_class(self.id, c); return self end
local function _w_remove_class(self, c) ui_remove_class(self.id, c); return self end
local function _w_set_class(self, c, b) ui_set_class(self.id, c, b); return self end
local function _w_clear(self) ui_clear(self.id); return self end
local function _w_add(self, spec) return ui_add(self.id, spec) end
local function _w_focus(self) ui_focus(self.id); return self end
local function _w_scroll_to(self, y, x) ui_scroll_to(self.id, y, x); return self end
local function _w_graph(self, spec) ui_set_graph(self.id, spec); return self end
local function _w_load(self, path) return ui_load_media(self.id, path) end
local function _w_active(self, id) ui_set_active(self.id, id); return self end

ui = {
    get = function(self, id)
        local p = _ui_cache[id]
        if p then return p end
        p = {
            id = id,
            text = _w_text,
            value = _w_value,
            checked = _w_checked,
            disabled = _w_disabled,
            icon = _w_icon,
            tooltip = _w_tooltip,
            add_class = _w_add_class,
            remove_class = _w_remove_class,
            set_class = _w_set_class,
            clear = _w_clear,
            add = _w_add,
            focus = _w_focus,
            scroll_to = _w_scroll_to,
            graph = _w_graph,
            load = _w_load,
            active = _w_active,
        }
        _ui_cache[id] = p
        return p
    end,
}

-- ---- Application, Window & Filesystem Facades ----

app = {
    open = function(self, bundle, arg) return ui_launch_app(bundle, arg) end,
    launch_arg = function(self) return ui_launch_args() end,
    info = function(self) return ui_sys_info() end,
    notify = function(self, t, b, icon) return ui_notify(t, b, icon) end,
    toast = function(self, m, ms)
        if type(ms) == "table" then
            return ui_show_toast(m, ms)
        elseif ms ~= nil then
            return ui_show_toast(m, { duration_ms = ms })
        end
        return ui_show_toast(m)
    end,
    every = function(self, ms, fn_name) return ui_set_interval(ms, fn_name) end,
    lock = function(self) return ui_lock_session() end,
    close = function(self) return ui_close() end,
}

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

window = {
    dialog = function(self, spec) return ui_show_dialog(spec) end,
    menu = function(self, ...) return ui_show_menu(...) end,
    popover = function(self, id, opts)
        if id == nil then return ui_hide_popover() end
        return ui_show_popover(id, opts)
    end,
    choose_file = function(self, opts, dir, default_name, on_result)
        if type(opts) == "table" then
            return ui_show_file_chooser(opts.mode or "open", opts.dir or "/", opts.default_name or "", opts.on_result or opts.callback or "")
        end
        return ui_show_file_chooser(opts or "open", dir or "/", default_name or "", on_result or "")
    end,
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
        return __data_offer(2, csv, icon, label)
    end,
    file = function(self, path, opts)
        return self:start({
            ["ruby/storage-file"] = { file = path },
            ["ruby/file-path"] = path,
            ["text/plain"] = path,
        }, opts)
    end,
    path = function(self, kind, path)
        return __drag_legacy(kind, path)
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
