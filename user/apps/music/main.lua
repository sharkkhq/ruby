-- Music.app controller (Kahlua Lua 5.5)
-- Mac OS X iTunes-inspired Pure-CSD Music & Audio Player for Ruby / Emerald.
-- Compiler-safe architecture: 3 top-level locals (C, S, F) -> <= 3 upvalues per function.
-- Strictly freestanding Kahlua stdlib (no string.format, string.byte, or table.sort).

local C = {
    VIEW_PAGES = { "view-songs", "view-albums", "view-playlists", "view-visualizer" },
    FULL_W = 920,
    FULL_H = 580,
    MINI_W = 480,
    MINI_H = 118,
    TICK_MS = 60,
    WAVE_LEN = 48,

    ALBUMS = {
        {
            id = 1,
            title = "Hoenn Sessions",
            artist = "Devon Sound Team",
            year = "2026",
            genre = "Chill Synth",
            drawer_cls = "drawer-pal-1",
            header_bg = "#163842",
            palette = { "#102E38", "#D8F3F5", "#2AA198", "#3689E6", "#8CD5FF" },
        },
        {
            id = 2,
            title = "Midnight Drive",
            artist = "Neon Harbor",
            year = "2026",
            genre = "Synthwave",
            drawer_cls = "drawer-pal-2",
            header_bg = "#251F42",
            palette = { "#1E1B3A", "#F4E8FF", "#A56DE2", "#ED5353", "#64BAFF" },
        },
        {
            id = 3,
            title = "Pixel Cartridge",
            artist = "8-Bit Forge",
            year = "2026",
            genre = "Chiptune",
            drawer_cls = "drawer-pal-3",
            header_bg = "#451C2E",
            palette = { "#3D1628", "#FFF0F5", "#F9C440", "#ED5353", "#68B723" },
        },
        {
            id = 4,
            title = "Glass & Rain",
            artist = "Clara Solis",
            year = "2026",
            genre = "Ambient",
            drawer_cls = "drawer-pal-4",
            header_bg = "#2D323E",
            palette = { "#262A34", "#E8ECF4", "#64BAFF", "#9BDB4D", "#CD9EF7" },
        },
    },

    PLAYLISTS = {
        { id = "all",       label = "All Songs",           icon = "folder-music-symbolic",     palette = { "#102E38", "#D8F3F5", "#2AA198", "#3689E6", "#8CD5FF" } },
        { id = "favorites", label = "Favorites",           icon = "starred-symbolic",          palette = { "#451C2E", "#FFF0F5", "#FF3B6B", "#ED5353", "#F9C440" } },
        { id = "chill",     label = "Chill & Ambient",     icon = "emblem-music-symbolic",     palette = { "#262A34", "#E8ECF4", "#64BAFF", "#2AA198", "#9BDB4D" } },
        { id = "synthwave", label = "Synthwave & Electro", icon = "playlist-symbolic",         palette = { "#1E1B3A", "#F4E8FF", "#A56DE2", "#ED5353", "#64BAFF" } },
        { id = "chiptune",  label = "Chiptune Arcade",     icon = "media-eq-symbolic",         palette = { "#3D1628", "#FFF0F5", "#F9C440", "#ED5353", "#68B723" } },
        { id = "wav",       label = "Local Audio Files",   icon = "audio-x-generic-symbolic",  palette = { "#1B2836", "#E4F1FA", "#3689E6", "#64BAFF", "#8CD5FF" } },
    },

    WAV_PALETTE = { "#1B2836", "#E4F1FA", "#3689E6", "#64BAFF", "#8CD5FF" },
    WAV_HEADER_BG = "#1E2D3D",
}

local S = {
    tracks = {
        { id = 1, synth_idx = 0, album_id = 1, track_no = 1, title = "Emerald Horizon",   artist = "Devon Sound Team", album = "Hoenn Sessions",  duration_ms = 192000, genre = "Chill Synth", kind = "synth", path = nil, fav = true  },
        { id = 2, synth_idx = 6, album_id = 1, track_no = 2, title = "Solaris Drift",     artist = "Devon Sound Team", album = "Hoenn Sessions",  duration_ms = 208000, genre = "Chill Synth", kind = "synth", path = nil, fav = false },
        { id = 3, synth_idx = 1, album_id = 2, track_no = 1, title = "Midnight Coastline",artist = "Neon Harbor",      album = "Midnight Drive",  duration_ms = 185000, genre = "Synthwave",   kind = "synth", path = nil, fav = true  },
        { id = 4, synth_idx = 5, album_id = 2, track_no = 2, title = "Neon Autobahn",     artist = "Neon Harbor",      album = "Midnight Drive",  duration_ms = 198000, genre = "Synthwave",   kind = "synth", path = nil, fav = false },
        { id = 5, synth_idx = 2, album_id = 3, track_no = 1, title = "Ruby Chiptune",     artist = "8-Bit Forge",      album = "Pixel Cartridge", duration_ms = 168000, genre = "Chiptune",    kind = "synth", path = nil, fav = true  },
        { id = 6, synth_idx = 7, album_id = 3, track_no = 2, title = "Starlight Encore",  artist = "8-Bit Forge",      album = "Pixel Cartridge", duration_ms = 176000, genre = "Chiptune",    kind = "synth", path = nil, fav = false },
        { id = 7, synth_idx = 3, album_id = 4, track_no = 1, title = "Glass Cathedral",   artist = "Clara Solis",      album = "Glass & Rain",    duration_ms = 225000, genre = "Ambient",     kind = "synth", path = nil, fav = false },
        { id = 8, synth_idx = 4, album_id = 4, track_no = 2, title = "Velvet Rain",       artist = "Clara Solis",      album = "Glass & Rain",    duration_ms = 210000, genre = "Ambient",     kind = "synth", path = nil, fav = true  },
    },
    next_track_id = 9,
    current_idx = 1,
    playing = false,
    started = false,
    pos_ms = 0,
    volume = 80,
    muted = false,
    saved_volume = 80,
    shuffle = false,
    repeat_mode = 0, -- 0 = off, 1 = all, 2 = one
    tint_header = true,
    mini_mode = false,
    active_view = 1, -- 0=Songs, 1=Albums, 2=Playlists, 3=Visualizer
    active_playlist = "all",
    selected_album = 0, -- 0 = drawer closed, 1..4 = expanded album
    search_query = "",
    queue = {},         -- array of track indices
    ctx_track_idx = 1,
    tick_phase = 0,
    eq_levels = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
    rng_seed = 4219,
    suppress_scrub = false,
    last_telemetry = "",
}

local F = {}

-- ---- Formatting & Pure Helpers ----

function F.fmt_time(ms)
    if ms == nil or ms < 0 then ms = 0 end
    local total_s = math.floor(ms / 1000)
    local mins = math.floor(total_s / 60)
    local secs = total_s - (mins * 60)
    if secs < 10 then
        return tostring(mins) .. ":0" .. tostring(secs)
    end
    return tostring(mins) .. ":" .. tostring(secs)
end

function F.basename_of(path)
    if path == nil or path == "" then return "Untitled" end
    local n = string.len(path)
    local last = 0
    for i = 1, n do
        if string.sub(path, i, i) == "/" then
            last = i
        end
    end
    if last >= n then return path end
    return string.sub(path, last + 1, n)
end

function F.ext_of(name)
    local n = string.len(name)
    local dot = 0
    for i = n, 2, -1 do
        if string.sub(name, i, i) == "." then
            dot = i
            break
        end
    end
    if dot > 1 and dot < n then
        return string.lower(string.sub(name, dot + 1, n)), dot
    end
    return "", 0
end

function F.codec_from_ext(ext)
    if ext == "wav" then return "WAV"
    elseif ext == "mp3" then return "MP3"
    elseif ext == "flac" then return "FLAC"
    elseif ext == "ogg" then return "Ogg Vorbis"
    elseif ext == "opus" then return "Opus"
    elseif ext == "qoa" then return "QOA"
    elseif ext == "aiff" or ext == "aif" then return "AIFF"
    elseif ext == "au" then return "AU"
    end
    return nil
end

function F.strip_audio_ext(name)
    local ext, dot = F.ext_of(name)
    if dot > 1 and F.codec_from_ext(ext) ~= nil then
        return string.sub(name, 1, dot - 1)
    end
    return name
end

function F.fmt_khz(hz)
    if hz == nil or hz <= 0 then return "48 kHz" end
    local whole = math.floor(hz / 1000)
    local rem = hz - (whole * 1000)
    local tenths = math.floor(rem / 100)
    if tenths > 0 then
        return tostring(whole) .. "." .. tostring(tenths) .. " kHz"
    end
    return tostring(whole) .. " kHz"
end

function F.fmt_channels(ch)
    if ch == 1 then return "Mono" end
    if ch == nil or ch <= 0 or ch == 2 then return "Stereo" end
    return tostring(ch) .. "ch"
end

function F.audio_telemetry(st)
    local t = S.tracks[S.current_idx]
    if st == nil and audio_status ~= nil then
        st = audio_status()
    end
    if type(st) ~= "table" then st = nil end

    local codec = "Synth"
    if t ~= nil and (t.kind == "file" or t.kind == "wav") then
        codec = t.codec_hint or "Audio"
    end
    if st ~= nil and type(st.codec) == "string" and st.codec ~= "" then
        local lc = string.lower(st.codec)
        if lc ~= "none" and lc ~= "idle" then
            codec = st.codec
        end
    end

    local out_hz = 48000
    if st ~= nil and st.rate ~= nil and st.rate > 0 then
        out_hz = st.rate
    end
    local src_hz = out_hz
    if st ~= nil and st.sample_rate ~= nil and st.sample_rate > 0 then
        src_hz = st.sample_rate
    end

    local ch_val = 2
    if st ~= nil and st.channels ~= nil and st.channels > 0 then
        ch_val = st.channels
    end
    local ch_str = F.fmt_channels(ch_val)

    local rate_str = F.fmt_khz(out_hz) .. " " .. ch_str
    if src_hz ~= out_hz then
        rate_str = F.fmt_khz(src_hz) .. " → " .. F.fmt_khz(out_hz) .. " " .. ch_str
    end

    return codec .. " · " .. rate_str, codec, rate_str
end

function F.contains_ci(hay, needle)
    if needle == nil or needle == "" then return true end
    if hay == nil or hay == "" then return false end
    local h = string.lower(hay)
    local nd = string.lower(needle)
    return string.find(h, nd, 1, true) ~= nil
end

function F.next_rand(max_v)
    S.rng_seed = (S.rng_seed * 1103515245 + 12345) % 2147483648
    if max_v <= 1 then return 1 end
    return (math.floor(S.rng_seed / 65536) % max_v) + 1
end

function F.album_for_track(t)
    if t ~= nil and t.album_id ~= nil and t.album_id >= 1 and t.album_id <= #C.ALBUMS then
        return C.ALBUMS[t.album_id]
    end
    return nil
end

function F.palette_for_track(t)
    local alb = F.album_for_track(t)
    if alb ~= nil then return alb.palette end
    return C.WAV_PALETTE
end

function F.header_bg_for_track(t)
    local alb = F.album_for_track(t)
    if alb ~= nil then return alb.header_bg end
    return C.WAV_HEADER_BG
end

function F.apply_stripes(node_id, pal)
    if ui_set_node_stripes == nil or pal == nil then return end
    ui_set_node_stripes(node_id, pal[1], pal[2], pal[3], pal[4], pal[5])
end

function F.apply_header_tint()
    if ui_set_header_scheme == nil then return end
    if S.tint_header then
        local t = S.tracks[S.current_idx]
        ui_set_header_scheme(F.header_bg_for_track(t))
    else
        ui_set_header_scheme(0)
    end
end

function F.matches_search(t)
    local q = S.search_query
    if q == nil or q == "" then return true end
    return F.contains_ci(t.title, q) or F.contains_ci(t.artist, q) or F.contains_ci(t.album, q) or F.contains_ci(t.genre, q)
end

function F.playlist_track_indices(pl_id)
    local out = {}
    local n = 0
    for i = 1, #S.tracks do
        local t = S.tracks[i]
        local ok = false
        if pl_id == "all" then
            ok = true
        elseif pl_id == "favorites" then
            ok = t.fav == true
        elseif pl_id == "chill" then
            ok = (t.genre == "Chill Synth" or t.genre == "Ambient")
        elseif pl_id == "synthwave" then
            ok = (t.genre == "Synthwave")
        elseif pl_id == "chiptune" then
            ok = (t.genre == "Chiptune")
        elseif pl_id == "wav" then
            ok = (t.kind == "file" or t.kind == "wav")
        end
        if ok and F.matches_search(t) then
            n = n + 1
            out[n] = i
        end
    end
    return out
end

-- ---- Audio Engine Wrappers (Guarded) ----

function F.apply_audio_volume()
    local eff = S.volume
    if S.muted then eff = 0 end
    if audio_set_volume ~= nil then
        audio_set_volume(eff)
    end
    local icon = "audio-volume-high-symbolic"
    if eff == 0 then
        icon = "audio-volume-muted-symbolic"
    elseif eff < 35 then
        icon = "audio-volume-low-symbolic"
    elseif eff < 70 then
        icon = "audio-volume-medium-symbolic"
    end
    ui_set_icon("btn-mute", icon)
    ui_set_icon("mini-btn-mute", icon)
end

function F.start_timer()
    if ui_set_interval ~= nil then
        ui_set_interval(C.TICK_MS, "on_tick")
    end
end

function F.stop_timer()
    if ui_set_interval ~= nil then
        ui_set_interval(0, "")
    end
end

function F.apply_cover_palette(node_id, t)
    local alb = F.album_for_track(t)
    local cls = "drawer-pal-1"
    if alb ~= nil and alb.drawer_cls ~= nil then cls = alb.drawer_cls end
    ui_remove_class(node_id, "drawer-pal-1")
    ui_remove_class(node_id, "drawer-pal-2")
    ui_remove_class(node_id, "drawer-pal-3")
    ui_remove_class(node_id, "drawer-pal-4")
    ui_add_class(node_id, cls)
    F.apply_stripes(node_id, F.palette_for_track(t))
end

function F.update_transport_ui()
    local t = S.tracks[S.current_idx]
    if t == nil then return end

    local play_icon = "media-playback-start-symbolic"
    if S.playing then play_icon = "media-playback-pause-symbolic" end
    ui_set_icon("btn-play", play_icon)

    ui_set_text("lcd-title", t.title)
    ui_set_text("lcd-sub", t.artist .. " — " .. t.album)
    F.apply_cover_palette("lcd-cover", t)
    F.apply_header_tint()

    -- Shuffle & Repeat indicators
    ui_set_class("btn-shuffle", "mode-active", S.shuffle)
    ui_set_class("btn-repeat", "mode-active", S.repeat_mode > 0)
    if S.repeat_mode == 2 then
        ui_set_icon("btn-repeat", "media-playlist-repeat-song-symbolic")
        ui_set_tooltip("btn-repeat", "Repeat: One")
    elseif S.repeat_mode == 1 then
        ui_set_icon("btn-repeat", "media-playlist-repeat-symbolic")
        ui_set_tooltip("btn-repeat", "Repeat: All")
    else
        ui_set_icon("btn-repeat", "media-playlist-repeat-symbolic")
        ui_set_tooltip("btn-repeat", "Repeat: Off")
    end

    F.update_time_ui()
    F.update_visualizer_hero()
    F.update_status_bar()
end

function F.update_time_ui()
    local t = S.tracks[S.current_idx]
    if t == nil then return end
    local dur = t.duration_ms
    if dur <= 0 then dur = 180000 end
    local pos = S.pos_ms
    if pos < 0 then pos = 0 end
    if pos > dur then pos = dur end

    local elapsed_s = F.fmt_time(pos)
    local remain_s = "-" .. F.fmt_time(dur - pos)
    local permille = math.floor((pos * 1000) / dur)

    ui_set_text("lcd-elapsed", elapsed_s)
    ui_set_text("lcd-remain", remain_s)
    ui_set_text("mini-elapsed", elapsed_s)
    ui_set_text("mini-remain", remain_s)

    S.suppress_scrub = true
    ui_set_value("scrub-slider", permille)
    ui_set_value("mini-scrub-slider", permille)
    S.suppress_scrub = false
end

function F.update_status_bar()
    local total_ms = 0
    for i = 1, #S.tracks do
        total_ms = total_ms + S.tracks[i].duration_ms
    end
    local total_mins = math.floor(total_ms / 60000)
    local count_str = tostring(#S.tracks) .. " songs, " .. tostring(total_mins) .. " minutes"
    ui_set_text("status-center", count_str)
    ui_set_text("library-stats", tostring(#S.tracks) .. " songs, " .. tostring(#C.ALBUMS) .. " albums")

    local t = S.tracks[S.current_idx]
    if S.playing and t ~= nil then
        ui_set_text("status-left", "Playing: " .. t.title .. " — " .. t.artist)
    elseif S.started and t ~= nil then
        ui_set_text("status-left", "Paused: " .. t.title)
    else
        ui_set_text("status-left", "Ready · 0% Idle CPU")
    end

    local hw_label = F.audio_telemetry()
    S.last_telemetry = hw_label
    ui_set_text("status-right", hw_label)
    ui_set_text("mini-hw-badge", hw_label)
end

function F.play_track(idx, start_ms)
    if idx < 1 or idx > #S.tracks then return false end
    local t = S.tracks[idx]
    local target_ms = start_ms or 0

    if (t.kind == "file" or t.kind == "wav") and t.path ~= nil then
        local ok = false
        if audio_play_file ~= nil then
            ok = audio_play_file(t.path, target_ms) == true
        elseif audio_play_wav ~= nil then
            ok = audio_play_wav(t.path, target_ms) == true
        end
        if not ok then
            -- Keep UI & 0% idle timer synced with actual engine state on open failure
            if audio_status ~= nil then
                local st = audio_status()
                if type(st) == "table" and st.playing == false then
                    S.playing = false
                    F.stop_timer()
                    F.reset_visualizer_idle()
                    F.update_transport_ui()
                end
            end
            return false
        end
    else
        if audio_play_synth ~= nil then
            audio_play_synth(t.synth_idx, target_ms)
        end
    end

    S.current_idx = idx
    S.pos_ms = target_ms
    S.playing = true
    S.started = true
    S.has_real_dur = (t.kind ~= "file" and t.kind ~= "wav")

    F.apply_audio_volume()
    F.start_timer()
    F.update_transport_ui()
    F.refresh_visible_lists()
    return true
end

function F.pause_playback()
    if not S.playing then return end
    S.playing = false
    if audio_pause ~= nil then
        audio_pause()
    end
    F.stop_timer()
    F.reset_visualizer_idle()
    F.update_transport_ui()
end

function F.resume_playback()
    if S.playing then return end
    if not S.started then
        F.play_track(S.current_idx, S.pos_ms)
        return
    end
    S.playing = true
    if audio_resume ~= nil then
        audio_resume()
    end
    F.start_timer()
    F.update_transport_ui()
end

function F.pick_next_index()
    if #S.queue > 0 then
        local nxt = S.queue[1]
        local new_q = {}
        for i = 2, #S.queue do
            new_q[i - 1] = S.queue[i]
        end
        S.queue = new_q
        F.render_queue_popover()
        return nxt
    end
    if S.shuffle and #S.tracks > 1 then
        local pick = F.next_rand(#S.tracks)
        if pick == S.current_idx then
            pick = (pick % #S.tracks) + 1
        end
        return pick
    end
    if S.current_idx < #S.tracks then
        return S.current_idx + 1
    end
    if S.repeat_mode >= 1 then
        return 1
    end
    return 1
end

-- ---- View 1: Songs List Rendering ----

function F.render_song_rows(container_id, indices, prefix)
    ui_clear(container_id)
    for pos = 1, #indices do
        local idx = indices[pos]
        local t = S.tracks[idx]
        local row_cls = "song-row row-even"
        if (pos % 2) == 0 then row_cls = "song-row row-odd" end
        if idx == S.current_idx then row_cls = "song-row row-playing" end

        local row_id = prefix .. "-" .. tostring(idx)
        local row_nid = ui_add(container_id, {
            tag = "box",
            id = row_id,
            class = row_cls,
            on_click = "on_song_row_click_" .. tostring(idx),
            on_double_click = "on_song_row_play_" .. tostring(idx),
            on_context_menu = "on_song_row_ctx_" .. tostring(idx),
        })

        local num_str = tostring(pos)
        if idx == S.current_idx and S.playing then
            num_str = "▶"
        end
        ui_add(row_nid, { tag = "label", class = "col-num", text = num_str })
        ui_add(row_nid, { tag = "label", class = "col-name", text = t.title })
        ui_add(row_nid, { tag = "label", class = "col-artist", text = t.artist })
        ui_add(row_nid, { tag = "label", class = "col-album", text = t.album })
        ui_add(row_nid, { tag = "label", class = "col-time", text = F.fmt_time(t.duration_ms) })

        local fav_ico = "non-starred-symbolic"
        local fav_cls = "flat love-btn"
        if t.fav then
            fav_ico = "starred-symbolic"
            fav_cls = "flat love-btn love-btn-on"
        end
        ui_add(row_nid, {
            tag = "button",
            class = fav_cls,
            icon = fav_ico,
            tooltip = "Toggle Favorite",
            on_click = "on_song_fav_" .. tostring(idx),
        })
    end
end

function F.bind_track_handlers(idx)
    _G["on_song_row_click_" .. tostring(idx)] = function()
        S.ctx_track_idx = idx
    end
    _G["on_song_row_play_" .. tostring(idx)] = function()
        F.play_track(idx, 0)
    end
    _G["on_song_row_ctx_" .. tostring(idx)] = function()
        F.open_track_context_menu(idx)
    end
    _G["on_song_fav_" .. tostring(idx)] = function()
        F.toggle_favorite(idx)
    end
end

function F.render_songs_view()
    local indices = F.playlist_track_indices("all")
    F.render_song_rows("songs-list", indices, "srow")
end

-- ---- View 2: Yosemite Albums Grid & Color-Matched Inline Drawer ----

function F.render_albums_view()
    ui_clear("albums-grid-top")
    ui_clear("albums-grid-bot")

    local matching = {}
    local mn = 0
    for i = 1, #C.ALBUMS do
        local alb = C.ALBUMS[i]
        local hit = F.contains_ci(alb.title, S.search_query) or F.contains_ci(alb.artist, S.search_query) or F.contains_ci(alb.genre, S.search_query)
        if not hit then
            for ti = 1, #S.tracks do
                if S.tracks[ti].album_id == alb.id and F.matches_search(S.tracks[ti]) then
                    hit = true
                    break
                end
            end
        end
        if hit then
            mn = mn + 1
            matching[mn] = alb
        end
    end

    -- Determine split row (4 columns): albums in rows <= selected row go into top grid, rest in bottom grid
    local split_after = mn
    if S.selected_album > 0 then
        for pos = 1, mn do
            if matching[pos].id == S.selected_album then
                local row_end = math.ceil(pos / 4) * 4
                if row_end > mn then row_end = mn end
                split_after = row_end
                break
            end
        end
    end

    for pos = 1, mn do
        local alb = matching[pos]
        local grid_id = "albums-grid-top"
        if pos > split_after then grid_id = "albums-grid-bot" end

        local card_cls = "album-card"
        if S.selected_album == alb.id then card_cls = "album-card album-card-selected" end

        local card_nid = ui_add(grid_id, {
            tag = "box",
            class = card_cls,
            on_click = "on_album_card_" .. tostring(alb.id),
        })
        local art_id = "album-art-" .. tostring(alb.id)
        local art_nid = ui_add(card_nid, { tag = "box", id = art_id, class = "album-art " .. alb.drawer_cls })
        ui_add(art_nid, { tag = "icon", icon = "media-optical-symbolic", size = 36 })
        ui_add(card_nid, { tag = "label", class = "album-card-title", text = alb.title })
        ui_add(card_nid, { tag = "label", class = "album-card-artist", text = alb.artist .. " · " .. alb.year })
        F.apply_stripes(art_id, alb.palette)
    end

    F.render_album_drawer()
end

function F.render_album_drawer()
    if S.selected_album == 0 then
        ui_add_class("album-drawer", "hidden")
        return
    end
    local alb = C.ALBUMS[S.selected_album]
    if alb == nil then
        ui_add_class("album-drawer", "hidden")
        return
    end

    ui_remove_class("album-drawer", "hidden")
    ui_remove_class("album-drawer", "drawer-pal-1")
    ui_remove_class("album-drawer", "drawer-pal-2")
    ui_remove_class("album-drawer", "drawer-pal-3")
    ui_remove_class("album-drawer", "drawer-pal-4")
    ui_add_class("album-drawer", alb.drawer_cls)

    F.apply_stripes("drawer-cover", alb.palette)
    ui_set_text("drawer-title", alb.title)
    ui_set_text("drawer-meta", alb.artist .. " · " .. alb.year .. " · " .. alb.genre)

    ui_clear("drawer-tracks-grid")
    for i = 1, #S.tracks do
        local t = S.tracks[i]
        if t.album_id == alb.id then
            local row_cls = "drawer-track-row"
            if i == S.current_idx then row_cls = "drawer-track-row drawer-track-active" end
            local rnid = ui_add("drawer-tracks-grid", {
                tag = "box",
                class = row_cls,
                on_click = "on_song_row_play_" .. tostring(i),
                on_context_menu = "on_song_row_ctx_" .. tostring(i),
            })
            ui_add(rnid, { tag = "label", class = "drawer-track-lbl", text = tostring(t.track_no) .. ".  " .. t.title })
            ui_add(rnid, { tag = "label", class = "drawer-track-time", text = F.fmt_time(t.duration_ms) })
        end
    end
end

-- ---- View 3: Playlists Split-Pane ----

function F.render_playlists_view()
    ui_clear("playlist-nav-list")
    local cur_pl = C.PLAYLISTS[1]
    for i = 1, #C.PLAYLISTS do
        local pl = C.PLAYLISTS[i]
        local cls = "flat pl-nav-btn"
        if pl.id == S.active_playlist then
            cls = "flat pl-nav-btn is-active"
            cur_pl = pl
        end
        ui_add("playlist-nav-list", {
            tag = "button",
            class = cls,
            icon = pl.icon,
            text = pl.label,
            on_click = "on_select_playlist_" .. tostring(i),
        })
    end

    local indices = F.playlist_track_indices(cur_pl.id)
    local total_ms = 0
    for i = 1, #indices do
        total_ms = total_ms + S.tracks[indices[i]].duration_ms
    end
    ui_set_text("pl-banner-title", cur_pl.label)
    ui_set_text("pl-banner-sub", tostring(#indices) .. " songs · " .. F.fmt_time(total_ms))
    F.apply_stripes("pl-banner-art", cur_pl.palette)
    F.render_song_rows("playlist-songs-list", indices, "prow")
end

-- ---- View 4: Live Visualizer (Hero + 16-Bar EQ + Stereo Waveform) ----

function F.update_visualizer_hero()
    local t = S.tracks[S.current_idx]
    if t == nil then return end
    F.apply_cover_palette("viz-cover", t)
    ui_set_text("viz-title", t.title)
    ui_set_text("viz-artist", t.artist)

    local tele, codec, rate_str = F.audio_telemetry()
    local alb = F.album_for_track(t)
    if alb ~= nil then
        ui_set_text("viz-album", alb.title .. " · " .. alb.year .. " · " .. alb.genre)
    else
        ui_set_text("viz-album", t.album .. " · " .. codec)
    end

    local state_str = "Idle"
    if S.playing then state_str = "Active" elseif S.started then state_str = "Paused" end
    ui_set_text("viz-backend", tele .. " · " .. state_str)
    if t.kind == "file" or t.kind == "wav" then
        ui_set_text("viz-source", codec .. " · " .. rate_str)
    else
        ui_set_text("viz-source", "Synth #" .. tostring(t.synth_idx) .. " · " .. rate_str)
    end
    ui_set_text("viz-eq-state", state_str)
end

function F.set_eq_bar(i, lvl)
    if lvl < 0 then lvl = 0 end
    if lvl > 10 then lvl = 10 end
    local prev = S.eq_levels[i]
    if prev == lvl then return end
    local bid = "eq-bar-" .. tostring(i)
    ui_remove_class(bid, "eq-lvl-" .. tostring(prev))
    ui_add_class(bid, "eq-lvl-" .. tostring(lvl))
    S.eq_levels[i] = lvl
end

function F.update_visualizer_frame(st)
    if S.active_view ~= 3 then return end
    local p = S.tick_phase
    local vol_scale = 1.0
    if S.muted or S.volume == 0 then
        vol_scale = 0.08
    else
        vol_scale = 0.25 + (S.volume / 100.0) * 0.75
    end
    local seed_off = (S.current_idx * 1.37)

    -- 16-band live spectrum bars (prefer real audio_status().bars PCM spectrum)
    local real_bars = nil
    if type(st) == "table" and type(st.bars) == "table" then
        real_bars = st.bars
    end
    for i = 1, 16 do
        local lvl
        if real_bars ~= nil and real_bars[i] ~= nil then
            local bv = real_bars[i]
            if bv < 0 then bv = 0 elseif bv > 100 then bv = 100 end
            lvl = math.floor((bv * 9) / 100) + 1
        else
            local f1 = math.sin(p * 0.28 + i * 0.62 + seed_off)
            local f2 = math.cos(p * 0.17 - i * 0.41 + seed_off * 0.5)
            local f3 = math.sin(p * 0.43 + i * 1.15)
            local env = 1.0 - math.abs(i - 7.5) / 11.5
            local raw = ((f1 * 0.45 + f2 * 0.35 + f3 * 0.20) * 0.5 + 0.5) * env * vol_scale
            lvl = math.floor(raw * 10.5)
        end
        F.set_eq_bar(i, lvl)
    end

    -- Stereo waveform oscilloscope via ui_set_graph (0..1000 permille)
    if ui_set_graph ~= nil then
        local left_vals = {}
        local right_vals = {}
        local amp = 380.0 * vol_scale
        for i = 1, C.WAVE_LEN do
            local x = (i * 0.26) + (p * 0.34) + seed_off
            local w1 = math.sin(x) * 0.58 + math.sin(x * 2.15 + 0.7) * 0.27 + math.cos(x * 0.52) * 0.15
            local w2 = math.cos(x * 1.06 + 0.4) * 0.54 + math.sin(x * 1.85 - 0.9) * 0.31 + math.sin(x * 0.47) * 0.15
            local lv = math.floor(500 + w1 * amp)
            local rv = math.floor(500 + w2 * amp)
            if lv < 0 then lv = 0 elseif lv > 1000 then lv = 1000 end
            if rv < 0 then rv = 0 elseif rv > 1000 then rv = 1000 end
            left_vals[i] = lv
            right_vals[i] = rv
        end
        ui_set_graph("viz-wave-graph", {
            values = left_vals,
            values2 = right_vals,
            color = "#FF3B6B",
            color2 = "#64BAFF",
            grid_cols = 10,
            grid_rows = 4,
            dashed2 = true,
            grid_phase = p % 10,
            top_left = "+0 dB",
            top_right = F.audio_telemetry(st),
            bottom_left = "-inf",
            bottom_right = F.fmt_time(S.pos_ms),
        })
    end
end

function F.reset_visualizer_idle()
    for i = 1, 16 do
        F.set_eq_bar(i, 1)
    end
    if ui_set_graph ~= nil then
        local flat = {}
        for i = 1, C.WAVE_LEN do flat[i] = 500 end
        ui_set_graph("viz-wave-graph", {
            values = flat,
            values2 = flat,
            color = "#FF3B6B",
            color2 = "#64BAFF",
            grid_cols = 10,
            grid_rows = 4,
            dashed2 = true,
            top_left = "+0 dB",
            top_right = "Idle",
            bottom_left = "-inf",
            bottom_right = F.fmt_time(S.pos_ms),
        })
    end
end

-- ---- Up Next Queue Popover ----

function F.render_queue_popover()
    ui_clear("queue-list")
    if #S.queue == 0 then
        ui_add("queue-list", { tag = "label", class = "queue-empty", text = "Queue is empty. Right-click any song to add it to Up Next." })
        return
    end
    for pos = 1, #S.queue do
        local tidx = S.queue[pos]
        local t = S.tracks[tidx]
        if t ~= nil then
            local rnid = ui_add("queue-list", {
                tag = "box",
                class = "queue-row",
                on_click = "on_queue_play_" .. tostring(pos),
            })
            ui_add(rnid, { tag = "label", class = "col-name", text = tostring(pos) .. ". " .. t.title })
            ui_add(rnid, { tag = "label", class = "col-time", text = F.fmt_time(t.duration_ms) })
            _G["on_queue_play_" .. tostring(pos)] = function()
                local target = S.queue[pos]
                if target ~= nil then
                    local nq = {}
                    local k = 0
                    for j = 1, #S.queue do
                        if j ~= pos then k = k + 1; nq[k] = S.queue[j] end
                    end
                    S.queue = nq
                    F.render_queue_popover()
                    F.play_track(target, 0)
                end
            end
        end
    end
end

function F.open_track_context_menu(idx)
    S.ctx_track_idx = idx
    local t = S.tracks[idx]
    if t == nil then return end
    local fav_lbl = "Add to Favorites"
    if t.fav then fav_lbl = "Remove from Favorites" end
    ui_show_menu({
        on_select = "on_track_menu_action",
        items = {
            { id = "play_now",  label = "Play Now",        icon = "media-playback-start-symbolic" },
            { id = "play_next", label = "Play Next",       icon = "media-skip-forward-symbolic"   },
            { id = "add_queue", label = "Add to Up Next",  icon = "playlist-queue-symbolic"       },
            { separator = true },
            { id = "fav",       label = fav_lbl,           icon = "starred-symbolic"              },
        },
    })
end

function F.toggle_favorite(idx)
    local t = S.tracks[idx]
    if t == nil then return end
    t.fav = not t.fav
    if t.fav then
        ui_show_toast("Added " .. t.title .. " to Favorites")
    else
        ui_show_toast("Removed " .. t.title .. " from Favorites")
    end
    F.refresh_visible_lists()
end

function F.refresh_visible_lists()
    F.render_songs_view()
    F.render_albums_view()
    F.render_playlists_view()
end

-- ---- MiniPlayer Morph ----

function F.apply_mini_layout(is_mini)
    S.mini_mode = is_mini
    ui_set_class("library-shell", "hidden", is_mini)
    ui_set_class("hdr-vol-box", "hidden", is_mini)
    ui_set_class("hdr-search", "hidden", is_mini)
    ui_set_class("lcd-scrub-row", "hidden", is_mini)
    ui_set_class("mini-deck", "hidden", not is_mini)
    ui_set_class("btn-mini", "mode-active", is_mini)
    if is_mini then
        ui_set_tooltip("btn-mini", "Return to Full Library (Ctrl+M)")
    else
        ui_set_tooltip("btn-mini", "Switch to MiniPlayer (Ctrl+M)")
    end
end

function F.switch_view(idx)
    if idx < 0 or idx > 3 then return end
    S.active_view = idx
    ui_set_value("view-tabs", idx)
    ui_set_active("main-stack", C.VIEW_PAGES[idx + 1])
    if idx == 3 then
        F.update_visualizer_hero()
        if S.playing then
            F.update_visualizer_frame()
        else
            F.reset_visualizer_idle()
        end
    end
end

-- ---- Global Event Callbacks ----

function on_play_pause()
    if S.playing then
        F.pause_playback()
    else
        F.resume_playback()
    end
end

function on_prev()
    if S.pos_ms > 3000 and S.started then
        S.pos_ms = 0
        if audio_seek ~= nil then audio_seek(0) end
        F.update_time_ui()
        return
    end
    local prev_idx = S.current_idx - 1
    if prev_idx < 1 then prev_idx = #S.tracks end
    F.play_track(prev_idx, 0)
end

function on_next()
    local nxt = F.pick_next_index()
    F.play_track(nxt, 0)
end

function on_toggle_mute()
    if S.muted then
        S.muted = false
        if S.volume == 0 then S.volume = S.saved_volume end
    else
        S.saved_volume = S.volume
        S.muted = true
    end
    local disp = S.volume
    if S.muted then disp = 0 end
    ui_set_value("vol-slider", disp)
    ui_set_value("mini-vol-slider", disp)
    F.apply_audio_volume()
end

function on_volume_change(val)
    local v = tonumber(val) or 80
    if v < 0 then v = 0 elseif v > 100 then v = 100 end
    S.volume = v
    S.muted = (v == 0)
    ui_set_value("vol-slider", v)
    ui_set_value("mini-vol-slider", v)
    F.apply_audio_volume()
end

function on_scrub_change(val)
    if S.suppress_scrub then return end
    local v = tonumber(val) or 0
    if v < 0 then v = 0 elseif v > 1000 then v = 1000 end
    local t = S.tracks[S.current_idx]
    if t == nil then return end
    S.pos_ms = math.floor((v * t.duration_ms) / 1000)
    if audio_seek ~= nil and S.started then
        audio_seek(S.pos_ms)
    end
    F.update_time_ui()
end

function on_toggle_shuffle()
    S.shuffle = not S.shuffle
    F.update_transport_ui()
    if S.shuffle then
        ui_show_toast("Shuffle On")
    else
        ui_show_toast("Shuffle Off")
    end
end

function on_toggle_repeat()
    S.repeat_mode = (S.repeat_mode + 1) % 3
    F.update_transport_ui()
    if S.repeat_mode == 1 then
        ui_show_toast("Repeat All")
    elseif S.repeat_mode == 2 then
        ui_show_toast("Repeat One")
    else
        ui_show_toast("Repeat Off")
    end
end

function on_toggle_queue()
    if ui_is_popover_open ~= nil and ui_is_popover_open() then
        ui_hide_popover()
        return
    end
    F.render_queue_popover()
    ui_show_popover("queue-popover", "btn-queue", { placement = "bottom-end", offset = { 0, 6 } })
end

function on_queue_clear()
    S.queue = {}
    F.render_queue_popover()
    ui_show_toast("Up Next cleared")
end

function on_toggle_mini()
    local next_mini = not S.mini_mode
    F.apply_mini_layout(next_mini)
    if ui_set_window_size ~= nil then
        if next_mini then
            ui_set_window_size(C.MINI_W, C.MINI_H)
        else
            ui_set_window_size(C.FULL_W, C.FULL_H)
        end
    end
end

function on_toggle_tint()
    S.tint_header = not S.tint_header
    ui_set_class("btn-tint-hdr", "is-active", S.tint_header)
    F.apply_header_tint()
end

function on_view_tab(idx)
    local n = tonumber(idx) or 0
    F.switch_view(n)
end

function on_open_visualizer()
    F.switch_view(3)
end

function on_search_input(text)
    S.search_query = text or ""
    F.refresh_visible_lists()
end

function on_search_submit(text)
    S.search_query = text or ""
    F.refresh_visible_lists()
end

function on_drawer_close()
    S.selected_album = 0
    F.render_albums_view()
end

function on_drawer_play()
    if S.selected_album == 0 then return end
    for i = 1, #S.tracks do
        if S.tracks[i].album_id == S.selected_album then
            F.play_track(i, 0)
            return
        end
    end
end

function on_drawer_shuffle()
    if S.selected_album == 0 then return end
    local list = {}
    local n = 0
    for i = 1, #S.tracks do
        if S.tracks[i].album_id == S.selected_album then
            n = n + 1
            list[n] = i
        end
    end
    if n > 0 then
        S.shuffle = true
        F.play_track(list[F.next_rand(n)], 0)
    end
end

function on_playlist_play()
    local indices = F.playlist_track_indices(S.active_playlist)
    if #indices > 0 then
        F.play_track(indices[1], 0)
    else
        ui_show_toast("This playlist has no songs")
    end
end

function on_playlist_shuffle()
    local indices = F.playlist_track_indices(S.active_playlist)
    if #indices > 0 then
        S.shuffle = true
        F.play_track(indices[F.next_rand(#indices)], 0)
    else
        ui_show_toast("This playlist has no songs")
    end
end

function F.add_and_play_file(path)
    if path == nil or path == "" then return end
    local base = F.basename_of(path)
    for i = 1, #S.tracks do
        if S.tracks[i].path == path then
            if F.play_track(i, 0) then
                ui_show_toast("Playing " .. base)
            else
                ui_show_toast("Could not open audio file: " .. base)
            end
            return
        end
    end
    local ext = F.ext_of(base)
    local codec = F.codec_from_ext(ext) or "Audio"
    local title = F.strip_audio_ext(base)
    local idx = #S.tracks + 1
    S.tracks[idx] = {
        id = S.next_track_id,
        synth_idx = -1,
        album_id = 0,
        track_no = idx,
        title = title,
        artist = "Local File",
        album = "Local Audio Files",
        duration_ms = 180000,
        genre = codec .. " Audio",
        kind = "file",
        codec_hint = codec,
        path = path,
        fav = false,
    }
    if not F.play_track(idx, 0) then
        S.tracks[idx] = nil
        ui_show_toast("Could not open audio file: " .. base)
        return
    end
    S.next_track_id = S.next_track_id + 1
    F.bind_track_handlers(idx)
    F.refresh_visible_lists()
    ui_show_toast("Playing " .. base)
end

function F.pretty_title(name)
    local s = F.strip_audio_ext(name)
    local out = {}
    local n = string.len(s)
    for i = 1, n do
        local ch = string.sub(s, i, i)
        if ch == "-" or ch == "_" then
            out[#out + 1] = " "
        else
            out[#out + 1] = ch
        end
    end
    return table.concat(out)
end

function F.scan_music_folder()
    if ui_list_dir == nil then return end
    local raw = ui_list_dir("/Home/Music")
    if type(raw) ~= "table" then return end
    local names = {}
    for i = 1, #raw do
        local ent = raw[i]
        if type(ent) == "table" and not ent.is_dir and ent.name ~= nil and ent.name ~= "" then
            local ext = F.ext_of(ent.name)
            if F.codec_from_ext(ext) ~= nil then
                names[#names + 1] = ent.name
            end
        end
    end
    -- Insertion sort alphabetically
    for i = 2, #names do
        local key, j = names[i], i - 1
        while j >= 1 and string.lower(key) < string.lower(names[j]) do
            names[j + 1] = names[j]
            j = j - 1
        end
        names[j + 1] = key
    end
    for i = 1, #names do
        local fname = names[i]
        local full = "/Home/Music/" .. fname
        local exists = false
        for k = 1, #S.tracks do
            if S.tracks[k].path == full then
                exists = true
                break
            end
        end
        if not exists then
            local ext = F.ext_of(fname)
            local codec = F.codec_from_ext(ext) or "Audio"
            local idx = #S.tracks + 1
            S.tracks[idx] = {
                id = S.next_track_id,
                synth_idx = -1,
                album_id = 0,
                track_no = i,
                title = F.pretty_title(fname),
                artist = "Ruby Studio",
                album = "/Home/Music (" .. codec .. ")",
                duration_ms = 30000,
                genre = codec .. " Audio",
                kind = "file",
                codec_hint = codec,
                path = full,
                fav = false,
            }
            S.next_track_id = S.next_track_id + 1
            F.bind_track_handlers(idx)
        end
    end
end

function on_open_wav()
    local title = "Open Audio File (MP3, FLAC, Ogg, Opus, QOA, AIFF, AU, WAV)"
    if ui_show_file_chooser ~= nil then
        ui_show_file_chooser("open", "/Home/Music", "", "on_wav_chosen", title)
    elseif app ~= nil and app.pick_file ~= nil then
        local chosen = app:pick_file("/Home/Music")
        if chosen ~= nil and chosen ~= "" then
            on_wav_chosen(chosen)
        end
    end
end

function on_wav_chosen(path)
    F.add_and_play_file(path)
end

function on_track_menu_action(action_id)
    local idx = S.ctx_track_idx
    local t = S.tracks[idx]
    if t == nil then return end
    if action_id == "play_now" then
        F.play_track(idx, 0)
    elseif action_id == "play_next" then
        local nq = { idx }
        for i = 1, #S.queue do nq[i + 1] = S.queue[i] end
        S.queue = nq
        F.render_queue_popover()
        ui_show_toast("Playing next: " .. t.title)
    elseif action_id == "add_queue" then
        S.queue[#S.queue + 1] = idx
        F.render_queue_popover()
        ui_show_toast("Added to Up Next: " .. t.title)
    elseif action_id == "fav" then
        F.toggle_favorite(idx)
    end
end

function on_tick()
    if not S.playing then
        F.stop_timer()
        return
    end
    S.tick_phase = S.tick_phase + 1

    local t = S.tracks[S.current_idx]
    if t == nil then return end

    local synced = false
    local engine_eof = false
    local st = nil
    if audio_status ~= nil then
        st = audio_status()
        if type(st) == "table" then
            local dur = st.duration_ms
            if dur == nil or dur <= 0 then dur = st.dur_ms end
            if dur ~= nil and dur > 0 then
                t.duration_ms = dur
                S.has_real_dur = true
            end
            if st.pos_ms ~= nil and st.pos_ms >= 0 then
                S.pos_ms = st.pos_ms
                synced = true
            end
            local tele = F.audio_telemetry(st)
            if tele ~= S.last_telemetry then
                S.last_telemetry = tele
                F.update_status_bar()
                F.update_visualizer_hero()
            end
            -- Engine stopped (natural EOF, VBR/ID3 end, truncated or unknown-duration file)
            if st.playing == false then
                engine_eof = true
                if S.pos_ms > 0 and not S.has_real_dur then
                    t.duration_ms = S.pos_ms
                end
            end
        end
    end
    if not synced then
        S.pos_ms = S.pos_ms + C.TICK_MS
    end

    local ended = engine_eof or (S.has_real_dur and t.duration_ms > 0 and S.pos_ms >= t.duration_ms)
    if ended then
        if S.repeat_mode == 2 then
            F.play_track(S.current_idx, 0)
        elseif S.repeat_mode == 1 or S.shuffle or #S.queue > 0 or S.current_idx < #S.tracks then
            F.play_track(F.pick_next_index(), 0)
        else
            S.pos_ms = 0
            S.playing = false
            S.started = false
            if audio_stop ~= nil then audio_stop() end
            F.stop_timer()
            F.reset_visualizer_idle()
            F.update_transport_ui()
        end
        return
    end

    F.update_time_ui()
    F.update_visualizer_frame(st)
end

function on_resize(w, h)
    if h ~= nil and h <= 160 and not S.mini_mode then
        F.apply_mini_layout(true)
    elseif h ~= nil and h > 220 and S.mini_mode then
        F.apply_mini_layout(false)
    end
end

function on_key(key, mods)
    local k = string.lower(key or "")
    local m = mods or 0
    local ctrl = (math.floor(m / 4) % 2) == 1

    if ctrl and k == "m" then
        on_toggle_mini()
    elseif ctrl and k == "o" then
        on_open_wav()
    elseif ctrl and k == "u" then
        on_toggle_queue()
    elseif ctrl and k == "f" then
        if S.mini_mode then on_toggle_mini() end
        ui_focus("hdr-search")
    elseif ctrl and k == "1" then
        F.switch_view(0)
    elseif ctrl and k == "2" then
        F.switch_view(1)
    elseif ctrl and k == "3" then
        F.switch_view(2)
    elseif ctrl and k == "4" then
        F.switch_view(3)
    elseif (not ctrl) and k == "space" then
        on_play_pause()
    elseif (not ctrl) and k == "left" then
        on_prev()
    elseif (not ctrl) and k == "right" then
        on_next()
    elseif (not ctrl) and k == "m" then
        on_toggle_mute()
    elseif k == "escape" then
        if ui_is_popover_open ~= nil and ui_is_popover_open() then
            ui_hide_popover()
        elseif S.selected_album > 0 then
            on_drawer_close()
        end
    end
end

-- ---- Static Handler Registration & Startup ----

for i = 1, #S.tracks do
    F.bind_track_handlers(i)
end

for i = 1, #C.ALBUMS do
    local alb_id = C.ALBUMS[i].id
    _G["on_album_card_" .. tostring(alb_id)] = function()
        if S.selected_album == alb_id then
            S.selected_album = 0
        else
            S.selected_album = alb_id
        end
        F.render_albums_view()
    end
end

for i = 1, #C.PLAYLISTS do
    local pl_id = C.PLAYLISTS[i].id
    _G["on_select_playlist_" .. tostring(i)] = function()
        S.active_playlist = pl_id
        F.render_playlists_view()
    end
end

function on_init()
    F.scan_music_folder()
    F.apply_audio_volume()
    F.update_transport_ui()
    F.refresh_visible_lists()
    F.reset_visualizer_idle()
    F.render_queue_popover()
    if ui_launch_args ~= nil then
        local arg = ui_launch_args()
        if type(arg) == "string" and arg ~= "" then
            F.add_and_play_file(arg)
        end
    end
end

on_init()
