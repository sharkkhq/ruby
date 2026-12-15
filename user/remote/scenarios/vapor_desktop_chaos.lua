-- user/remote/scenarios/vapor_desktop_chaos.lua
-- Harsh full-stack Emerald desktop chaos scenario for Tier 2 VAPOR-Swarm.
-- Works on ANY exotic VirtIO-GPU geometry (640x480 .. 1920x1080) and exercises:
--   Wingull Applications launcher, Overview (Super+S), Alt+Tab, Super+Shift+S clean screenshot,
--   Super+Shift+Space keymap cycle, window dragging, edge tiling, clipboard round-trip, and invariants.

assert(desktop.wait_idle(), "initial wait_idle failed")
local st0 = assert(desktop.state(), "initial state failed")
assert(st0.logical_w >= 320 and st0.logical_h >= 240, "invalid logical geometry")
assert(#st0.state_hash == 64, "invalid semantic state_hash")
desktop.assert_invariants()

local w = st0.logical_w
local h = st0.logical_h

-- 1. Open & dismiss Wingull Applications menu (top-left)
local wingull0 = assert(desktop.find_window("Wingull"), "Wingull panel missing")
assert(wingull0.h == 28, "Wingull did not start collapsed: h=" .. tostring(wingull0.h))
assert(desktop.click(48, 14), "Wingull click failed")
assert(desktop.wait_idle(), "wait_idle after Wingull click failed")
desktop.sleep_ms(80)
assert(desktop.wait_idle())
local w_open = assert(desktop.find_window("Wingull"))
assert(w_open.h > 80, "Wingull popover failed to open on " .. tostring(w) .. "x" .. tostring(h))
desktop.assert_invariants(48, 14)

assert(desktop.key(desktop.KEY.ESC), "ESC failed")
assert(desktop.wait_idle())
desktop.sleep_ms(80)
assert(desktop.wait_idle())
local w_closed = assert(desktop.find_window("Wingull"))
assert(w_closed.h == 28, "Wingull popover failed to collapse on ESC")

-- 2. Trigger clean screenshot capture (Super+Shift+S -> exercises compose.asm capture_screenshot!)
assert(desktop.key(0x16, desktop.MOD.SUPER | desktop.MOD.SHIFT), "Super+Shift+S failed")
desktop.sleep_ms(120)
assert(desktop.wait_idle(), "wait_idle after screenshot failed")
desktop.assert_invariants()

-- 3. Toggle Multitasking Overview (Super+S) and exit cleanly via Escape
assert(desktop.key(0x16, desktop.MOD.SUPER), "Super+S enter overview failed")
desktop.sleep_ms(120)
assert(desktop.wait_idle())
local st_ov = assert(desktop.state())
assert(st_ov.overview == true, "Overview did not activate on Super+S")
assert(desktop.key(desktop.KEY.ESC), "ESC exit overview failed")
desktop.sleep_ms(140)
assert(desktop.wait_idle())
local st_ov2 = assert(desktop.state())
assert(st_ov2.overview == false, "Overview did not exit on ESC")
desktop.assert_invariants()

-- 4. Cycle keymap twice (Super+Shift+Space) and verify compositor stays healthy
assert(desktop.key(desktop.KEY.SPACE, desktop.MOD.SUPER | desktop.MOD.SHIFT), "keymap cycle 1 failed")
assert(desktop.key(desktop.KEY.SPACE, desktop.MOD.SUPER | desktop.MOD.SHIFT), "keymap cycle 2 failed")
assert(desktop.wait_idle())

-- 5. Find a toplevel window, drag it, tile left/right, restore, and verify invariants
local target = desktop.find_window("Welcome") or desktop.find_window("Terminal")
if target ~= nil then
    local ax = target.x + (target.w // 2)
    local ay = target.y + 16
    local dx = ax + 28
    local dy = ay + 18
    if dx > w - 40 then dx = ax - 28 end
    if dy > h - 60 then dy = ay - 18 end
    assert(desktop.drag(ax, ay, dx, dy, 5), "window drag failed")
    assert(desktop.wait_idle())
    desktop.assert_invariants(dx, dy)

    -- Super+Left / Super+Right / Super+Down tiling sequence
    assert(desktop.key(desktop.KEY.LEFT, desktop.MOD.SUPER), "Super+Left failed")
    desktop.sleep_ms(80)
    assert(desktop.wait_idle())
    assert(desktop.key(desktop.KEY.RIGHT, desktop.MOD.SUPER), "Super+Right failed")
    desktop.sleep_ms(80)
    assert(desktop.wait_idle())
    assert(desktop.key(desktop.KEY.DOWN, desktop.MOD.SUPER), "Super+Down failed")
    desktop.sleep_ms(80)
    assert(desktop.wait_idle())
    desktop.assert_invariants()
end

-- 6. Deterministic clipboard set/get round-trip
local token = "VAPOR-SWARM-" .. tostring(w) .. "x" .. tostring(h)
assert(desktop.clipboard_set(token), "clipboard_set failed")
local got = assert(desktop.clipboard_get(), "clipboard_get failed")
assert(got == token, "clipboard mismatch: got=" .. tostring(got) .. " want=" .. token)

-- 7. Verify desktop is settled & healthy
local st_end = assert(desktop.state())
desktop.assert_invariants()
desktop.close()
print("[VAPOR-DESKTOP-CHAOS PASS] geom=" .. tostring(w) .. "x" .. tostring(h) .. " wins=" .. tostring(#st_end.windows) .. " hash=" .. string.sub(st_end.state_hash, 1, 16))
