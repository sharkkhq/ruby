-- user/remote/scenarios/smoke_desktop.lua
-- General Desktop Control API smoke scenario (run via: remote-tool run user/remote/scenarios/smoke_desktop.lua --port <p>)

assert(desktop.wait_idle(), "initial wait_idle failed")
local st0 = assert(desktop.state(), "initial state failed")
assert(st0.logical_w == 1024 and st0.logical_h == 768, "unexpected logical geometry")
assert(#st0.state_hash == 64, "invalid semantic state_hash length")
desktop.assert_invariants()

local wingull0 = assert(desktop.find_window("Wingull"), "Wingull panel not found")
assert(wingull0.h == 28, "expected collapsed Wingull height 28, got " .. tostring(wingull0.h))

-- 1. Open Wingull Applications popover & verify semantic state hash changes
assert(desktop.click(54, 14), "click Wingull failed")
assert(desktop.wait_idle(), "wait_idle after Wingull click failed")
desktop.sleep_ms(60)
assert(desktop.wait_idle())
local st_pop = assert(desktop.state())
local wingull_open = assert(desktop.find_window("Wingull"))
assert(wingull_open.h > 100, "Wingull popover did not expand")
assert(st_pop.state_hash ~= st0.state_hash, "state_hash did not change when popover opened")
desktop.assert_invariants(54, 14)

-- 2. Dismiss popover via Escape & verify clean collapse
assert(desktop.key(desktop.KEY.ESC), "ESC key failed")
assert(desktop.wait_idle())
desktop.sleep_ms(60)
assert(desktop.wait_idle())
local wingull_closed = assert(desktop.find_window("Wingull"))
assert(wingull_closed.h == 28, "Wingull popover did not collapse on ESC")

-- 3. Focus & drag a visible normal window by (+32, +16) and verify exact move + hash change
local win = desktop.find_window("Welcome") or desktop.find_window("Terminal")
assert(win ~= nil, "no normal window found to drag")
local old_x, old_y = win.x, win.y
local h_before = assert(desktop.state_hash())
local ax = old_x + (win.w // 2)
local ay = old_y + 16
assert(desktop.drag(ax, ay, ax + 32, ay + 16, 6), "window drag failed")
assert(desktop.wait_idle())
local win_after = assert(desktop.find_window(win.title))
assert(win_after.x ~= old_x or win_after.y ~= old_y, "window did not move after drag")
assert(desktop.state_hash() ~= h_before, "state_hash did not reflect moved window")
desktop.assert_invariants(ax + 32, ay + 16)

-- 4. Clipboard round-trip over RDES1
assert(desktop.clipboard_set("Kahlua-RDES1-OK"), "clipboard_set failed")
local clip = assert(desktop.clipboard_get(), "clipboard_get failed")
assert(clip == "Kahlua-RDES1-OK", "clipboard mismatch: " .. tostring(clip))

desktop.close()
print("[KAHLUA SMOKE PASS] windows=" .. tostring(#st0.windows) .. " hash=" .. string.sub(desktop.state_hash(), 1, 16) .. " clip=OK")
desktop.close()
