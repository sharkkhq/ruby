-- user/remote/scenarios/vapor_transport_faults.lua
-- Harsh RDES1 transport & reconnect resilience test for Tier 2 VAPOR-Swarm.
-- Hammers live remote.exe + porygon.exe across slow-reader pacing, ACK starvation,
-- abrupt mid-drag TCP drop (verifying REMOTE_INPUT_RELEASE_ALL!), and reconnect storms.

local s = assert(desktop.connect(), "connect failed")
assert(s:wait_idle(), "initial wait_idle failed")
s:assert_invariants()

-- 1. Slow-reader congestion (1 KiB chunks + 2 ms pacing) across Multitasking View transitions
assert(s:set_fault({ slow_chunk = 1024, slow_delay_ms = 2, ack_delay_ms = 8, hold_ack = false }))
assert(s:key(desktop.KEY.S, desktop.MOD.SUPER), "Super+S enter failed")
assert(s:wait_idle(), "wait_idle enter failed under congestion")
assert(s:key(desktop.KEY.S, desktop.MOD.SUPER), "Super+S exit failed")
assert(s:wait_idle(), "wait_idle exit failed under congestion")
assert(s:set_fault({}))
local st1 = assert(s:state())
assert(st1.fault_recv_chunks > 0, "expected paced slow-read chunks")
s:assert_invariants()

-- 2. ACK starvation + superseded-frame coalescing
assert(s:set_fault({ hold_ack = true }))
for i = 1, 6 do
    assert(s:click(48, 14), "click during ACK starvation failed")
    desktop.sleep_ms(15)
end
assert(s:key(desktop.KEY.ESC))
assert(s:set_fault({ hold_ack = false }), "releasing held ACK failed")
assert(s:wait_idle())
s:assert_invariants()

-- 3. Abrupt mid-drag TCP drop & capture/grab hygiene
local win = s:find_window("Welcome") or s:find_window("Terminal")
if win ~= nil then
    local ax = win.x + (win.w // 2)
    local ay = win.y + 16
    assert(s:move(ax, ay))
    assert(s:button(1, true))
    desktop.sleep_ms(25)
    assert(s:move(ax + 24, ay + 12))
end
s:drop_tcp()
desktop.sleep_ms(40)

assert(s:reconnect(), "reconnect after abrupt drop failed")
assert(s:wait_idle())
local st_post = assert(s:state())
assert(st_post.capture_id == 0, "stuck capture_id after abrupt TCP drop: " .. tostring(st_post.capture_id))
s:assert_invariants()

-- 4. Rapid reconnect storm (4 cycles) + clipboard health check
for i = 1, 4 do
    s:drop_tcp()
    desktop.sleep_ms(20)
    assert(s:reconnect(), "reconnect storm failed at iter " .. tostring(i))
end
assert(s:wait_idle())
assert(s:clipboard_set("VAPOR-POST-FAULT-OK"), "post-fault clipboard_set failed")
assert(s:clipboard_get() == "VAPOR-POST-FAULT-OK", "post-fault clipboard_get mismatch")
s:assert_invariants()
s:close()
print("[VAPOR-TRANSPORT-FAULTS PASS] chunks=" .. tostring(st1.fault_recv_chunks) .. " capture=0 storm=4/4")
