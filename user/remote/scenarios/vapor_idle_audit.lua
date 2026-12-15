-- user/remote/scenarios/vapor_idle_audit.lua
-- Live bare-metal 0% Idle CPU proof for Tier 2 VAPOR-Swarm.
-- Triggers animations + popover + screenshot, waits for idle, sleeps 1.5s quietly,
-- and asserts that Porygon emits ZERO spurious frames during quiet idle (no runaway timers!).

assert(desktop.wait_idle(), "initial wait_idle failed")
desktop.assert_invariants()

-- Trigger animations & dismiss cleanly so all animation tracks MUST disarm!
assert(desktop.click(48, 14), "Wingull open failed")
desktop.sleep_ms(80)
assert(desktop.wait_idle())
assert(desktop.key(desktop.KEY.ESC), "Wingull ESC failed")
desktop.sleep_ms(160)
assert(desktop.wait_idle())

-- Snapshot quiescent frame_seq
local st_q0 = assert(desktop.state(), "quiescent state 0 failed")
assert(st_q0.anim_active == false, "anim_active still true after wait_idle!")
assert(st_q0.overview == false, "overview stuck active")
assert(st_q0.locked == false, "unexpectedly locked")

-- Quiet idle window: 1.5 seconds with ZERO user input!
desktop.sleep_ms(1500)

local st_q1 = assert(desktop.state(), "quiescent state 1 failed")
assert(st_q1.anim_active == false, "anim_active spuriously woke during quiet idle!")
local delta = st_q1.frame_seq - st_q0.frame_seq
-- Allow at most 1 clock-minute boundary tick during 1.5s quiet window; >2 frames = runaway timer spin!
assert(delta <= 2, "0% IDLE CPU BREACH: frame_seq advanced by " .. tostring(delta) .. " during 1.5s quiet idle!")
desktop.assert_invariants()
desktop.close()
print("[VAPOR-IDLE-AUDIT PASS] quiet_1500ms_frames=" .. tostring(delta) .. " anim_active=false")
