-- user/remote/scenarios/minimize_demo.lua
-- Demonstrates failure trace minimization (Zeller's ddmin) in Kahlua:
--   1. Offline: reduces a 1000-op sequence with 3 scattered failure triggers -> exact 3 ops
--   2. Live (when `-- live` passed): reduces a noisy 16-op desktop sequence -> minimal 1-op trigger

-- Part 1: 1000-op deterministic ddmin benchmark
local big_ops = {}
for i = 1, 1000 do
    big_ops[i] = { idx = i, op = "noop" }
end
local min_big, probes_big = desktop.minimize(big_ops, function(sub)
    local h1, h2, h3 = false, false, false
    for _, o in ipairs(sub) do
        if o.idx == 117 then h1 = true
        elseif o.idx == 542 then h2 = true
        elseif o.idx == 889 then h3 = true end
    end
    return h1 and h2 and h3
end)
assert(#min_big == 3, "expected 3 minimal ops, got " .. tostring(#min_big))
assert(min_big[1].idx == 117 and min_big[2].idx == 542 and min_big[3].idx == 889, "wrong minimized indices")

-- Part 2: Optional live desktop minimization (find smallest sequence that opens Wingull popover)
if arg[1] == "live" then
    local s = assert(desktop.connect(), "connect failed")
    local live_ops = {
        { op = "scroll", x = 512, y = 384, dy = -1 },
        { op = "move", x = 200, y = 200 },
        { op = "key", code = desktop.KEY.TAB },
        { op = "scroll", x = 512, y = 384, dy = 1 },
        { op = "click", x = 54, y = 14 }, -- single true trigger!
        { op = "move", x = 100, y = 100 },
        { op = "scroll", x = 512, y = 384, dy = -2 },
        { op = "move", x = 300, y = 300 },
    }
    local min_live, probes_live = desktop.minimize(live_ops, function(sub)
        -- Reset desktop baseline (close popover & release grabs) before each candidate
        s:release_all()
        s:key(desktop.KEY.ESC)
        s:wait_idle()
        desktop.sleep_ms(30)
        for _, op in ipairs(sub) do
            s:run_op(op)
        end
        s:wait_idle()
        desktop.sleep_ms(40)
        local wg = s:find_window("Wingull")
        return wg ~= nil and wg.h > 100
    end)
    -- Clean up popover
    s:key(desktop.KEY.ESC)
    s:wait_idle()
    s:close()
    assert(#min_live == 1 and min_live[1].op == "click" and min_live[1].x == 54, "live ddmin failed to isolate click(54,14)")
    print(string.format(
        "[KAHLUA MINIMIZE PASS] offline=1000->%d (%d probes) live=%d->%d (%d probes, trigger=%s(%d,%d))",
        #min_big, probes_big, #live_ops, #min_live, probes_live, min_live[1].op, min_live[1].x, min_live[1].y
    ))
else
    print(string.format("[KAHLUA MINIMIZE PASS] offline=1000->%d (%d probes)", #min_big, probes_big))
end
