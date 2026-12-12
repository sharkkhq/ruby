-- user/remote/scenarios/diff_arches.lua
-- Kahlua-scripted Differential Architecture Testing across x86_64 and aarch64
-- Usage: remote-tool run user/remote/scenarios/diff_arches.lua -- <port_a> <port_b>

local port_a = tonumber(arg[1]) or 17080
local port_b = tonumber(arg[2]) or 17081

local a = assert(desktop.connect("127.0.0.1", port_a), "failed to connect to arch A on port " .. tostring(port_a))
local b = assert(desktop.connect("127.0.0.1", port_b), "failed to connect to arch B on port " .. tostring(port_b))

local ops = {
    { op = "click", x = 54, y = 14 },
    { op = "key", code = desktop.KEY.ESC },
    { op = "key", code = desktop.KEY.S, mods = desktop.MOD.SUPER },
    { op = "key", code = desktop.KEY.ESC },
    { op = "click", x = 350, y = 195 },
    { op = "drag", x0 = 520, y0 = 195, x1 = 560, y1 = 225, steps = 6 },
    { op = "scroll", x = 512, y = 384, dy = -2 },
    { op = "click", x = 54, y = 14 },
    { op = "key", code = desktop.KEY.ESC },
    { op = "release_all" },
}

local ok, report = desktop.diff(a, b, ops, { converge_retries = 10 })
a:close()
b:close()

if not ok then
    error(string.format(
        "arch divergence at step=%s inv_a=%s inv_b=%s hash_a=%s hash_b=%s",
        tostring(report.step), tostring(report.inv_a), tostring(report.inv_b),
        tostring(report.hash_a), tostring(report.hash_b)
    ))
end

print(string.format(
    "[KAHLUA DIFF PASS] steps=%d hashes_matched=%d final_hash=%s",
    report.steps, report.hashes_matched, string.sub(report.final_hash, 1, 16)
))
