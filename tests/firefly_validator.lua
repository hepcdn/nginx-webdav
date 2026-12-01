-- Firefly validator (stream content_by_lua): receive one firefly datagram,
-- validate it independently of the emitter's own code, and log a verdict.
-- Loaded from /validator.conf (stream 10514/udp) in the validator container.
--
-- Checks performed (each failure => one FIREFLY-INVALID error-log line):
--   * RFC5424 prefix shape (when present) and JSON payload
--   * SciTags schema v1.0.0: version, flow-lifecycle, flow-id, context,
--     optional usage — types, enums, ranges, ISO-8601 stamps,
--     end-time present (and not before start-time) on state=end
--   * lifecycle pairing per flow key: start opens a flow, ongoing/end
--     require an open flow, end closes it (no end-without-start, no
--     duplicate start — D2 says every start has exactly one end)
--   * usage monotonicity: end counters never regress below start counters

local cjson = require "cjson.safe"
local dict = ngx.shared.ff

local ISO = "^%d%d%d%d%-%d%d%-%d%dT%d%d:%d%d:%d%d"
local STATES = { ["start"] = true, ongoing = true, ["end"] = true }
local AFIS = { ipv4 = true, ipv6 = true }
local PROTOS = { tcp = true, udp = true }

local function invalid(reason, raw)
    dict:incr("invalid", 1, 0)
    ngx.log(ngx.ERR, "FIREFLY-INVALID: ", reason,
            " | raw=", tostring(raw):sub(1, 400))
end

local function is_int(v)
    return type(v) == "number" and v >= 0 and math.floor(v) == v
end

local function check_iso(s)
    return type(s) == "string" and s:match(ISO) ~= nil
end

local function validate(raw)
    local brace = raw:find("{", 1, true)
    if not brace then return nil, "no JSON payload" end
    if brace > 1 and raw:sub(1, 6) ~= "<134>1" then
        return nil, "malformed syslog prefix: " .. raw:sub(1, 24)
    end
    local ff, jerr = cjson.decode(raw:sub(brace))
    if not ff then return nil, "json: " .. tostring(jerr) end

    if ff.version ~= 1 then return nil, "version ~= 1" end
    local lc, fid, ctx = ff["flow-lifecycle"], ff["flow-id"], ff.context
    for name, t in pairs({ ["flow-lifecycle"] = lc, ["flow-id"] = fid,
                           context = ctx }) do
        if type(t) ~= "table" then return nil, "missing " .. name end
    end

    if not STATES[lc.state] then return nil, "bad state: " .. tostring(lc.state) end
    if not check_iso(lc["start-time"]) then return nil, "bad start-time" end
    if not check_iso(lc["current-time"]) then return nil, "bad current-time" end
    if lc.state == "end" then
        if not check_iso(lc["end-time"]) then return nil, "end without end-time" end
        -- both stamps are the same UTC format: lexicographic == chronological
        if lc["end-time"] < lc["start-time"] then
            return nil, "end-time before start-time"
        end
    end

    if not AFIS[fid.afi] then return nil, "bad afi: " .. tostring(fid.afi) end
    if not PROTOS[fid.protocol] then return nil, "bad protocol" end
    for _, k in ipairs({ "src-ip", "dst-ip" }) do
        if type(fid[k]) ~= "string" or fid[k] == "" then return nil, "bad " .. k end
    end
    for _, k in ipairs({ "src-port", "dst-port" }) do
        if not is_int(fid[k]) or fid[k] < 1 or fid[k] > 65535 then
            return nil, "bad " .. k
        end
    end

    if not is_int(ctx["experiment-id"]) then return nil, "bad experiment-id" end
    if not is_int(ctx["activity-id"]) then return nil, "bad activity-id" end
    if type(ctx.application) ~= "string"
       or ctx.application:sub(1, 13) ~= "hepcdn-nginx/" then
        return nil, "bad application"
    end

    local usage = ff.usage
    if usage ~= nil then
        if type(usage) ~= "table" then return nil, "usage not a table" end
        for _, k in ipairs({ "sent", "received" }) do
            if usage[k] ~= nil and not is_int(usage[k]) then
                return nil, "bad usage." .. k
            end
        end
    end

    -- lifecycle pairing + monotonicity, keyed by the flow's 5-tuple
    local key = table.concat({ fid.protocol, fid["src-ip"], fid["src-port"],
                               fid["dst-ip"], fid["dst-port"] }, "|")
    if lc.state == "start" then
        if dict:get("st_" .. key) then
            return nil, "duplicate start for flow " .. key
        end
        local u = usage or {}
        local ok, derr = dict:set("st_" .. key,
                                  (u.sent or 0) .. "/" .. (u.received or 0))
        if not ok then return nil, "dict: " .. tostring(derr) end
        dict:incr("open", 1, 0)
    else
        local base = dict:get("st_" .. key)
        if not base then
            return nil, lc.state .. " without start for flow " .. key
        end
        if usage and usage.sent and usage.received then
            local bs, br = base:match("^(%d+)/(%d+)$")
            if bs and br and (usage.sent < tonumber(bs)
                              or usage.received < tonumber(br)) then
                return nil, "usage regressed for flow " .. key
            end
        end
        if lc.state == "end" then
            dict:delete("st_" .. key)
            dict:incr("open", -1, 0)
        end
    end

    return {
        state = lc.state, proto = fid.protocol,
        src = fid["src-ip"] .. ":" .. fid["src-port"],
        dst = fid["dst-ip"] .. ":" .. fid["dst-port"],
        exp = ctx["experiment-id"], act = ctx["activity-id"],
        sent = usage and usage.sent or "-",
        recv = usage and usage.received or "-",
    }
end

local sock, serr = ngx.req.socket(true)
if not sock then return invalid("no socket: " .. tostring(serr)) end
local data, rerr = sock:receive()
if not data then return invalid("receive: " .. tostring(rerr)) end

local v, verr = validate(data)
if not v then return invalid(verr, data) end

dict:incr("ok", 1, 0)
ngx.log(ngx.WARN, "FIREFLY-OK state=", v.state, " proto=", v.proto,
        " src=", v.src, " dst=", v.dst, " exp=", v.exp, " act=", v.act,
        " sent=", v.sent, " recv=", v.recv,
        " open=", dict:get("open") or 0)
