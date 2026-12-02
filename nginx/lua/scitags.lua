-- SciTags firefly emitter (design: docs/design/scitags-fireflies.md)
--
-- Pure-Lua, event-loop-safe implementation of SciTags flow labelling:
-- * request phases emit start/end fireflies and NEVER perform name resolution
--   (collector IPs are resolved in worker-timer context only, per D4);
-- * fireflies are fire-and-forget UDP (pcall'd everywhere; telemetry failure
--   never affects a data-plane transfer, per D3);
-- * flows are per-CONNECTION (D2, revised after review: HTTP keepalive
--   connections get exactly one start/end pair; the end is emitted once the
--   connection goes idle), not per-request,
--
-- Wire format: SciTags firefly schema v1.0.0
-- (https://scitags.org/schemas/v1.0.0/firefly.schema.json, as documented in
-- scitags/flowd-go backends/fireflyb/README.md), optionally RFC 5424 syslog
-- framed, UDP port 10514.
local M = { _VERSION = "0.1" }

local ffi = require("ffi")
local cjson = require("cjson.safe")
local config = require("config")

local ngx = ngx

local FIREFLY_PORT_DEFAULT = 10514
local FLOW_TTL = 6 * 3600 -- shared-dict lifetime of a live-flow record

-- ---------------------------------------------------------------------------
-- worker-local state (one instance per lua_State; the init_worker state owns
-- the timers, request states only touch the shared dict, per the state
-- separation rule)
-- ---------------------------------------------------------------------------
local state = {
    enabled = nil,        -- nil = not yet checked, false = disabled
    -- key -> { last = ts of last request, inflight = running requests,
    --           ongoing = ts of last ongoing-emit } (this worker's flows)
    live = {},
    warned = {},          -- one-shot error log dedupe
    hostname = nil,
}

local function log_once(tag, ...)
    if not state.warned[tag] then
        state.warned[tag] = true
        ngx.log(ngx.ERR, ...)
    end
end

local function cfg()
    local c = config.data.scitags
    if type(c) ~= "table" then return nil end
    return c
end

-- ---------------------------------------------------------------------------
-- D4 guard: cosocket name resolution falls back to a BLOCKING getaddrinfo()
-- when no `resolver` directive is in effect. Emission itself never resolves
-- names, but the registry fetch does; refuse to run enabled without one.
-- ---------------------------------------------------------------------------
local function read_text(path)
    -- Returns file contents, or nil if path is a directory / unreadable.
    -- NB: io.open() succeeds on directories on Linux; the read is what fails.
    local f = io.open(path, "r")
    if not f then return nil end
    local s = f:read("a")
    f:close()
    return s
end

local function has_resolver(text)
    if not text then return false end
    return text:match("^%s*resolver%s") ~= nil
        or text:match("\n%s*resolver%s") ~= nil
end

local function resolver_configured()
    local c = cfg()
    local dirs = (c and c.nginx_conf_paths) or
        { "/etc/nginx/nginx.conf", "/etc/nginx/conf.d" }
    for _, d in ipairs(dirs) do
        local text = read_text(d)
        if text then
            if has_resolver(text) then return true end
        else
            -- not a readable file: try it as a directory of *.conf
            local h = io.popen('ls "' .. d .. '" 2>/dev/null')
            if h then
                for name in h:lines() do
                    if has_resolver(read_text(d .. "/" .. name)) then
                        h:close()
                        return true
                    end
                end
                h:close()
            end
        end
    end
    return false
end

function M.enabled()
    if state.enabled ~= nil then
        return state.enabled
    end
    local c = cfg()
    if not c or c.enabled ~= true then
        state.enabled = false
        return false
    end
    if not resolver_configured() then
        ngx.log(ngx.ERR, "scitags: enabled but no 'resolver' directive found in the ",
                "nginx configuration; disabling scitags to avoid blocking DNS ",
                "fallback (see docs/design/scitags-fireflies.md D4)")
        state.enabled = false
        return false
    end
    state.enabled = true
    return true
end

-- ---------------------------------------------------------------------------
-- small utilities
-- ---------------------------------------------------------------------------
local function afi_of(ip)
    if type(ip) ~= "string" then return nil end
    if ip:find(":") then return "ipv6" end
    if ip:find("^%d+%.%d+%.%d+%.%d+$") then return "ipv4" end
    return nil
end

local function host_of(hostport)
    -- "host:port" -> "host", port  (bracketed IPv6 supported)
    local h, p = hostport:match("^(.*):(%d+)$")
    if not h then return hostport, FIREFLY_PORT_DEFAULT end
    if h:match("^%[.*%]$") then h = h:sub(2, -2) end
    return h, tonumber(p) or FIREFLY_PORT_DEFAULT
end

local function now_iso8601(t)
    t = t or ngx.now()
    local sec = math.floor(t)
    local frac = t - sec
    return os.date("!%Y-%m-%dT%H:%M:%S", sec) ..
           string.format(".%06d+00:00", math.floor(frac * 1000000))
end

local function get_hostname()
    if state.hostname then return state.hostname end
    local h = os.getenv("HOSTNAME")
    if not h or h == "" then
        local f = io.open("/etc/hostname", "r")
        if f then h = f:read("l"); f:close() end
    end
    state.hostname = (h and h ~= "") and h or "localhost"
    return state.hostname
end

-- ---------------------------------------------------------------------------
-- registry (shared dict; fetched in worker-timer context only)
--
-- Accepted shapes (all normalized to the first):
--  * LIVE https://www.scitags.org/api.json (observed 2026-12):
--      { "experiments": [ { "expName": "cms", "expId": 3,
--          "activities": [ { "activityName": "Upload/Download (User)",
--                            "activityId": 20 }, ... ] }, ... ] }
--  * flowd FLOW_MAP_API:
--      { "experiments": { "<name>": <id>, ... },
--        "activities":  { "<experiment-name>": { "<activity>": <id>, ... } } }
--  * arrays of { name=, id= }.
-- Keys are stored LOWERCASED (the live registry spells experiments lowercase:
-- "cms", not "CMS") and lookups lowercase their input.
-- ---------------------------------------------------------------------------
local function lower(s)
    return type(s) == "string" and s:lower() or s
end

-- one entry -> name, id  (handles name/id, expName/expId, activityName/activityId)
local function entry_kv(v)
    if type(v) == "number" then return nil end
    if type(v) ~= "table" then return nil end
    local name = v.name or v.expName or v.activityName
    local id = v.id or v.expId or v.activityId
    if name == nil or id == nil then return nil end
    return name, tonumber(id)
end

-- map { name -> id } | array of entries | nested entry list -> { name -> id }
local function normalize_map(m)
    local out = {}
    if type(m) ~= "table" then return out end
    for _, v in ipairs(m) do
        local name, id = entry_kv(v)
        if name and id then out[lower(name)] = id end
    end
    for k, v in pairs(m) do
        if type(v) == "number" then
            out[lower(k)] = v
        else
            local name, id = entry_kv(v)
            if name and id then out[lower(name)] = id end
        end
    end
    return out
end

local function registry()
    local raw = ngx.shared.scitags:get("registry")
    if type(raw) ~= "string" then return nil end
    local t = cjson.decode(raw)
    if type(t) ~= "table" then return nil end
    return t
end

local function experiment_id(reg, name)
    if not reg then return nil end
    return reg.experiments[lower(name)]
end

local function activity_id(reg, exp_name, act_name)
    if not reg then return nil end
    local per = reg.activities and reg.activities[lower(exp_name)]
    if not per then return nil end
    return per[lower(act_name)]
end

-- ---------------------------------------------------------------------------
-- collector IP cache (D4: request phases emit to IP literals ONLY)
-- ---------------------------------------------------------------------------
local function set_collector_ips(list)
    ngx.shared.scitags:set("collector_ips", cjson.encode(list))
end

function M.collector_ips()
    local raw = ngx.shared.scitags:get("collector_ips")
    if type(raw) ~= "string" then return {} end
    local t = cjson.decode(raw)
    if type(t) ~= "table" then return {} end
    return t
end

function M.refresh_collector_ips(premature)
    if premature or not M.enabled() then return end
    local resolver_ok, Resolver = pcall(require, "resty.dns.resolver")
    if not resolver_ok then
        log_once("dns_lib", "scitags: resty.dns.resolver unavailable: ", Resolver)
        return
    end
    local c = cfg()
    local ns_host, ns_port = host_of(c.nameserver or "127.0.0.1:5353")
    local r, err = Resolver:new({
        -- NB: this bundled resolver version indexes nameservers positionally
        nameservers = { { ns_host, ns_port } },
        timeout = 2000,
        no_random = true,
    })
    if not r then
        log_once("dns_new", "scitags: cannot create DNS resolver: ", err)
        return
    end
    local out = {}
    local seen = {}
    for _, target in ipairs(c.collectors or {}) do
        local host, port = host_of(target)
        if afi_of(host) then
            out[#out + 1] = { ip = host, port = port }
        else
            for _, qtype in ipairs({ "A", "AAAA" }) do
                local answers, qerr = r:query(host, { qtype = r[qtype] })
                if answers then
                    for _, a in ipairs(answers) do
                        if (a.qtype == r.A or a.qtype == r.AAAA) and a.address
                           and not seen[host .. a.address] then
                            seen[host .. a.address] = true
                            out[#out + 1] = { ip = a.address, port = port }
                        end
                    end
                else
                    ngx.log(ngx.WARN, "scitags: DNS ", qtype, " lookup of collector ",
                            host, " failed: ", qerr)
                end
            end
        end
    end
    if #out > 0 then
        set_collector_ips(out)
    else
        log_once("no_ips", "scitags: enabled but no collector addresses resolved; ",
                 "fireflies are skipped until resolution succeeds")
    end
end

function M.refresh_registry(premature)
    if premature or not M.enabled() then return end
    local c = cfg()
    local url = c.registry_url
    if type(url) ~= "string" or url == "" then
        log_once("no_reg", "scitags: scitags.registry_url is not set; ",
                 "fireflies cannot encode experiment/activity ids")
        return
    end
    local ok, http = pcall(require, "resty.http")
    if not ok then
        log_once("http_lib", "scitags: resty.http unavailable: ", http)
        return
    end
    local httpc = http.new()
    httpc:set_timeouts(5000, 5000, 10000)
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Accept"] = "application/json",
            ["User-Agent"] = "hepcdn-nginx/" .. tostring(config.data.server_version),
        },
    })
    if not res then
        log_once("reg_fetch", "scitags: registry fetch from ", url, " failed: ", err,
                 " (keeping cached registry if present)")
        return
    end
    if res.status ~= 200 then
        log_once("reg_status", "scitags: registry fetch status ", res.status)
        return
    end
    local doc = cjson.decode(res.body)
    if type(doc) ~= "table" or type(doc.experiments) ~= "table" then
        log_once("reg_shape", "scitags: registry document has unexpected shape")
        return
    end
    local experiments = normalize_map(doc.experiments)
    local activities = {}
    -- legacy shape: top-level activities map keyed by experiment name
    for exp, acts in pairs(doc.activities or {}) do
        activities[lower(exp)] = normalize_map(acts)
    end
    -- live shape: activities nested inside each experiment entry
    for _, e in ipairs(doc.experiments) do
        if type(e) == "table" and type(e.activities) == "table" then
            local name = e.expName or e.name
            if name then
                local acts = normalize_map(e.activities)
                local per = activities[lower(name)] or {}
                for k, v in pairs(acts) do per[k] = v end
                activities[lower(name)] = per
            end
        end
    end
    if next(experiments) == nil then
        log_once("reg_shape", "scitags: registry document contains no usable ",
                 "experiment ids (unexpected shape?)")
        return
    end
    local norm = { experiments = experiments, activities = activities }
    local keep = (c.registry_cache_ttl or 24) * 3600
    ngx.shared.scitags:set("registry", cjson.encode(norm), keep + 3600)
    state.warned.reg_fetch = nil
    state.warned.reg_status = nil
    state.warned.reg_shape = nil
end

-- ---------------------------------------------------------------------------
-- firefly build + send (NEVER raises, NEVER resolves names, NEVER blocks)
-- ---------------------------------------------------------------------------
local function syslog_prefix()
    return "<134>1 " .. now_iso8601() .. " " .. get_hostname() ..
           " hepcdn - firefly-json - "
end

local function firefly_payload(state_name, tuple, exp_id, act_id, times, usage)
    return {
        ["version"] = 1,
        ["flow-lifecycle"] = {
            ["state"] = state_name,
            ["start-time"] = times.start,
            ["end-time"] = times["end"],
            ["current-time"] = times.current,
        },
        ["flow-id"] = {
            ["afi"] = tuple.afi,
            ["protocol"] = tuple.proto,
            ["src-ip"] = tuple.src_ip,
            ["src-port"] = tuple.src_port,
            ["dst-ip"] = tuple.dst_ip,
            ["dst-port"] = tuple.dst_port,
        },
        ["usage"] = usage,
        ["context"] = {
            ["experiment-id"] = exp_id,
            ["activity-id"] = act_id,
            ["application"] = "hepcdn-nginx/" .. tostring(config.data.server_version),
        },
    }
end

local function send_raw(ip, port, bytes)
    local sock = ngx.socket.udp()
    if not sock then return false, "no udp socket" end
    sock:settimeout(1000)
    local ok, err = sock:setpeername(ip, port)
    if not ok then
        pcall(function() sock:close() end)
        return false, err
    end
    ok, err = sock:send(bytes)
    pcall(function() sock:close() end)
    return ok, err
end

-- fireflies are world-readable: tuple + ids + counters ONLY (never paths,
-- subjects, tokens or claims)
-- dest_ip: the firefly's "tap en route" target. Callers pass the endpoint
-- that is NOT this server (the WAN peer); D8 usage.sent/received is only
-- meaningful when the copy reaches the remote end of the data flow.
function M.emit(state_name, tuple, exp_id, act_id, times, usage, dest_ip)
    if not M.enabled() then return end
    local c = cfg()
    local payload = firefly_payload(state_name, tuple, exp_id, act_id, times, usage)
    payload["flow-lifecycle"]["end-time"] =
        payload["flow-lifecycle"]["end-time"] or cjson.null
    local body, err = cjson.encode(payload)
    if not body then
        log_once("enc", "scitags: cannot encode firefly: ", err)
        return
    end
    if (c.prepend_syslog ~= false) then
        body = syslog_prefix() .. body
    end

    local function send_body()
        local sent_any = false
        -- collectors (pre-resolved IP literals only)
        for _, entry in ipairs(M.collector_ips()) do
            local ok, serr = send_raw(entry.ip, entry.port, body)
            if not ok then
                log_once("send_c", "scitags: firefly send to collector ",
                         entry.ip, ":", entry.port, " failed: ", serr)
            else
                sent_any = true
            end
        end
        -- the data flow's WAN peer ("tap en route"), D8: all HEPCDN hosts
        -- are R&E peering sites. dest_ip is the NON-local endpoint of the
        -- flow (falling back to tuple.dst_ip only if the caller had no
        -- better idea -- sending to our own address tells us nothing).
        local dest = dest_ip or tuple.dst_ip
        if c.send_to_destination ~= false and afi_of(dest) then
            local ok, derr = send_raw(dest, FIREFLY_PORT_DEFAULT, body)
            if not ok then
                log_once("send_d", "scitags: firefly send to flow destination ",
                         dest, ":", FIREFLY_PORT_DEFAULT, " failed: ", derr)
            else
                sent_any = true
            end
        end
        return sent_any
    end

    -- UDP cosockets are not creatable in filter/log phases (API disabled in
    -- the context of header_filter_by_lua*, log_by_lua*); defer those
    -- datagrams to a zero-delay timer, which has full cosocket access.
    local phase = ngx.get_phase()
    if phase == "log" or phase == "header_filter" or phase == "body_filter" then
        local ok, terr = ngx.timer.at(0, function(premature)
            if not premature then send_body() end
        end)
        if not ok then
            log_once("timer_log", "scitags: cannot defer log-phase firefly send: ", terr)
        end
        return ok
    end
    return send_body()
end

-- ---------------------------------------------------------------------------
-- SciTag resolution (request phase; no I/O beyond the shared dict)
-- ---------------------------------------------------------------------------
local function storage_relpath()
    local ok, fileutil = pcall(require, "fileutil")
    if not ok then return nil end
    local ok2, local_path = pcall(fileutil.get_request_local_path)
    if not ok2 or type(local_path) ~= "string" then return nil end
    local root = config.data.local_path
    if local_path:sub(1, #root) == root then
        return local_path:sub(#root + 2)
    end
    return local_path
end

local function map_experiment_name(reg, res, relpath)
    local c = cfg()
    for _, m in ipairs((c and c.experiment_map) or {}) do
        if type(m) == "table" and m.experiment then
            if m.iss and res and res.iss then
                local a = tostring(res.iss):gsub("/+$", "")
                local b = tostring(m.iss):gsub("/+$", "")
                if a == b then return m.experiment end
            end
            if m.path_prefix and relpath then
                local p = tostring(m.path_prefix):gsub("^/+", ""):gsub("/+$", "")
                local rp = relpath:match("^[^/]+") -- first path segment
                if rp and rp:lower() == p:lower() then return m.experiment end
            end
        end
    end
    return nil
end

-- call from webdav_access.lua right after successful bearer_jwt_verify
function M.annotate(res)
    if not M.enabled() then return end
    local ok, err = pcall(function()
        local reg = registry()
        if not reg then
            log_once("no_regcache", "scitags: registry not yet fetched; ",
                     "flows are not fireflied until it is available")
            return
        end
        local c = cfg()
        local method = ngx.var.request_method
        -- Live SciTags registry has no "download"/"upload" activities; the
        -- canonical one for user data movement is "Upload/Download (User)".
        -- No COPY default: a server-side copy is not a WAN data flow.
        local amap_cfg = c and c.activity_map
        if type(amap_cfg) ~= "table" then amap_cfg = nil end  -- JSON null (cjson.null) is "unset"
        local amap = amap_cfg or
            { GET = "Upload/Download (User)", HEAD = "Upload/Download (User)",
              PUT = "Upload/Download (User)" }
        local act_name = amap[method]
        if not act_name then return end -- DELETE/other: no data flow, no firefly
        local exp_name = map_experiment_name(reg, res, storage_relpath())
        if not exp_name then return end
        local exp_id = experiment_id(reg, exp_name)
        local act_id = exp_id and activity_id(reg, exp_name, act_name)
        if exp_id and not act_id then
            -- every live experiment carries a "default" activity; use it
            -- before failing closed (D3) when the mapped name is unknown
            act_id = activity_id(reg, exp_name, "default")
            if act_id then act_name = "default" end
        end
        if not exp_id or not act_id then
            log_once("act:" .. exp_name .. ":" .. act_name,
                     "scitags: experiment/activity '", exp_name, "/", act_name,
                     "' not in registry; skipping fireflies (fail closed, D3)")
            return
        end
        local meta = {
            exp_id = exp_id,
            act_id = act_id,
            exp_name = exp_name,
            act_name = act_name,
            sent = 0,
            received = 0,
        }
        ngx.ctx.scitags = meta
        -- Internal redirects to the data-plane locations reset ngx.ctx;
        -- carry the registration in a variable that survives them.
        local blob = cjson.encode({ exp = exp_id, act = act_id })
        if blob then
            ngx.var.scitags_meta = blob
        end
    end)
    if not ok then
        ngx.log(ngx.ERR, "scitags: annotate error: ", err)
    end
end

-- ---------------------------------------------------------------------------
-- connection-lifecycle end checks
--
-- Request-phase code may run in a lua_State that is NOT the timer state's
-- (lua_code_cache off in DEBUG mode gives every request its own state), so
-- per-flow liveness lives in the shared dict record and each request
-- schedules a one-shot 'may the flow be ended?' check. Nginx has no
-- connection-close hook for Lua: "quiet for flow_idle_grace with nothing in
-- flight" is the best observable proxy for one (design D14). Timers created
-- from log_by_lua* run in the worker regardless of code-cache state.
-- ---------------------------------------------------------------------------
local function end_check(key, last_ms)
    local ok, err = pcall(function()
        local sd = ngx.shared.scitags
        local raw = sd:get("flow:" .. key)
        if type(raw) ~= "string" then
            state.live[key] = nil
            return
        end
        local rec = cjson.decode(raw)
        if not rec then
            sd:delete("flow:" .. key)
            state.live[key] = nil
            return
        end
        if (rec.inflight or 0) > 0 then
            -- a transfer is still in flight: keep the record warm against
            -- the TTL and re-arm the check (this is what keeps transfers
            -- longer than FLOW_TTL alive)
            sd:set("flow:" .. key, raw, FLOW_TTL)
            local c = cfg()
            local retry = math.min(c.flow_idle_grace or 90, 300) + 1
            local tok, terr = ngx.timer.at(retry, function(premature)
                if not premature then end_check(key, rec.last_ms) end
            end)
            if not tok then
                log_once("endcheck", "scitags: end-check re-arm failed: ", terr)
            end
            return
        end
        if (rec.last_ms or 0) == last_ms then
            -- no activity since this check was scheduled: the connection is
            -- done. delete() decides the winner if two checks race.
            if not sd:delete("flow:" .. key) then return end
            state.live[key] = nil
            if rec.tuple and not rec.conflict then
                M.emit("end", rec.tuple, rec.exp, rec.act,
                       { start = rec.start, current = now_iso8601(),
                         ["end"] = now_iso8601() },
                       { sent = rec.sent, received = rec.received },
                       rec.dest)
            end
        else
            -- flow saw new activity (that request scheduled its own check);
            -- just keep the record warm
            sd:set("flow:" .. key, raw, FLOW_TTL)
        end
    end)
    if not ok then
        ngx.log(ngx.ERR, "scitags: end_check error: ", err)
    end
end

local function schedule_end_check(key, last_ms)
    local c = cfg()
    local delay = math.min(c.flow_idle_grace or 90, 3600) + 1
    local ok, err = ngx.timer.at(delay, function(premature)
        if not premature then end_check(key, last_ms) end
    end)
    if not ok then
        log_once("endcheck", "scitags: cannot schedule flow end check: ", err)
    end
end

-- ---------------------------------------------------------------------------
-- flow records + per-connection lifecycle (D2 revised: one start/end pair
-- per connection; the shared-dict record lives in this worker -- a 4-tuple
-- belongs to exactly one connection, and a connection to exactly one worker)
-- ---------------------------------------------------------------------------
local function served_flowkey()
    local proto = (ngx.var.server_protocol == "HTTP/3") and "udp" or "tcp"
    -- "ip:port" halves (IPv6-safe: the parser splits on the LAST colon);
    -- the connection id keeps port-reuse after close from merging two
    -- connections into one flow
    return table.concat({
        proto,
        ngx.var.remote_addr .. ":" .. ngx.var.remote_port,
        ngx.var.server_addr .. ":" .. ngx.var.server_port,
        tostring(ngx.var.connection or "0"),
    }, "|")
end

local function tuple_from_key(key)
    local proto, a, b = key:match("^(%w+)|([^|]+)|([^|]+)|")
    if not proto then return nil end
    local sip, sport = a:match("^(.*):(%d+)$")
    local dip, dport = b:match("^(.*):(%d+)$")
    if not sip or not dip then return nil end
    local af = afi_of(sip)
    if not af or af ~= afi_of(dip) then return nil end
    return {
        proto = proto, afi = af,
        src_ip = sip, src_port = tonumber(sport),
        dst_ip = dip, dst_port = tonumber(dport),
    }
end

-- Download flows ORIGINATE at this server (D9); upload/transfer flows arrive.
-- ctx_meta: ngx.ctx does not survive the internal redirect into the
-- data-plane locations; rehydrate it from the scitags_meta variable there.
local function ctx_meta()
    local meta = ngx.ctx.scitags
    if meta then return meta end
    local raw = ngx.var.scitags_meta
    if not raw or raw == "" then return nil end
    local rec = cjson.decode(raw)
    if type(rec) ~= "table" or not rec.exp or not rec.act then return nil end
    meta = { exp_id = rec.exp, act_id = rec.act }
    ngx.ctx.scitags = meta
    return meta
end

function M.flow_start(kind)
    if not M.enabled() then return end
    local meta = ctx_meta()
    if not meta or meta.registered then return end
    local ok, err = pcall(function()
        local key = served_flowkey()
        local sd = ngx.shared.scitags
        meta.key = key
        meta.registered = true
        meta.delta_sent = 0
        meta.delta_received = 0
        local now_ms = math.floor(ngx.now() * 1000)
        local raw = sd:get("flow:" .. key)
        if type(raw) == "string" then
            local rec = cjson.decode(raw)
            if rec then
                -- keepalive/multiplexed re-use of this connection's flow:
                -- no new start firefly; accumulate, and note SciTag
                -- disagreement (D2: a conflicted flow gets no end firefly)
                rec.inflight = (rec.inflight or 1) + 1
                rec.last_ms = now_ms
                if rec.exp ~= meta.exp_id or rec.act ~= meta.act_id then
                    rec.conflict = true
                end
                sd:set("flow:" .. key, cjson.encode(rec), FLOW_TTL)
                schedule_end_check(key, now_ms)
                return
            end
        end
        local t = tuple_from_key(key)
        if not t then return end
        -- src = this server for downloads (bytes out to the WAN, D9)
        if kind == "download" then
            t = { proto = t.proto, afi = t.afi,
                  src_ip = t.dst_ip, src_port = t.dst_port,
                  dst_ip = t.src_ip, dst_port = t.src_port }
        end
        -- remote (WAN-peer) end of the flow = the tap destination (D8)
        local dest = (kind == "download") and t.dst_ip or t.src_ip
        local rec = {
            exp = meta.exp_id, act = meta.act_id,
            start = now_iso8601(),
            sent = 0, received = 0,
            kind = kind,
            tuple = t,
            dest = dest,
            inflight = 1,
            last_ms = now_ms,
        }
        sd:set("flow:" .. key, cjson.encode(rec), FLOW_TTL)
        state.live[key] = { ongoing = ngx.now() }
        M.emit("start", t, meta.exp_id, meta.act_id,
               { start = rec.start, current = rec.start },
               { sent = 0, received = 0 }, dest)
        schedule_end_check(key, now_ms)
    end)
    if not ok then
        ngx.log(ngx.ERR, "scitags: flow_start error: ", err)
    end
end

-- read-hook: GET/HEAD answered by core nginx (webdav_read_header_filter.lua)
function M.on_served_start()
    if not M.enabled() then return end
    if ngx.var.request_method ~= "GET" and ngx.var.request_method ~= "HEAD" then
        return
    end
    if ngx.status < 200 or ngx.status >= 300 then return end
    M.flow_start("download")
end

-- upload-hook: PUT (webdav_write_content.lua)
function M.on_upload_start()
    M.flow_start("upload")
end

function M.counting_reader(reader, counter_field)
    return function(...)
        local data, err, partial = reader(...)
        if data then
            local meta = ngx.ctx.scitags
            if meta and meta.registered then
                meta[counter_field] = (meta[counter_field] or 0) + #data
            end
        end
        return data, err, partial
    end
end

-- log_by_lua hook: fold this request's byte deltas into the flow record and
-- mark the connection idle. The 'end' firefly is NOT emitted here: on a
-- keepalive connection, request completion is not flow completion -- the
-- sweeper timer emits end once the connection has been idle (and no request
-- is in flight), runs on aborted/errored transfers too.
function M.flow_end()
    if not M.enabled() then return end
    local meta = ngx.ctx.scitags
    if not meta or not meta.registered or not meta.key then return end
    local ok, err = pcall(function()
        local sd = ngx.shared.scitags
        local key = meta.key
        local delta_sent = meta.delta_sent or 0
        local delta_received = meta.delta_received or 0
        -- GET body bytes are accounted by nginx itself
        if ngx.var.request_method == "GET" or ngx.var.request_method == "HEAD" then
            delta_sent = delta_sent + tonumber(ngx.var.body_bytes_sent) or 0
        end
        local raw = sd:get("flow:" .. key)
        local rec = type(raw) == "string" and cjson.decode(raw) or nil
        if rec then
            rec.sent = (rec.sent or 0) + delta_sent
            rec.received = (rec.received or 0) + delta_received
            rec.inflight = math.max((rec.inflight or 1) - 1, 0)
            rec.last_ms = math.floor(ngx.now() * 1000)
            -- re-setting refreshes the TTL (a long transfer must not have
            -- its record expire mid-flow, review finding on the 6 h TTL)
            sd:set("flow:" .. key, cjson.encode(rec), FLOW_TTL)
            schedule_end_check(key, rec.last_ms)
        end
    end)
    if not ok then
        ngx.log(ngx.ERR, "scitags: flow_end error: ", err)
    end
end

-- ---------------------------------------------------------------------------
-- TPC flows: the outbound cosocket IS the flow (D10). Local/remote endpoints
-- via getfd() + FFI getsockname()/getpeername() -- both non-blocking kernel
-- socket-state reads; must run before the cosocket returns to the pool.
-- ---------------------------------------------------------------------------
ffi.cdef([[
typedef struct { unsigned short sa_family; char sa_data[14]; } scitags_sockaddr;
typedef struct {
    unsigned short sin6_family;
    uint16_t sin6_port;
    uint32_t sin6_flowinfo;
    unsigned char sin6_addr[16];
    uint32_t sin6_scope_id;
} scitags_sockaddr_in6;
typedef struct {
    unsigned short sin_family;
    uint16_t sin_port;
    struct { uint32_t s_addr; } sin_addr;
    char sin_zero[8];
} scitags_sockaddr_in;
const char *inet_ntop(int af, const void *src, char *dst, int cnt);
int getsockname(int sockfd, void *addr, int *addrlen);
int getpeername(int sockfd, void *addr, int *addrlen);
]])

local AF_INET, AF_INET6 = 2, 10

-- sin_port/sin6_port are network byte order; LuaJIT reads the uint16 field
-- in host order, so swap the bytes explicitly.
local function be16(v)
    return bit.bor(bit.lshift(v % 256, 8), math.floor(v / 256))
end

local function endpoint_from_storage(storage, salen)
    local fam = ffi.cast("scitags_sockaddr *", storage)[0].sa_family
    if salen[0] == 16 and fam == AF_INET then
        local sin = ffi.cast("scitags_sockaddr_in *", storage)
        local buf = ffi.new("char[?]", 64)
        if ffi.C.inet_ntop(AF_INET, sin.sin_addr, buf, 64) == nil then return nil end
        return ffi.string(buf), be16(sin.sin_port)
    elseif salen[0] >= 28 and fam == AF_INET6 then
        local sin6 = ffi.cast("scitags_sockaddr_in6 *", storage)
        local buf = ffi.new("char[?]", 64)
        if ffi.C.inet_ntop(AF_INET6, sin6.sin6_addr, buf, 64) == nil then return nil end
        return ffi.string(buf), be16(sin6.sin6_port)
    end
    return nil
end

local function sock_endpoints(sock)
    if not sock then return nil end
    local ok, fd = pcall(function() return sock:getfd() end)
    if not ok or type(fd) ~= "number" or fd < 0 then return nil end
    -- MUST be sized for sockaddr_in6 (28 B): getpeername() writes salen bytes
    -- into this buffer, and an IPv6 peer would overflow a 16 B sockaddr by 12.
    local storage = ffi.new("scitags_sockaddr_in6[1]")
    local salen = ffi.new("int[1]", ffi.sizeof("scitags_sockaddr_in6"))
    if ffi.C.getsockname(fd, storage, salen) ~= 0 then return nil end
    local local_ip, local_port = endpoint_from_storage(storage, salen)
    salen[0] = ffi.sizeof("scitags_sockaddr_in6")
    if ffi.C.getpeername(fd, storage, salen) ~= 0 then return nil end
    local remote_ip, remote_port = endpoint_from_storage(storage, salen)
    if not local_ip or not remote_ip then return nil end
    return { local_ip = local_ip, local_port = local_port,
             remote_ip = remote_ip, remote_port = remote_port }
end

-- call right after a successful TPC connect whose body we are about to pull
function M.tpc_flow_start(sock)
    if not M.enabled() then return end
    local meta = ngx.ctx.scitags
    if not meta or meta.registered then return end
    local ok, err = pcall(function()
        local ep = sock_endpoints(sock)
        if not ep then
            -- D3/D10: no firefly on missing endpoints; NEVER a blocking fallback
            log_once("tpc_ep", "scitags: TPC socket endpoints unavailable; ",
                     "skipping fireflies for this transfer")
            return
        end
        local af = afi_of(ep.local_ip)
        if not af or af ~= afi_of(ep.remote_ip) then return end
        local key = table.concat({ "tcp", ep.local_ip, ep.local_port,
                                   ep.remote_ip, ep.remote_port,
                                   tostring(ngx.var.connection or "0") }, "|")
        local sd = ngx.shared.scitags
        meta.key = key
        meta.registered = true
        meta.delta_sent = 0
        meta.delta_received = 0
        local now_ms = math.floor(ngx.now() * 1000)
        local raw = sd:get("flow:" .. key)
        if type(raw) == "string" then
            local rec = cjson.decode(raw)
            if rec then
                rec.inflight = (rec.inflight or 1) + 1
                rec.last_ms = now_ms
                sd:set("flow:" .. key, cjson.encode(rec), FLOW_TTL)
                schedule_end_check(key, now_ms)
                return
            end
        end
        -- TPC pull: data originates at the remote source (bytes in)
        local t = {
            proto = "tcp", afi = af,
            src_ip = ep.remote_ip, src_port = ep.remote_port,
            dst_ip = ep.local_ip, dst_port = ep.local_port,
        }
        local rec = {
            exp = meta.exp_id, act = meta.act_id,
            start = now_iso8601(),
            sent = 0, received = 0,
            kind = "transfer",
            tuple = t,
            dest = ep.remote_ip, -- the upstream source is the WAN peer (D8)
            inflight = 1,
            last_ms = now_ms,
        }
        sd:set("flow:" .. key, cjson.encode(rec), FLOW_TTL)
        state.live[key] = { ongoing = ngx.now() }
        M.emit("start", t, meta.exp_id, meta.act_id,
               { start = rec.start, current = rec.start },
               { sent = 0, received = 0 }, rec.dest)
        schedule_end_check(key, now_ms)
    end)
    if not ok then
        ngx.log(ngx.ERR, "scitags: tpc_flow_start error: ", err)
    end
end

-- ---------------------------------------------------------------------------
-- worker timers (init_worker state): registry refresh on worker 0, collector
-- IP refresh on worker 0, ongoing re-emission per worker (each worker owns
-- the flows its connections accepted).
-- ---------------------------------------------------------------------------
local function emit_ongoing(premature)
    if premature or not M.enabled() then return end
    local c = cfg()
    local interval = c.ongoing_interval or 3600
    local now = ngx.now()
    local sd = ngx.shared.scitags
    for key, live in pairs(state.live) do
        local raw = sd:get("flow:" .. key)
        if type(raw) ~= "string" then
            state.live[key] = nil -- flow ended (check timer cleaned up)
        elseif (now - (live.ongoing or 0)) >= interval then
            live.ongoing = now
            local rec = cjson.decode(raw)
            if rec and rec.tuple and not rec.conflict then
                local times = { start = rec.start, current = now_iso8601() }
                M.emit("ongoing", rec.tuple, rec.exp, rec.act, times,
                       { sent = rec.sent, received = rec.received }, rec.dest)
            end
        end
    end
end

function M.init_worker()
    if not M.enabled() then return end
    local c = cfg()
    local refresh = c.registry_refresh or 12 -- hours
    if ngx.worker.id() == 0 then
        -- Bootstrap with fast retries until both the registry and the
        -- collector IPs are available: at startup the registry or DNS may
        -- not be reachable yet (container start races host networking), and
        -- the steady-state refresh interval is measured in hours.
        local function bootstrap_tick(premature)
            if premature or not M.enabled() then return end
            M.refresh_registry(premature)
            M.refresh_collector_ips(premature)
            local ready = ngx.shared.scitags:get("registry") ~= nil
                and #M.collector_ips() > 0
            if not ready then
                local ok, err = ngx.timer.at(10, bootstrap_tick)
                if not ok then
                    ngx.log(ngx.ERR, "scitags: failed to create bootstrap retry timer: ", err)
                end
            end
        end
        local ok, err = ngx.timer.at(0, bootstrap_tick)
        if not ok then
            ngx.log(ngx.ERR, "scitags: failed to create initial timer: ", err)
        end
        local ok2, err2 = ngx.timer.every(refresh * 3600, M.refresh_registry)
        if not ok2 then
            ngx.log(ngx.ERR, "scitags: failed to create registry timer: ", err2)
        end
        local ok3, err3 = ngx.timer.every(600, M.refresh_collector_ips)
        if not ok3 then
            ngx.log(ngx.ERR, "scitags: failed to create collector-IP timer: ", err3)
        end
    end
    local every = math.max(math.min(c.ongoing_interval or 3600, 3600), 60)
    local ok4, err4 = ngx.timer.every(every, emit_ongoing)
    if not ok4 then
        ngx.log(ngx.ERR, "scitags: failed to create ongoing timer: ", err4)
    end
end

return M
