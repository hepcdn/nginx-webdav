--- Map verified WLCG token `sub` claims to POSIX identities via an
--- operator-maintained mapfile.
---
--- Security model:
--- * A token never selects which POSIX identity to become. The only
---   identities HEPCDN may assume are the rows of the operator's mapfile
---   plus one default identity declared in config.json; the `sub` claim
---   (immutable, IdP-assigned) selects a row, and anything unmatched gets
---   the default. The resolved numeric set is registered with as_user.so
---   (asuser.set_allowed), which refuses seteuid to any uid outside it —
---   and to uid 0 always — so the mapfile is enforced at the syscall gate,
---   not just by Lua convention.
--- * Fail-open reads / fail-closed writes: any token the configured issuer
---   signed may read (as its mapped user, or the default user). Only a sub
---   explicitly listed in the map may write; the default user never does,
---   because writes by a shared identity defeat per-user attribution.
--- * Absent/empty `user_mapping` in config.json: the feature is off and
---   file I/O runs as the worker's own identity, exactly as before.
---
--- Configuration in config.json (identity policy, changes rarely):
---     "user_mapping": {
---         "file": "/etc/nginx/lua/usermap.json",
---         "default_uid": 2121,   -- required; identity for unmatched subs
---         "default_gid": 2121,   -- required (default_uid must not be 0)
---         "reload_interval": 30  -- seconds, per worker (default 30)
---     }
---
--- The mapfile is a separate file so it can follow the site's own mapfile
--- update pipeline (cf. grid-mapfile, which this replaces the role of,
--- with `sub` as the subject instead of DN). JSON, with whole-line `#`
--- comment tolerance:
---     {
---       "entries": [
---         { "sub": "https://iam.example/uid/12345", "user": "alice" },
---         { "sub": "https://iam.example/uid/67890", "uid": 3001, "gid": 3001 }
---       ]
---     }
--- `user`/`group` are resolved with NSS at reload time only; numeric
--- `uid`/`gid` skip NSS entirely. A row that names an unresolvable account
--- is skipped with a warning (its sub falls to the default user) — an LDAP
--- blip must not brick the server. uid 0 rows are always skipped.
---
--- Event-loop discipline (docs/design/role.md D5): the request path is a
--- pure hash lookup in a frozen, numeric, per-worker table — zero syscalls
--- per request. All file and NSS work happens on the reload timer (default
--- every 30s; mapfile changes are rare by policy), reading a local,
--- page-cached file. A failed reload keeps the last known good table
--- serving (a typo'd edit must not black out a facility) and records the
--- error where health reporting can show its age.
---
--- Requires lua_code_cache on (the production default): the frozen table
--- lives in the worker's Lua VM. The entrypoint's DEBUG=true dev mode
--- turns the cache off and rebuilds VMs per request, so this feature
--- fails loudly (500, health: NOT LOADED) under it rather than silently.

local config = require("config")
local cjson = require("cjson")
local posix = require("posix")
local asuser = require("asuser")

local usermap = {}

--- The effective table: frozen, numeric, per-worker. Rebuilt wholesale on
--- reload and swapped with a single assignment, so a request never sees a
--- half-loaded map or runs a getpwnam.
---@type {map: table<string, {uid: integer, gid: integer}>, default: {uid: integer, gid: integer}, loaded_at: number, entries: integer, last_err: string?}?
local state = nil

---@return boolean
local function enabled()
    local m = config.data.user_mapping
    return m ~= nil and next(m) ~= nil
end

function usermap.enabled()
    return enabled()
end

function usermap.reload_interval()
    local m = config.data.user_mapping or {}
    return tonumber(m.reload_interval) or 30
end

--- Whole-line `#` comment tolerance over strict JSON.
---@param raw string
---@return string
local function strip_comments(raw)
    local out = {}
    for line in (raw .. "\n"):gmatch("([^\n]*)\n") do
        if not line:match("^%s*#") then
            out[#out + 1] = line
        end
    end
    return table.concat(out, "\n")
end

--- Load (or reload) the mapfile and re-register the identity allow-set with
--- the C module. On failure the previous table stays in effect.
---@param strict boolean true at init_worker: error() out instead of
--- returning nil, so nginx refuses to start with a broken mapfile
---@return boolean? ok
---@return string? err_or_count
function usermap.reload(strict)
    local m = config.data.user_mapping
    if not enabled() then
        return true, 0
    end

    --- Keep last-known-good serving; record why this attempt failed.
    local function fail(err)
        if state then
            state.last_err = err
        else
            state = { map = {}, default = nil, loaded_at = 0, entries = 0, last_err = err }
        end
        if strict then
            error("user_mapping: " .. err, 2)
        end
        return nil, err
    end

    local d_uid = math.floor(tonumber(m.default_uid) or 0)
    local d_gid = math.floor(tonumber(m.default_gid) or -1)
    if d_gid < 0 then
        return fail("default_uid and default_gid are required numbers")
    end
    if d_uid == 0 then
        return fail("default_uid must not be 0 (omit user_mapping to keep legacy behavior)")
    end

    local f, oerr = io.open(m.file or "", "r")
    if not f then
        return fail("cannot open map file " .. tostring(m.file) .. ": " .. tostring(oerr))
    end
    local raw = f:read("a")
    f:close()

    local ok, doc = pcall(cjson.decode, strip_comments(raw or ""))
    if not ok or type(doc) ~= "table" or type(doc.entries) ~= "table" then
        return fail("map file is not JSON with an 'entries' array: " .. tostring(doc))
    end

    local map = {}
    -- Flat uid,gid pairs for the C gate: the map rows plus the default are
    -- exactly the identities the worker may ever seteuid to.
    local allowed = { d_uid, d_gid }
    local warnings = {}
    local count = 0

    for i, e in ipairs(doc.entries) do
        local sub = e.sub ~= nil and tostring(e.sub) or nil
        local uid = math.floor(tonumber(e.uid) or 0)
        local gid = math.floor(tonumber(e.gid) or -1)
        if (uid <= 0 or gid < 0) and type(e.user) == "string" then
            -- NSS name sugar, resolved here and never on the request path.
            -- Sites with slow/NSS-over-network should use numeric rows.
            local pw = posix.getpwnam(e.user)
            if pw then
                uid = pw.pw_uid
                gid = pw.pw_gid
                if type(e.group) == "string" then
                    local gr = posix.getgrnam(e.group)
                    if gr then
                        gid = gr.gr_gid
                    end
                end
            end
        end

        if not sub or sub == "" then
            warnings[#warnings + 1] = "entry " .. i .. ": no sub, skipped"
        elseif uid <= 0 or gid < 0 then
            warnings[#warnings + 1] = "entry " .. i .. " (sub=" .. sub
                .. "): account not resolvable; its tokens will use the default user"
        elseif uid == 0 then
            warnings[#warnings + 1] = "entry " .. i .. " (sub=" .. sub
                .. "): uid 0 is never a permitted target, skipped"
        else
            map[sub] = { uid = uid, gid = gid }
            allowed[#allowed + 1] = uid
            allowed[#allowed + 1] = gid
            count = count + 1
        end
    end

    -- The chokepoint: hand the resolved set to the syscall gate. Policy
    -- lives in Lua; the proof lives in as_user_switch().
    local g_ok, g_err = asuser.set_allowed(allowed)
    if not g_ok then
        return fail("as_user rejected the identity set: " .. tostring(g_err))
    end

    state = {
        map = map,
        default = { uid = d_uid, gid = d_gid },
        loaded_at = ngx.now(),
        entries = count,
        last_err = nil,
    }
    for _, w in ipairs(warnings) do
        ngx.log(ngx.WARN, "usermap: ", w)
    end
    return true, count
end

--- At worker init: load once, strictly. Called from init_worker before the
--- event loop serves a single request; failure aborts worker startup
--- (fail-closed: an enabled feature with a broken map must not serve).
function usermap.init()
    if not enabled() then
        return true
    end
    return usermap.reload(true)
end

--- Reload timer callback (every worker; each keeps its own copy).
function usermap.timer_reload(premature)
    if premature then
        return
    end
    local ok, err = usermap.reload(false)
    if not ok then
        ngx.log(ngx.ERR, "usermap reload failed; keeping last known good table: ", err)
    end
end

--- Map verified token claims to the identity for file I/O.
--- Pure hash lookup: no syscalls, no yields, no errors after startup.
---@param claims table verified JWT claims (bearer_jwt_verify result)
---@return {uid: integer, gid: integer}? owner nil = legacy mode (feature off)
---@return string? err
---@return string? class "error" -> 500, else 403
---@return string? source "map" (writable) | "default" (reads only) | "legacy"
function usermap.resolve(claims)
    if not enabled() then
        return nil, nil, nil, "legacy"
    end
    if not state or not state.default then
        -- Unreachable after strict init; kept so a bug degrades loudly
        -- (500) rather than silently as root.
        return nil, "user map is not loaded", "error", nil
    end
    local entry = claims.sub ~= nil and state.map[tostring(claims.sub)] or nil
    if entry then
        return entry, nil, nil, "map"
    end
    return state.default, nil, nil, "default"
end

--- Health-reporting status (O4 convention: report ages, not booleans).
function usermap.status()
    if not enabled() then
        return nil
    end
    if not state or not state.default then
        return { loaded = false, last_err = (state and state.last_err) or "never loaded" }
    end
    return {
        loaded = true,
        entries = state.entries,
        default_uid = state.default.uid,
        age = math.floor(ngx.now() - state.loaded_at),
        last_err = state.last_err,
    }
end

return usermap
