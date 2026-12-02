local ngx = require("ngx")
local cjson = require("cjson")
local config = require("config")
local gossip_claims = require("gossip_claims")

local Gossip = {
}

---@class PeerData
---@field epoch integer Monotonic increasing number that is incremented by the peer
---@field status string Current server status (TODO: enum?)
---@field timestamp integer UNIX time of the last update
---@field server_version string Version of the server
---@field failures integer Number of failures to exchange gossip with this peer (from us or any other peer)
---@field signed boolean|nil Present and true when a cryptographically valid `claims` token is attached
---@field facts table|nil Self-asserted facts (load1, ips, asn) from the verified signature; absent otherwise


---@type function
---@return table<string, boolean> peers, boolean starting
---Return a list of the current peers, and a boolean
---indicating if this is the first time this worker is started
function Gossip.peers()
    local peerstr = ngx.shared.gossip_data:get("peers")
    local starting = false
    if not peerstr then
        peerstr = config.data.seed_peers .. ","
        ngx.shared.gossip_data:set("peers", peerstr)
        starting = true
    end
    local peers = {}
    ---@cast peerstr string
    for peer in string.gmatch(peerstr, "[^,]+") do
        peers[peer] = true
    end
    return peers, starting
end

---@type function
---@param peer string
---Add a peer to the list of peers
---No op if the peer is already in the list
function Gossip.add_peer(peer)
    local peerstr = ngx.shared.gossip_data:get("peers")
    if not peerstr then
        -- The peer list has not been initialized yet: this message was
        -- handled before the first gossip timer tick reached
        -- Gossip.peers() (e.g. the tick bailed out on a failed token
        -- fetch), or after remove_peer() reset the list to nil. Start
        -- from the configured seed peers.
        peerstr = config.data.seed_peers .. ","
    end
    if peerstr:find(peer, 1, true) == nil then
        ngx.shared.gossip_data:set("peers", peerstr .. peer .. ",")
    end
end

---@type function
---@param peer string
---Remove a peer from the list of peers
function Gossip.remove_peer(peer)
    -- Flush any timestamp
    ngx.shared.gossip_data:set("timestamp:" .. peer, nil)
    -- Drop signed-claims state with the peer: stale sepoch/siat high-water
    -- marks would otherwise reject the peer's fresh claims if it rejoins,
    -- and a stale claims: marker would keep gating unsigned updates for a
    -- peer we no longer have current signatures for.
    ngx.shared.gossip_data:set("claims:" .. peer, nil)
    ngx.shared.gossip_data:set("facts:" .. peer, nil)
    ngx.shared.gossip_data:set("sepoch:" .. peer, nil)
    ngx.shared.gossip_data:set("siat:" .. peer, nil)
    local peerstr = ngx.shared.gossip_data:get("peers")
    if not peerstr then
        -- The peer list is not initialized (or was reset to nil): the
        -- peer cannot be in the list, so there is nothing to remove.
        return
    end
    local pos, endpos = peerstr:find(peer, 1, true)
    if not pos then
        ngx.log(ngx.WARN, "Logic error: peer " .. peer .. " not found in peerstr: " .. peerstr)
        return
    end
    -- Account for trailing comma
    endpos = endpos + 1
    local new_peerstr = peerstr:sub(1, pos - 1) .. peerstr:sub(endpos + 1)
    if new_peerstr == "" then
        -- the next call to peers() will reinitialize from the seed_peers
        ngx.shared.gossip_data:set("peers", nil)
    else
        ngx.shared.gossip_data:set("peers", new_peerstr)
    end
end

---@type function
---@param peer string
---@return PeerData peerdata
function Gossip.get_peerdata(peer)
    local epoch = ngx.shared.gossip_data:get("epoch:" .. peer)
    if not epoch then
        return {epoch = -1, status = "unknown", timestamp = 0, server_version = "unknown", failures = 0}
    end
    local status = ngx.shared.gossip_data:get("status:" .. peer)
    local timestamp = ngx.shared.gossip_data:get("timestamp:" .. peer)
    local server_version = ngx.shared.gossip_data:get("server_version:" .. peer)
    local failures = ngx.shared.gossip_data:get("failures:" .. peer)
    return {epoch = epoch, status = status, timestamp = timestamp, server_version = server_version, failures = failures}
end

---@type function
---@param peer string
---@param peerdata PeerData
function Gossip.set_peerdata(peer, peerdata)
    ngx.shared.gossip_data:set("epoch:" .. peer, peerdata.epoch)
    ngx.shared.gossip_data:set("status:" .. peer, peerdata.status)
    ngx.shared.gossip_data:set("timestamp:" .. peer, peerdata.timestamp)
    ngx.shared.gossip_data:set("server_version:" .. peer, peerdata.server_version)
    ngx.shared.gossip_data:set("failures:" .. peer, peerdata.failures)
end

---@type function
---@param peer string
---@param peerdata PeerData
function Gossip.update_peerdata(peer, peerdata)
    local current_timestamp = ngx.shared.gossip_data:get("timestamp:" .. peer)
    if current_timestamp and current_timestamp > peerdata.timestamp then
        return
    elseif current_timestamp == nil and peer ~= config.data.server_address then
        -- Check if we agree on http or https and if not we don't add the peer
        if peer:sub(0, 5) ~= config.data.server_address:sub(0, 5) then
            ngx.log(ngx.WARN, "Not adding new peer " .. peer .. " because it does not have the same security level as us")
            return
        end
        if peerdata.failures > config.data.gossip_max_failures then
            ngx.log(ngx.WARN, "Not adding new peer " .. peer .. " because it has failed " .. peerdata.failures .. " times")
            return
        end
        ngx.log(ngx.NOTICE, "Adding new peer " .. peer)
        -- Set its data first to reduce race conditions?
        Gossip.set_peerdata(peer, peerdata)
        -- Potential TODO: factor this out to a once-per-gossip update
        Gossip.add_peer(peer)
    else
        Gossip.set_peerdata(peer, peerdata)
    end
end


---@type function
---@return string message
---Prepare a message to send to peers representing our current view of the network
function Gossip.prepare_message()
    local peers, _ = Gossip.peers()

    local message = {}
    for peer,_ in pairs(peers) do
        local peerdata = Gossip.get_peerdata(peer)
        local entry = {
            name = peer,
            data = peerdata,
        }
        -- Relay the last valid signed claims we hold for this peer
        -- verbatim; relaying nodes are not expected (or able) to modify them.
        local stored_claims = ngx.shared.gossip_data:get("claims:" .. peer)
        if stored_claims then
            entry.claims = stored_claims
            peerdata.signed = true
            local facts = ngx.shared.gossip_data:get("facts:" .. peer)
            if facts then
                local ok, decoded = pcall(cjson.decode, facts)
                if ok and type(decoded) == "table" then
                    peerdata.facts = decoded
                end
            end
        end
        table.insert(message, entry)
    end

    -- Update our own data
    local selfdata = Gossip.get_peerdata(config.data.server_address)
    -- Floor the epoch at wall-clock (design Q5): a restart resets the
    -- shared dict, and a counter starting from 1 would hand peers an epoch
    -- below the high-water mark they hold for us, locking a restarted node
    -- out of signed merges until the counter caught up. Seconds-scale
    -- epochs never decrease across restarts (barring clock rollback, which
    -- the skew leeway bounds).
    selfdata.epoch = math.max(selfdata.epoch + 1, math.floor(ngx.now()))
    selfdata.status = "alive"
    selfdata.timestamp = ngx.now()
    selfdata.server_version = config.data.server_version
    selfdata.failures = 0
    Gossip.set_peerdata(config.data.server_address, selfdata)
    local self_entry = {
        name = config.data.server_address,
        data = selfdata,
    }
    -- Sign our self-assertion with our host key (no-op when not configured)
    local token, self_payload = gossip_claims.sign({
        epoch = selfdata.epoch,
        status = selfdata.status,
        ver = config.data.server_version,
    })
    if token then
        self_entry.claims = token
        selfdata.signed = true
        selfdata.facts = {}
        for _, k in ipairs({"load1", "ips", "asn", "ver"}) do
            if self_payload[k] ~= nil then
                selfdata.facts[k] = self_payload[k]
            end
        end
    end
    table.insert(message, self_entry)

    return cjson.encode(message)
end

---@type function
---@param peer string
---@param payload table The verified claim payload
---@param token string The compact JWS to store for relaying
---@return boolean applied
---Store a verified claim as authoritative data for the peer. Signed facts
---bypass the timestamp gate used for unsigned opinions: a valid signature is
---direct evidence from the peer itself and always wins over relayed hearsay.
---Returns false if the claim is an older replay of state we already have.
local function apply_claims(peer, payload, token)
    local shm = ngx.shared.gossip_data
    local sepoch = shm:get("sepoch:" .. peer)
    local siat = shm:get("siat:" .. peer)
    if sepoch then
        if payload.epoch < sepoch then
            return false
        end
        if payload.epoch == sepoch and siat and payload.iat <= siat then
            return false
        end
    end
    if sepoch == nil and shm:get("timestamp:" .. peer) == nil then
        -- New peer: same security-level check Gossip.update_peerdata applies
        if peer:sub(0, 5) ~= config.data.server_address:sub(0, 5) then
            ngx.log(ngx.WARN, "Not adding new peer " .. peer .. " because it does not have the same security level as us")
            return false
        end
        ngx.log(ngx.NOTICE, "Adding new peer " .. peer .. " (signed claims)")
    end
    shm:set("sepoch:" .. peer, payload.epoch)
    shm:set("siat:" .. peer, payload.iat)
    shm:set("claims:" .. peer, token)
    local facts = {}
    for _, k in ipairs({"load1", "ips", "asn", "ver"}) do
        if payload[k] ~= nil then
            facts[k] = payload[k]
        end
    end
    shm:set("facts:" .. peer, cjson.encode(facts))
    -- Authoritative core fields. `failures` is deliberately not touched:
    -- failure counts are observations of connectivity, not self-assertions.
    shm:set("epoch:" .. peer, payload.epoch)
    shm:set("status:" .. peer, payload.status or "alive")
    shm:set("timestamp:" .. peer, payload.iat)
    if payload.ver ~= nil then
        shm:set("server_version:" .. peer, payload.ver)
    end
    Gossip.add_peer(peer)
    return true
end

---@type function
---@param message string
---Handle a message received from a peer
function Gossip.handle_message(message)
    local peerdata = cjson.decode(message)
    if type(peerdata) == "table" then
        for _, peerinfo in ipairs(peerdata) do
            -- Ignore our own data
            if peerinfo.name ~= config.data.server_address and type(peerinfo.name) == "string" then
                -- Merge policy for the unsigned (hearsay) row (design V2/
                -- V3): once we hold any signed claim for a peer, third-party
                -- rows about that peer are no longer a merge input -- its
                -- own signature outranks relays from then on. In
                -- gossip_enforce_signatures=enforce mode, no unsigned
                -- third-party row merges at all.
                local ever_signed = ngx.shared.gossip_data:get("claims:" .. peerinfo.name) ~= nil
                if type(peerinfo.data) == "table" and not ever_signed
                        and config.data.gossip_enforce_signatures ~= "enforce" then
                    Gossip.update_peerdata(peerinfo.name, peerinfo.data)
                end
                -- ... then, if present and valid, the signed claims, so that
                -- self-assertions always have the final say for this message.
                if peerinfo.claims ~= nil then
                    local ok, payload_or_err = gossip_claims.verify(peerinfo.name, peerinfo.claims)
                    if ok then
                        apply_claims(peerinfo.name, payload_or_err, peerinfo.claims)
                    else
                        ngx.log(ngx.WARN, "gossip: rejecting claims for " .. peerinfo.name .. ": " .. payload_or_err)
                    end
                end
            end
        end
    end
end

---@type function
---@param peer string
---@param err string
---Handle a failed gossip exchange with a peer or a failed redirect query
function Gossip.handle_peer_error(peer, err)
    local failures = ngx.shared.gossip_data:incr("failures:" .. peer, 1)
    -- This ensures our opinion of the peer will propagate to others
    -- There is a race condition here where two servers might increment the
    -- failures at the same time, but this just undercounts the failures
    ngx.shared.gossip_data:set("timestamp:" .. peer, ngx.now())
    ngx.shared.gossip_data:set("status:" .. peer, "failed: " .. err)
    if failures and failures >= config.data.gossip_max_failures then
        ngx.log(ngx.NOTICE, "Peer " .. peer .. " failed " .. failures .. " times, removing from list")
        Gossip.remove_peer(peer)
    end
end

return Gossip
