-- Signed gossip claims ("self-assertions").
--
-- Each node periodically signs a compact JWS asserting facts about itself
-- (its address, load, IPs, ASN, epoch, version) with its TLS host private
-- key, embedding its TLS host certificate in the JWS `x5c` header. Relaying
-- nodes are untrusted carriers: every receiver independently verifies
--
--   1. the certificate in `x5c` chains to the configured CA bundle,
--   2. the certificate identity (SAN DNS entry or CN) matches the name of
--      the peer entry the claim is attached to, and
--   3. the RS256 signature over the payload with the *verified certificate's*
--      public key (never a key taken from the token itself), plus `exp`/`iat`
--      freshness and the `iss` binding.
--
-- Only facts that pass all three are stored as authoritative "signed" data;
-- everything else is rejected with a warning. This makes spoofing by a
-- malicious (or merely confused) relaying node impossible for the signed
-- fields: it cannot forge signatures and it cannot substitute its own
-- certificate because of the identity binding in (2).
--
-- Unsigned peerdata remains as a compatibility/opinion channel during
-- rollout; signed facts are applied *after* it, so a valid claim always has
-- the final say for a given gossip message.
local ngx = require("ngx")
local cjson = require("cjson")
local config = require("config")

local GossipClaims = {}

-- Per-VM caches (rebuilt on worker reload)
local signer_cache = nil          -- {key = PEM, x5c = b64(DER)} or false
local store_cache = nil           -- x509 store for the pinned CA bundle
local key_cache = {}              -- peer name -> {x5c = b64, pub_pem = PEM}
local key_cache_count = 0

local function read_file(path)
    if type(path) ~= "string" or path == "" then
        return nil
    end
    local f = io.open(path, "r")
    if not f then
        return nil
    end
    local content = f:read("*a")
    f:close()
    return content
end

-- Extract the base64(DER) body from a PEM certificate
local function pem_to_der_b64(pem)
    local body = pem:gsub("%-%-%-%-%-BEGIN CERTIFICATE%-*%-*", "")
    body = body:gsub("%-%-%-%-%-END CERTIFICATE%-*%-*", "")
    body = body:gsub("%s+", "")
    if #body < 64 then
        return nil
    end
    return body
end

-- Returns {key = <private key PEM>, x5c = <b64 cert>} or nil if signing is
-- not configured on this node.
local function get_signer()
    if signer_cache ~= nil then
        return signer_cache or nil
    end
    local key_pem = read_file(config.data.announce_key)
    local cert_pem = read_file(config.data.announce_cert)
    if not key_pem or not cert_pem then
        signer_cache = false
        return nil
    end
    local der_b64 = pem_to_der_b64(cert_pem)
    if not der_b64 then
        ngx.log(ngx.ERR, "gossip claims: cannot parse announce_cert ", config.data.announce_cert)
        signer_cache = false
        return nil
    end
    signer_cache = {key = key_pem, x5c = der_b64}
    return signer_cache
end

---@type function
---@return boolean
---Whether this node is configured (and able) to sign its claims
function GossipClaims.enabled()
    return get_signer() ~= nil
end

local function read_load1()
    local f = io.open("/proc/loadavg", "r")
    if not f then
        return nil
    end
    local line = f:read("*l")
    f:close()
    if not line then
        return nil
    end
    return tonumber(line:match("^(%S+)"))
end

---@type function
---@param payload_extra table|nil extra fields to merge into the claim
---@return string|nil token
---Build and sign this node's self-assertion claim
function GossipClaims.sign(payload_extra)
    local signer = get_signer()
    if not signer then
        return nil
    end
    local now = ngx.now()
    local freshness = config.data.claims_freshness or 180
    local payload = {
        iss = config.data.server_address,
        iat = now,
        exp = now + freshness,
    }
    local load1 = read_load1()
    if load1 then
        payload.load1 = load1
    end
    if type(config.data.announce_ips) == "string" and config.data.announce_ips ~= "" then
        local ips = {}
        for ip in string.gmatch(config.data.announce_ips, "[^,%s]+") do
            table.insert(ips, ip)
        end
        payload.ips = ips
    end
    if config.data.announce_asn then
        payload.asn = config.data.announce_asn
    end
    if type(payload_extra) == "table" then
        for k, v in pairs(payload_extra) do
            payload[k] = v
        end
    end
    local ok, token = pcall(function()
        local jwt = require("resty.jwt")
        return jwt:sign(signer.key, {
            header = {alg = "RS256", typ = "JWT", x5c = {signer.x5c}},
            payload = payload,
        })
    end)
    if not ok or type(token) ~= "string" then
        local reason = type(token) == "table" and token.reason or token
        ngx.log(ngx.ERR, "gossip claims: failed to sign self-claim: ", tostring(reason))
        return nil
    end
    return token, payload
end

local function get_store()
    if store_cache ~= nil then
        return store_cache or nil
    end
    local path = config.data.announce_ca
    if type(path) ~= "string" or path == "" then
        return nil
    end
    local ok, store_mod = pcall(require, "resty.openssl.x509.store")
    if not ok then
        ngx.log(ngx.ERR, "gossip claims: resty.openssl.x509.store unavailable: ", store_mod)
        return nil
    end
    local st = store_mod.new()
    local ok2, err = st:load_file(path)
    if not ok2 then
        ngx.log(ngx.ERR, "gossip claims: cannot load CA bundle ", path, ": ", tostring(err))
        return nil
    end
    store_cache = st
    return st
end

local function hostname_of(url)
    return url:match("^https?://([^:/]+)") or url
end

-- Verify that the (already chain-verified) certificate identifies `hostname`
local function cert_matches_hostname(crt, hostname)
    hostname = hostname:lower()
    local ok, san = pcall(function() return crt:get_subject_alt_name() end)
    if ok and san then
        for i = 1, #san do
            local entry = san[i]
            if entry and entry[1] == "DNS" and entry[2] and entry[2]:lower() == hostname then
                return true
            end
        end
    end
    local ok2, cn = pcall(function() return crt:get_subject_name():find("CN") end)
    if ok2 and cn and cn.blob and cn.blob:lower() == hostname then
        return true
    end
    return false
end

---@type function
---@param peer string the peer URL this claim is attached to
---@param token string the compact JWS from the entry's `claims` field
---@return boolean ok
---@return table|string payload on success, reason string on failure
---Validate a claim received via (possibly untrusted) relaying peers.
function GossipClaims.verify(peer, token)
    if type(peer) ~= "string" or type(token) ~= "string" or token == "" then
        return false, "malformed claims field"
    end
    local ok, jwt_or_err = pcall(require, "resty.jwt")
    if not ok then
        return false, "resty.jwt unavailable"
    end
    local jwt = jwt_or_err
    local loaded = jwt:load_jwt(token)
    if not loaded.valid then
        return false, "malformed JWT: " .. tostring(loaded.reason)
    end
    local x5c = loaded.header and loaded.header.x5c
    if type(x5c) ~= "table" or type(x5c[1]) ~= "string" then
        return false, "missing x5c header"
    end
    local hostname = hostname_of(peer)

    -- Resolve (and cache) the trusted public key for this peer: chain
    -- verification + identity binding are done once per certificate, not
    -- once per claim.
    local entry = key_cache[peer]
    if not (entry and entry.x5c == x5c[1]) then
        local der = ngx.decode_base64(x5c[1])
        if not der then
            return false, "x5c is not valid base64"
        end
        local okx, x509_mod = pcall(require, "resty.openssl.x509")
        if not okx then
            return false, "resty.openssl.x509 unavailable"
        end
        local crt, cerr = x509_mod.new(der, "DER")
        if not crt then
            return false, "x5c is not a valid certificate: " .. tostring(cerr)
        end
        local store = get_store()
        if not store then
            return false, "no CA trust store configured"
        end
        local okv, verr = store:verify(crt)
        if not okv then
            return false, "certificate did not verify against CA bundle: " .. tostring(verr)
        end
        if not cert_matches_hostname(crt, hostname) then
            return false, "certificate identity does not match peer " .. peer
        end
        local okp, pub_pem = pcall(function() return crt:get_pubkey():to_PEM("public") end)
        if not okp or not pub_pem then
            return false, "cannot extract public key from certificate"
        end
        if key_cache_count > 1024 then
            -- bound memory in pathological cases (frequent key rotation /
            -- hostile input); verified keys are re-derived on demand
            key_cache = {}
            key_cache_count = 0
        end
        key_cache[peer] = {x5c = x5c[1], pub_pem = pub_pem}
        key_cache_count = key_cache_count + 1
        entry = key_cache[peer]
    end

    -- Verify signature + claims. The public key comes from the chain-
    -- verified certificate above -- never from the token itself.
    --
    -- Explicit claim specs (instead of verify_with's max_age option) so we
    -- can grant a clock-skew leeway: the validators otherwise reject a token
    -- whose `iat` is even one second in the future, which would silently
    -- disable claims for a host with a fast clock. Passing claim_specs
    -- replaces the default exp/nbf checks, so `exp` is stated explicitly.
    local freshness = config.data.claims_freshness or 180
    local skew = config.data.claims_clock_skew or 60
    local okv, jwt_validators = pcall(require, "resty.jwt-validators")
    if not okv then
        return false, "resty.jwt-validators unavailable"
    end
    local v = jwt:verify_with(entry.pub_pem, token, {
        algorithms = {"RS256"},
        issuer = peer,
        required_claims = {"epoch"},
        claim_specs = {
            {
                iat = jwt_validators.issued_at({ max_age = freshness, leeway = skew }),
                exp = jwt_validators.is_not_expired({ leeway = skew }),
            },
        },
    })
    if not v.verified then
        return false, tostring(v.reason)
    end
    if type(v.payload) ~= "table" then
        return false, "payload is not an object"
    end
    if type(v.payload.epoch) ~= "number" then
        return false, "epoch claim is not a number"
    end
    return true, v.payload
end

return GossipClaims
