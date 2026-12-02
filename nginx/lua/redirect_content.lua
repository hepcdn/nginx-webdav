local ngx = require("ngx")
local resty_http = require("resty.http")
local fileutil = require("fileutil")
local config = require("config")
local gossip = require("gossip")


-- TODO: always "redirect"?
local path = ngx.var.request_uri:sub(#"/redirect" + 1)
if path ~= "" and path:sub(1, 1) ~= "/" then
    -- /redirectfoo is not under /redirect/; strip-by-length alone would
    -- treat it as a sibling of the storage root
    ngx.status = ngx.HTTP_NOT_FOUND
    ngx.exit(ngx.OK)
end
local webdav_uri = config.data.uriprefix .. path
local stat = fileutil.get_metadata(config.data.local_path .. path, false)
if stat.exists then
    ngx.status = ngx.HTTP_TEMPORARY_REDIRECT
    -- TODO: do we want to use the full url (config.data.server_address)
    ngx.header["Location"] = webdav_uri
    ngx.exit(ngx.OK)
end

---@type function
---@param peer string Peer hostname
---@param uri string File url to check
---@param token string Bearer token for authentication
---@return {peer: string, location: string?} res Response from peer
local function peer_query_file(peer, uri, token)
    local httpc = resty_http.new()
    httpc:set_timeouts(config.data.peer_query_timeout, config.data.peer_query_timeout, config.data.peer_query_timeout)
    -- peer has trailing slash, uri has leading slash
    local location = peer .. uri:sub(2)
    ngx.log(ngx.NOTICE, "Querying location: ", location)
    local res, err = httpc:request_uri(location, {
        method = "HEAD",
        headers = {
            ["Authorization"] = "Bearer " .. token,
            ["User-Agent"] = "nginx-webdav/" .. config.data.server_version,
        },
    })
    if not res then
        ngx.log(ngx.ERR, "Failed to send file query to " .. peer .. ": " .. err)
        gossip.handle_peer_error(peer, err)
        return {peer = peer, location = nil}
    end
    if res.status == ngx.HTTP_OK then
        ngx.log(ngx.NOTICE, "Found file on peer: ", peer)
        return {peer = peer, location = location}
    end
    if res.status >= 300 and res.status < 400 and res.headers["location"] then
        -- The upstream is itself a selector (a site redirector probed via
        -- /redirect): its 3xx Location IS the answer. Safe to accept without
        -- recursion in this topology: static upstreams never chain back
        -- (regional -> site -> leaves only).
        ngx.log(ngx.NOTICE, "Peer redirector ", peer, " selected: ", res.headers["location"])
        return {peer = peer, location = res.headers["location"]}
    end
    ngx.log(ngx.NOTICE, "Did not find file on peer: ", peer, " status: ", res.status)
    return {peer = peer, location = nil}
end

-- Ask our peers if they have the file
local tic = ngx.now()
-- TODO: we could use the token that the client gives us, is that better?
local token = ngx.shared.gossip_data:get("bearer_token")
if not token then
    -- No cluster configured (or no token fetched yet), so there are no
    -- peers to ask: answer 404 instead of 500
    ngx.log(ngx.WARN, "No bearer token found in shared dict, no peers to query")
    ngx.status = ngx.HTTP_NOT_FOUND
    ngx.exit(ngx.OK)
end
local peers = {}
-- Static mode (redirectors): redirect_peers entries are full probe-prefix
-- URLs that already carry the endpoint (/webdav/ or /redirect/), so the
-- relative request path is appended directly. Leaf mode: gossip peers are
-- bare server URLs and get queried under the storage prefix.
local static_upstreams = config.data.redirect_peers ~= ""
if static_upstreams then
    for peer in string.gmatch(config.data.redirect_peers, "[^,%s]+") do
        peers[peer] = true
    end
else
    -- single assignment truncates gossip.peers' second return value
    -- (must not assign to a bare `_`, which would be a global write)
    peers = gossip.peers()
end
---@type table<string, ngx.thread>
local threads = {}
for peer, _ in pairs(peers) do
    local co, err = ngx.thread.spawn(peer_query_file, peer,
                                     static_upstreams and path or webdav_uri, token)
    if not co then
        ngx.log(ngx.ERR, "Failed to spawn thread: ", err)
    else
        threads[peer] = co
    end
end

-- Wait for first thread to finish
while next(threads) ~= nil do
    local lthreads = {}
    for _, thread in pairs(threads) do
        table.insert(lthreads, thread)
    end
    local ok, res = ngx.thread.wait(unpack(lthreads))
    if not ok then
        ngx.log(ngx.ERR, "Thread error: ", res)
        ngx.status = ngx.HTTP_INTERNAL_SERVER_ERROR
        ngx.exit(ngx.OK)
    else
        threads[res.peer] = nil
        if res.location then
            ngx.status = ngx.HTTP_TEMPORARY_REDIRECT
            ngx.header["Location"] = res.location
            ngx.exit(ngx.OK)
        end
    end
end

-- No peers have the file, return 404
ngx.status = ngx.HTTP_NOT_FOUND

local toc = ngx.now()
ngx.log(ngx.NOTICE, "Redirect took ", toc - tic, " seconds")
ngx.exit(ngx.OK)