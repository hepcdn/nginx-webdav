local ngx = require("ngx")
local openidc = require("resty.openidc")
local config = require("config")

if not ngx.var.http_authorization then
    ngx.status = ngx.HTTP_UNAUTHORIZED
    ngx.header["WWW-Authenticate"] = 'Bearer realm=storage'
    ngx.say("no authorization header provided")
    return ngx.exit(ngx.OK)
end

local opts = {
    public_key = config.data.openidc_pubkey,
    token_signing_alg_values_expected = { "RS256" }
}
-- call bearer_jwt_verify for OAuth 2.0 JWT validation
local res, err = openidc.bearer_jwt_verify(opts)

if err or not res then
    ngx.status = ngx.HTTP_UNAUTHORIZED
    ngx.say(err and err or "no access token provided")
    return ngx.exit(ngx.OK)
end

-- Set the oidc_user, for use in access log
ngx.var.oidc_user = res.sub

-- From https://github.com/WLCG-AuthZ-WG/common-jwt-profile/blob/master/profile.md#capability-based-authorization-scope

-- storage.read: Read data. Only applies to “online” resources such as disk (as opposed to “nearline” such as tape where the stage authorization should be used in addition).
local is_read = ngx.var.request_method == "GET" or ngx.var.request_method == "HEAD"
if string.find(res.scope, "storage.read:/") == nil and is_read then
    ngx.status = ngx.HTTP_FORBIDDEN
    ngx.say("no permission to read this resource")
    return ngx.exit(ngx.OK)
end

-- storage.create: Upload data. This includes renaming files if the destination file does not already exist. This capability includes the creation of directories and subdirectories at the specified path, and the creation of any non-existent directories required to create the path itself. This authorization does not permit overwriting or deletion of stored data. The driving use case for a separate storage.create scope is to enable the stage-out of data from jobs on a worker node.
local is_create = ngx.var.request_method == "PUT" or ngx.var.request_method == "COPY" or ngx.var.request_method == "MKCOL"
-- FIXME: using read permission for testing
if string.find(res.scope, "storage.read:/") == nil and is_create then
    ngx.status = ngx.HTTP_FORBIDDEN
    ngx.say("no permission to create this resource")
    return ngx.exit(ngx.OK)
end

-- storage.modify: Change data. This includes renaming files, creating new files, and writing data. This permission includes overwriting or replacing stored data in addition to deleting or truncating data. This is a strict superset of storage.create.
local is_modify = ngx.var.request_method == "DELETE" or ngx.var.request_method == "MOVE"
-- FIXME: using read permission for testing
if string.find(res.scope, "storage.read:/") == nil and is_modify then
    ngx.status = ngx.HTTP_FORBIDDEN
    ngx.say("no permission to modify this resource")
    return ngx.exit(ngx.OK)
end

-- storage.stage: Read the data, potentially causing the data to be staged from a nearline resource to an online resource. This is a superset of storage.read.
-- TODO: implement this

-- Map the verified token's `sub` to a POSIX identity via the operator's
-- mapfile. The token never selects its own identity: matched subs act as
-- their mapped user; anything else acts as the default user (reads fail
-- open for any token the issuer signed). Writes fail closed: only an
-- explicitly mapped sub may change state — the shared default identity
-- never does, because its writes defeat attribution. When the feature is
-- disabled, owner is nil and file I/O runs as before (legacy behavior).
local usermap = require("usermap")
local owner, owner_err, owner_class, owner_src = usermap.resolve(res)
if owner_err then
    ngx.status = owner_class == "error" and ngx.HTTP_INTERNAL_SERVER_ERROR or ngx.HTTP_FORBIDDEN
    ngx.say(owner_err)
    return ngx.exit(ngx.OK)
end
ngx.ctx.fs_owner = owner
-- nil owner (feature off) keeps legacy write behavior; fs_owner_writable
-- gates checksum-xattr backfill on reads (and documents intent elsewhere).
ngx.ctx.fs_owner_writable = (owner == nil) or (owner_src == "map")
if owner and not ngx.ctx.fs_owner_writable and (is_create or is_modify) then
    ngx.status = ngx.HTTP_FORBIDDEN
    ngx.say("writing requires a token sub listed in the user map")
    return ngx.exit(ngx.OK)
end
