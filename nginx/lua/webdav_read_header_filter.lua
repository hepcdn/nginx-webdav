local ngx = require("ngx")
local fileutil = require("fileutil")

if ngx.status == ngx.HTTP_OK and string.lower(ngx.var.http_want_digest or "") == "adler32" then
  local path = fileutil.get_request_local_path()
  local stat = fileutil.get_metadata(path, true)
  ngx.header["Digest"] = "adler32=" .. stat.adler32
end

-- SciTags firefly: announce the download flow (per-4-tuple refcounted inside;
-- no-op unless scitags.enabled)
local scitags_ok, scitags = pcall(require, "scitags")
if scitags_ok then
    scitags.on_served_start()
end
