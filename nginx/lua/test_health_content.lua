local config = require("config")
local usermap = require("usermap")

-- A health check
ngx.status = ngx.HTTP_OK
if config.data["health_check_id"] and config.data["health_check_id"] ~= nil then
  ngx.say("OK " .. config.data["health_check_id"])
else
  ngx.say("OK")
end

-- Identity-map status, when the feature is on (O4: ages, not booleans).
-- One extra line after the OK line; existing checkers match the first
-- line's OK prefix.
local map_st = usermap.status()
if map_st then
  if not map_st.loaded then
    ngx.say("mapping: NOT LOADED (" .. tostring(map_st.last_err) .. ")")
  elseif map_st.last_err then
    -- Degraded: serving from the last known good table
    ngx.say("mapping: last_ok " .. map_st.entries .. " entries, age "
      .. map_st.age .. "s, error: " .. map_st.last_err)
  else
    ngx.say("mapping: ok " .. map_st.entries .. " entries, default_uid "
      .. map_st.default_uid .. ", age " .. map_st.age .. "s")
  end
end

return ngx.exit(ngx.HTTP_OK)
