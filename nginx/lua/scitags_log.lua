-- log_by_lua hook: SciTags firefly 'end' emission (docs/design/scitags-fireflies.md)
-- Runs for every completed request, including aborted/errored transfers;
-- emits per-flow (not per-request) via the shared-dict refcount in scitags.lua.
local ok, scitags = pcall(require, "scitags")
if ok then
    local ok2, err = pcall(scitags.flow_end)
    if not ok2 then
        ngx.log(ngx.ERR, "scitags: flow_end hook failed: ", err)
    end
end
