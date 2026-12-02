# SciTags Fireflies for HEPCDN

**Status: DRAFT — under iteration**

## Problem

HEPCDN is an origin/storage element in the WLCG data-management chain — the same
class of system (XRootD, EOS, dCache, StoRM) that emits SciTags *fireflies*
today. Without them, HEPCDN's data transfers are invisible to the flow-level
visibility the rest of the WLCG data chain has had since Data Challenge 2024:
network operators cannot attribute our traffic to an experiment/activity, and
our flows do not appear in ESnet Stardust or R&E collectors.

We want: when a GET / PUT / TPC transfer starts and ends, emit SciTags firefly
UDP datagrams identifying experiment + activity, per the SciTags technical
specification, so HEPCDN-origin traffic is first-class in WLCG network
monitoring.

Non-goals for v1: in-band packet marking (IPv6 Flow Label via eBPF) — that is
`flowd-go`'s job and needs kernel capabilities the container does not carry;
see Decision D1.

## Wire format (verified against scitags/flowd-go, spec v1.0.0)

Datagram = optional RFC 5424 syslog header + JSON payload, sent over UDP to
port **10514** (to the data flow's peer address, and/or to configured
collectors; `global.scitags.org:10514` is the global collector feeding ESnet
Stardust).

Syslog header (when prepended; flowd-go makes this configurable):

    <134>1 2021-09-22T11:12:27.808092+00:00 <hostname> flowd-go - firefly-json -

JSON payload — required top-level keys `version`, `flow-lifecycle`,
`flow-id`, `context` (source: `backends/fireflyb/README.md` in
`scitags/flowd-go`, schema `$id` `https://scitags.org/schemas/v1.0.0/firefly.schema.json`):

```json
{
  "version": 1,
  "flow-lifecycle": { "state": "start|ongoing|end",
                      "start-time": "<RFC3339>",
                      "end-time": "<RFC3339, required when state=end>",
                      "current-time": "<RFC3339>" },
  "flow-id":  { "afi": "ipv4|ipv6", "protocol": "tcp|udp",
                "src-ip": "...", "src-port": 1, "dst-ip": "...", "dst-port": 1 },
  "usage":    { "sent": <bytes>, "received": <bytes> },
  "context":  { "experiment-id": <int>, "activity-id": <int>,
                "application": "hepcdn-nginx/<version>" }
}
```

`usage` and `netlink` are optional. The payload is **world-readable**: it
carries only tuple/IDs/counters — never paths, subjects, tokens, or any claim
content. This is a hard privacy invariant, not a preference.

Numeric `experiment-id`/`activity-id` encodings come from the SciTags
registry (JSON), whose endpoint is the `scitags.registry_url` config key —
default **`https://www.scitags.org/api.json`** (D13, superseding D12's
default: it is the only registry document whose shape and path were verifiable;
`global.scitags.org` remains the default *collector* host and stays a valid
override). The live document (observed 2026-12-01) is a **list** of
`{expName, expId, activities:[{activityName, activityId}]}` with lowercase
experiment names — the flowd `FLOW_MAP_API` map shape is tolerated too;
the original parser matched neither and failed closed on everything.
Matching is case-insensitive.

## Design: pure-Lua emitter

### D1 rationale — native Lua, not a flowd-go sidecar

A firefly is a small JSON payload on a UDP socket; every input (4-tuple, byte
counters, verified JWT) is already in the OpenResty request context, and
cosockets make the send non-blocking. Emitting from Lua adds no process, no
new image dependencies, and keeps the container pytest suite self-contained
(runtime-agnosticism directive: same behavior under podman/docker/nerdctl,
no capability or host-daemon assumptions). A flowd-go sidecar would inherit a
maintained emitter and unlock eBPF flow-label marking, but adds a second
daemon and needs `CAP_BPF`/`CAP_PERFMON` in the container. Decision: ship the
Lua emitter in v1; flowd-go marking (in-container or host-level) may be layered
on in v2 by feeding it the same 4-tuples.

### Components

| Piece | Location | Role |
| --- | --- | --- |
| `nginx/lua/scitags.lua` | new module | payload builder, registry cache, send helpers (all `pcall`-wrapped, fire-and-forget) |
| `nginx/lua/webdav_access.lua` | existing hook | after auth: resolve scitag + tuple into `ngx.ctx` |
| `nginx/lua/webdav_read_header_filter.lua` | existing hook | emit `start` (read path) |
| `nginx/lua/webdav_write_content.lua`, `webdav_tpc_content.lua` | existing hooks | emit `start` once the data plane begins |
| `nginx/lua/scitags_log.lua` | new `log_by_lua*` hook | emit `end`; runs on aborted/errored transfers too |
| `nginx/lua/init_worker.lua` | existing hook | per-worker `ngx.timer.every` scanning a `lua_shared_dict` of live flows → `ongoing` re-emission; registry refresh |
| `scitags` shared dict | new `lua_shared_dict` | cross-state bus: request states register live flows; timer state sends. (Long-lived handles/timers live only in the init_worker state — request-phase code communicates via shared dict only.) |

### Flow lifecycle and keepalive semantics
**(revised 2026-12-01 after review — the refcount model below is superseded;
D14)**

Fireflies describe **flows (connections), not requests**. One keepalive
connection carrying N requests must produce one `start` … (`ongoing`)* …
`end`.

- Key = 4-tuple + nginx connection id (port reuse after close must not merge
  two connections into one flow). Flow state is worker-local: a connection
  — and therefore its 4-tuple — belongs to exactly one worker.
- `start` fires from header-filter on the connection's first fireflied
  request; per-request byte deltas fold into the shared-dict record at
  `log_by_lua`. **`log_by_lua` never emits `end`**: request completion is
  not flow completion, and the old refcount model (emit `end` when the last
  concurrent request dropped) emitted a start/end *pair per request* on
  sequential keepalive traffic — 1000 pipelined GETs meant 2000 fireflies.
- `end` fires from a **one-shot check timer** scheduled by every request
  (each request schedules a "may I end this flow?" timer for
  `flow_idle_grace` seconds ahead; the check emits `end` only if nothing
  has happened since and nothing is in flight, re-arms while a transfer is
  in flight, and refreshes the record TTL). This is code-cache-safe:
  `lua_code_cache off` gives each request its own lua_State, so liveness
  lives in the shared-dict record, never in per-state memory. nginx has no
  connection-close hook for Lua — idleness is the best observable proxy.
  The end-time therefore lags the last request by at most the grace;
  `ongoing` records carry cumulative counters, so no usage is lost.
- A connection whose requests resolve to *different* scitags is ill-defined
  per the spec: log and skip emission for that flow (fail-open for the
  transfer, fail-closed for telemetry).
- The record TTL is refreshed by the per-request end checks: a transfer
  longer than the 6 h record TTL keeps its counters (pre-revision, such a
  record expired mid-flow and the `end` firefly was dropped).
- `ongoing`: production WLCG flows run for hours and collectors age out stale
  entries, so the worker timer re-emits live flows (default interval 3600 s).

<superseded>Original D2 mechanism: shared-dict refcount keyed by normalized
4-tuple, atomic `incr`/`decr`, `start` on 0→1 and `end` on 1→0 from
`log_by_lua`. Superseded because sequential (non-concurrent) keepalive
requests return the count to 0 after every request, defeating the pairing.
</superseded>

### Tuple derivation

- Served flows (GET/PUT): `$remote_addr:$remote_port → $server_addr:$server_port`,
  `protocol: "tcp"`. QUIC (HTTP/3) flows report the UDP 4-tuple with
  `protocol: "udp"` per the spec; connection-migration effects on tuple
  identity are accepted and deferred until h3 is in real use (Q3 → D7).
  Available at header-filter and log phases.
- TPC pull flows: the *outbound* cosocket to the source is the flow — TPC is
  HEPCDN's most common use case, so TPC fireflies are v1 scope, not optional
  (Q6 → D10). This OpenResty 1.31.8.1 build has **no `tcpsock:getinfo()`**
  (verified: absent from `resty/core/socket.lua`), but **has `getfd()`** — use
  `fd` + FFI `getsockname()` for the local endpoint (non-blocking assurance in
  the Performance invariant table). `usage` counters come from the TPC
  handler's own byte tally.
- Direction: `usage.sent` means **bytes originating at this server and going
  to the WAN** (download responses, TPC pushes); `received` means bytes
  arriving from the WAN (PUT bodies, TPC pulls). (Q5 → D9.)

### SciTag resolution

- **experiment-id**: config-driven map evaluated in `webdav_access.lua` after
  `bearer_jwt_verify`, first match wins: by `iss` first (cryptographically
  attested by the verified JWT), then by top-level storage path prefix
  (`/webdav/cms/...` → CMS) for multi-experiment sites under one issuer
  (Q1 → D5).
- **activity-id**: endpoint semantics → registry activity name. The live
  registry has no `download`/`upload`/`transfer` activities (those names came
  from an assumption, not the registry); the shipped default maps GET/HEAD/PUT
  → **`Upload/Download (User)`** (the canonical user-data-movement activity),
  falling back to the experiment's `default` activity, and only then failing
  closed. COPY has no default (a server-side copy crosses no WAN link); TPC
  uses `activity_map` entries as configured. `activity_map` fully overrides
  the defaults.
- Control-plane noise (`/webdav_health`, `/appconfig`, `/gossip`) and
  `/redirect` (no bytes traverse us) emit nothing.
- Name → number via the SciTags registry at `scitags.registry_url`, fetched
  with the bundled `resty.http` and cached in a shared dict (~24 h TTL).
  Unknown name → **fail closed for that flow**: no firefly, one error log
  line; the transfer is never affected.

### Config (opt-in; same convention as `user_mapping`)

Absent or `enabled: false` → feature fully off, byte-for-byte legacy
behavior. `Config.load` already ignores unknown keys, so old `config.json`
files are safe.

```json
"scitags": {
  "enabled": false,
  "collectors": ["global.scitags.org:10514"],
  "send_to_destination": true,
  "prepend_syslog": true,
  "ongoing_interval": 3600,
  "flow_idle_grace": 90,
  "registry_url": "https://www.scitags.org/api.json",
  "experiment_map": [
    { "iss": "https://cms-auth.cern.ch", "experiment": "cms" },
    { "path_prefix": "/atlas", "experiment": "atlas" }
  ]
}
```

`send_to_destination` defaults to **true**: HEPCDN hosts are assumed to be
R&E peering sites, so the firefly copy goes to the data flow's peer exactly as
XRootD/dCache origins do (Q4 → D8). The destination is the flow's
**WAN-remote endpoint** — the client for served flows, the upstream source
for TPC pulls (D15: the first implementation addressed the tuple's `dst-ip`,
which for uploads/TPC is *this server's own address*, sending the firefly to
the emitter itself). `registry_url` defaults to
`https://www.scitags.org/api.json` (D13).

### Failure posture

Fire-and-forget, like the checksum data path: every emit is `pcall`'d with a
short cosocket timeout; DNS or collector failure logs and drops. **No telemetry
path may ever fail, delay, or alter a data-plane request.**

## Performance invariant: zero event-loop blocking

HEPCDN's design target is **hundreds of concurrent file transfers at
100/400 Gb/s**. Any operation that blocks a worker's event loop is
disqualifying for this feature — not a tuning concern. Per-path audit
(cosocket = event-loop-native, coroutine yields; "blocks" = the whole worker
stalls):

| Path | Blocks loop? | Notes |
| --- | --- | --- |
| `udp:setpeername(IP)` + `udp:send()` | No | UDP connect and `sendto(2)` never wait; a full kernel buffer surfaces as `ENOBUFS` error → drop + count. ~µs of syscalls. |
| `udp:setpeername(hostname)` | **Blocks if `resolver` is not configured** | lua-nginx-module falls back to synchronous `getaddrinfo`. `resolver 127.0.0.1:5353` is present in `default.conf` (in-container dnsmasq) — but the emitter treats this as a hard invariant: see guard below, and request-phase code *never* resolves names anyway (below). |
| Registry fetch via `resty.http` | No | Async cosockets + async TLS handshake; runs only from worker-timer context, never on a request path. |
| `cjson.encode`, syslog prefix build | No | µs-scale pure CPU per datagram. |
| Shared-dict `incr`/`decr` refcount | No | C-level atomics. |
| Shared-dict `get_keys()` for the ongoing scan | **Avoid** | Documented to lock the entire shm region while copying all keys. Worker-local live-flow key set + per-key `get` instead; the shm dict stays a cross-state bus, not a scan target. |
| `log_by_lua` emission | No | Cosockets are supported in `log_by_lua*` (lua-nginx-module ≥0.9.x; this build is 0.10.32rc7). |
| `getfd()` + FFI `getsockname()` (TPC tuple) | No — **assured** | `getsockname(2)` is defined non-blocking: a pure kernel socket-state read (no network I/O, no allocation waits); `getfd()` is a direct FFI call into nginx returning an int. Both must run before the cosocket is returned to the pool; if `getfd()` fails, the emit is skipped per D3 — never retried via a fallback that could wait. (Q6 → D10.) |

Event-rate math makes volume a non-issue even at target concurrency: fireflies
are **per-flow** events, and production transfers are long-lived — hundreds of
concurrent flows is a few datagrams per second, so syscall cost per event is
irrelevant. The only credible hazard is blocking, which the paths above close:

- **IP-cached emission:** collector hostnames are resolved only from worker
  timers (resolver-backed, yields), cached per worker with a TTL. Header-filter
  and log-phase emits use IP literals exclusively — zero name resolution in
  request context even with `resolver` configured.
- **Self-disabling guard:** at `init_worker`, if `scitags.enabled` is true but
  no `resolver` directive is in effect, the feature disables itself with one
  error-log line (a site-generated `site.conf` that drops the resolver can
  never turn fireflies into a getaddrinfo stall).
- **No subprocesses, no file I/O** anywhere in the emit path (contrast: the
  known-bad `io.popen` and `sink_to_file` patterns are explicitly not
  permitted here).

## Testing

UDP collector fixture in `tests/` (Python `socketserver` on a free
`_find_free_port` port; the container reaches it via the existing
`--add-host host.docker.internal:host-gateway` pattern). Cases:

1. PUT / GET / TPC each emit schema-valid `start` + `end` with correct
   experiment/activity IDs and 4-tuple (tokens from `MockIdP.make_wlcg_token`
   with dedicated fixture-only `sub`s).
2. Collector down → transfer still succeeds (200), error logged.
3. Unknown/unmapped activity → no datagram, error log (fail closed), transfer OK.
4. Keepalive: two requests on one connection → exactly one `start`/`end` pair.
5. `enabled` absent/false → zero datagrams.
6. Payload validated against the v1.0.0 schema (keys + formats).
7. A/B: tests fail pre-implementation (`git stash` workflow); log assertions
   merge stderr (`stderr=subprocess.STDOUT`) per harness convention.
8. Resolver guard: `scitags.enabled` with the `resolver` directive removed →
   error log + feature disabled + transfers unaffected.

Tests always inject a registry fixture via `registry_url` (pointed at the
in-harness collector or a static file server) — never the live registry
(Q2 → D6).

## Rollout

Default off → pilot on one test node → confirm flows appear on the ESnet
Stardust SciTags dashboard (the end-to-end proof, as in DC24) → sites opt in.

## Implementation notes (discovered during coding)
- The e2e suite includes a **cross-container delivery test**: a second
  container (same image, stream-only config, `tests/firefly_validator.*`)
  receives the fireflies on UDP 10514 over the container bridge and
  validates them independently — schema, start/end pairing per flow,
  usage monotonicity — logging a per-datagram verdict the test asserts.
  The gateway's collector is the validator's container IP: host-published
  ports are loopback-only, so container→gateway-IP traffic never reaches
  them (this topology also mirrors a real standalone collector).

- `ngx.ctx` does **not** survive the internal redirects from `/webdav` into
  the data-plane locations (`/webdav_write`, `/webdav_read`, `/webdav_tpc`),
  but `ngx.var` does — the SciTag registration made in `webdav_access.lua`
  is therefore carried in a `$scitags_meta` variable and rehydrated by
  `ctx_meta()` in `scitags.lua` (same pattern the repo already uses for
  `$oidc_user`).
- UDP cosockets cannot be created in `header_filter_by_lua*`,
  `body_filter_by_lua*`, or `log_by_lua*` (`API disabled in the context
  of …`), so `emit()` defers those datagrams with `ngx.timer.at(0, …)`.
  Downloads announce `start` from the header filter and every flow emits
  `end` from the log phase, so the deferral covers both.
- The shared-dict flow key and its parser must agree on the
  `proto|ip:port|ip:port` shape; splitting each half on the *last* colon
  keeps it IPv6-safe.
- The initial registry/collector bootstrap retries every 10 s (worker-0 timer)
  until both are available: container start can race host networking, and the
  steady-state refresh interval is hours. A transient empty DNS answer never
  overwrites a good collector cache. Requests before bootstrap complete are
  not fireflied (fail-closed) — tests therefore re-PUT until emission starts.
- The `resty.dns.resolver` bundled in the image indexes `nameservers`
  positionally (`{host, port}`), not with `{address = …}` keys.

## Decision log

- **2026-12-01 — ACCEPTED (D1): pure-Lua emitter, not a flowd-go sidecar.**
  User decision: "it's easier to deploy a pure-lua firefly implementation."
  Deployment simplicity and self-contained tests win; eBPF flow-label marking
  is deferred to a v2 that layers flowd-go on top of the same flow events.
- **2026-12-01 — ACCEPTED (D2): per-flow (4-tuple) semantics with shared-dict
  refcounting, not per-request fireflies.** Fireflies identify flows; emitting
  per-request would double-count keepalive connections and diverge from what
  dCache/XRootD origins emit.
- **2026-12-01 — ACCEPTED (D3): fail-closed for telemetry, fail-open for data.**
  Unknown scitag → no firefly for that flow; transfer unaffected. No invented
  or hardcoded IDs.
- **2026-12-01 — ACCEPTED (D4): zero event-loop blocking is an invariant.**
  Site mandate: HEPCDN moves hundreds of files concurrently at 100/400 Gb/s.
  Consequences: name resolution only in timer context against per-worker IP
  caches (request phases emit to IP literals); `get_keys()` banned
  (whole-shm lock); feature self-disables when no `resolver` directive is in
  effect. See "Performance invariant" section.
- **2026-12-01 — ACCEPTED (D5, Q1): issuer-first experiment attribution.**
  `iss` decides first (attested by the verified JWT); top-level path prefix is
  the fallback for multi-experiment sites under one issuer.
- **2026-12-01 — ACCEPTED (D6, Q2): `registry_url` is a config knob** whose
  initial default was an acknowledged dummy, fixed later (see D12). Tests
  inject a registry fixture; the live registry is never a test dependency; no
  vendored prod snapshot (encodings change; stale snapshots silently mis-tag).
- **2026-12-01 — ACCEPTED (D7, Q3): QUIC fireflies follow the spec** (UDP
  4-tuple, `protocol: "udp"`). HTTP/3 connection-migration issues are ignored
  until h3 sees real use.
- **2026-12-01 — ACCEPTED (D8, Q4): all HEPCDN hosts are R&E peering sites →
  `send_to_destination` defaults true**, emitting the firefly copy to the data
  flow's peer like XRootD/dCache origins. (Overrides the collector-only
  recommendation.)
- **2026-12-01 — ACCEPTED (D9, Q5): `usage.sent` = bytes originating at this
  server and going to the WAN**; `received` = bytes arriving from the WAN.
- **2026-12-01 — ACCEPTED (D10, Q6): TPC fireflies are v1 scope** (TPC is the
  most common use case). FFI `getsockname()` permitted only with the
  non-blocking assurance documented above; `getfd()` failure → skip emit
  (D3), no blocking fallback of any kind.
- **2026-12-01 — ACCEPTED (D11, Q7): NAT/STUN source-address rewriting is out
  of scope for v1**; revisit with the flowd-go v2.
- **2026-12-01 — ACCEPTED (D12): `registry_url` set to
  `https://global.scitags.org`** (user instruction), superseding the
  `data.scitags.org` placeholder of D6. The host is ESnet's scitag
  infrastructure (resolves AAAA-only to `scitag-dev.es.net`; also serves the
  global UDP-10514 collector). Not HTTP-reachable from the dev network (no
  IPv6 egress) — exact registry document path pinned at implementation,
  verified at the pilot. AAAA-only is fine by deployment reality: **~99.9999%
  of HEPCDN data flows over IPv6** (user confirmation, 2026-12-01), so nodes
  natively have v6 connectivity. The emit path is unaffected either way
  (cached IDs; fetch failure only blocks fresh lookups, never transfers).
  *(Default superseded by D13; the host remains a valid override and the
  IPv6-fidelity note stands — it is what made the IPv6 FFI overflow live-fire,
  see D16.)*
- **2026-12-01 — ACCEPTED (D13, review): default `registry_url` is
  `https://www.scitags.org/api.json`.** The D12 host's registry path could
  never be pinned (AAAA-only, unreachable from the dev network); api.json is
  the documented registry document whose live shape is verifiable. The parser
  must therefore handle the live shape (list of experiments with nested
  `activityName`/`activityId`, lowercase names) as well as the flowd map
  shape — the first implementation matched neither and failed closed on every
  request in production. Registry matching is case-insensitive; the default
  activity is `Upload/Download (User)` with fallback to the experiment's
  `default` activity (the live catalog has no `download`/`upload`/`transfer`).
- **2026-12-01 — ACCEPTED (D14, review): per-CONNECTION flow lifecycle;
  supersedes D2's refcount mechanism.** D2's *intent* (one start/end pair per
  connection) stands; its shared-dict refcount achieved it only for
  concurrent requests — sequential keepalive traffic emitted a start/end pair
  per request. Liveness lives in the shared-dict record (code-cache-safe);
  `end` comes from per-request idle-grace check timers (`flow_idle_grace`,
  default 90 s), which also refresh record TTLs so transfers longer than the
  6 h TTL keep their counters.
- **2026-12-01 — ACCEPTED (D15, review): the destination tap addresses the
  flow's WAN-remote endpoint** (client for served flows, upstream for TPC),
  never this server's own address. D8 is only met for uploads/TPC once the
  copy leaves the building; addressing ourselves duplicated D9's information
  for zero added visibility.
- **2026-12-01 — ACCEPTED (D16, review): FFI sockaddr buffers must be sized
  for `sockaddr_in6` (28 B).** The TPC endpoint read allocated a 16 B
  `sockaddr` but passed `salen = 28`: an IPv6-source TPC made the kernel
  `getpeername()` scribble 12 bytes past a LuaJIT heap allocation — live-fire
  on the primary transport given D12's IPv6 reality. Buffer is now
  `sockaddr_in6`-sized for both `getsockname` and `getpeername`.

## Open questions

None outstanding. The registry document path/scheme that D12 left unpinned was
pinned by D13 (`https://www.scitags.org/api.json`, live shape verified
2026-12-01).
