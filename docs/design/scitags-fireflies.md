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

Numeric `experiment-id`/`activity-id` encodings come from the SciTags registry
(`data.scitags.org`, JSON). **Note:** this domain did not resolve from the
developer network during design (see Open question Q2).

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

Fireflies describe **flows (sockets), not requests**. One keepalive 4-tuple
carrying N requests must produce one `start` … (`ongoing`)* … `end`.

- Key = normalized 4-tuple. Refcount in the shared dict with atomic `incr` /
  `decr`: emit `start` on 0→1, `end` on 1→0.
- A tuple whose concurrent requests resolve to *different* scitags is
  ill-defined per the spec: log and skip emission for that tuple (fail-open
  for the transfer, fail-closed for telemetry).
- `end` fires from `log_by_lua` of the request that dropped the count to zero,
  carrying cumulative counters (read: `$body_bytes_sent`; write: body bytes
  consumed).
- `ongoing`: production WLCG flows run for hours and collectors age out stale
  entries, so the worker timer re-emits live flows (default interval 3600 s).

### Tuple derivation

- Served flows (GET/PUT): `$remote_addr:$remote_port → $server_addr:$server_port`,
  `protocol: "tcp"` (or `"udp"` for QUIC — see Q4). Available at header-filter
  and log phases.
- TPC pull flows: the *outbound* cosocket to the source is the flow. This
  OpenResty 1.31.8.1 build has **no `tcpsock:getinfo()`** (verified: absent
  from `resty/core/socket.lua`), but **has `getfd()`** — use
  `fd` + FFI `getsockname()` for the local endpoint. `usage` counters come
  from the TPC handler's own byte tally.
- Direction: `usage.sent`/`received` are from HEPCDN's (the emitting host's)
  perspective, matching flowd-go's convention (Q5).

### SciTag resolution

- **experiment-id**: config-driven map evaluated in `webdav_access.lua` after
  `bearer_jwt_verify`, first match wins: by `iss`, then by top-level storage
  path prefix (`/webdav/cms/...` → CMS).
- **activity-id**: endpoint semantics → registry activity name:
  `/webdav_read` GET → `download`; `/webdav_write` PUT → `upload`;
  `/webdav_tpc` → `transfer`.
- Control-plane noise (`/webdav_health`, `/appconfig`, `/gossip`) and
  `/redirect` (no bytes traverse us) emit nothing.
- Name → number via the SciTags registry, fetched with the bundled
  `resty.http` and cached in a shared dict (~24 h TTL). Unknown name →
  **fail closed for that flow**: no firefly, one error log line; the transfer
  is never affected.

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
  "registry_url": "https://data.scitags.org",
  "experiment_map": [
    { "iss": "https://cms-auth.cern.ch", "experiment": "cms" },
    { "path_prefix": "/atlas", "experiment": "atlas" }
  ]
}
```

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
| `getfd()` + FFI `getsockname()` (TPC tuple) | No | Both are non-blocking syscalls (kernel socket-state lookup). Must run before the cosocket is returned to the pool. |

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

## Rollout

Default off → pilot on one test node → confirm flows appear on the ESnet
Stardust SciTags dashboard (the end-to-end proof, as in DC24) → sites opt in.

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

## Open questions

1. **Experiment attribution primacy — `iss` vs path prefix.**
   *Recommendation:* both, `iss` first (issuer is cryptographically attested
   by the verified JWT; path prefixes can collide with site directory layout).
   Path prefix as fallback for sites that mount multiple experiments under one
   issuer.

2. **Registry availability.** `data.scitags.org` did not resolve from this dev
   network, and CI runners must not depend on it either (tests must be
   self-contained). *Recommendation:* runtime fetch + shared-dict cache for
   production; tests inject a bundled fixture of the registry JSON via
   config. Do **not** vendor a snapshot for production (encodings change;
   stale snapshots silently mis-tag traffic).

3. **HTTP/3 (QUIC) flows.** The feature/http3 branch adds `listen quic`. A
   firefly `flow-id` for QUIC is the UDP 4-tuple with `protocol: "udp"`.
   *Recommendation:* include from day one (the nginx variables are identical)
   but flag in docs that QUIC connection migration can break tuple identity;
   revisit if h3 sees real use.

4. **`send_to_destination` default.** Sending fireflies to the *peer* of every
   data flow (the "tap en route" model) means UDP to arbitrary client:10514 —
   for a CDN with public clients this looks like UDP amplification from our
   servers. *Recommendation:* **default false** in HEPCDN (collector-only),
   diverging from XRootD/dCache sites; document the divergence.

5. **`usage` counter semantics.** Spec does not pin the reference side.
   *Recommendation:* HEPCDN-host perspective (download → `sent`), matching
   flowd-go; verify against a Stardust-ingested capture during the pilot
   before making it permanent.

6. **TPC local-port fidelity.** `getfd()` + FFI `getsockname()` per Q/tuple —
   small but real C-FFI surface. *Alternative:* omit TPC fireflies in v1.
   *Recommendation:* include the FFI path; TPC pulls are the most interesting
   flows for network analytics, and the pattern (raw FFI, error-return style)
   is already established by `as_user.c`/`cksumutil`.

7. **NAT'd source addresses.** flowd-go offers STUN rewriting of private src
   IPs. HEPCDN nodes behind NAT would emit unreachable tuples.
   *Recommendation:* out of scope v1 (document); revisit with flowd-go v2.
