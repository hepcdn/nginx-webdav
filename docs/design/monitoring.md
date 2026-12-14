# HEPCDN Monitoring Plan v0 — The Exposure Contract (metrics, health, storm + IO outliers), Roadmap

Status: **DRAFT v4 — buildable unit is the monitoring ENDPOINTS; SLO
numbers and open-question answers are proposals for the owner.** Owner
decisions of 2026-12-14 (full entries in the decision log) shape this
doc; the first four are ACCEPTED framing, decisions 5 and 7 are
ACCEPTED requirements, and decisions 6's one open choice (the claim
itself) stays a numbered question:

1. **Three questions / three audiences** (Q1 sysadmin, Q2 user, Q3
   global admin) — the design rationale for *what the endpoint must
   expose*; an endpoint that cannot eventually answer Q1/Q2/Q3 is the
   wrong endpoint.
2. **Scope (narrows 1):** NOW = **HEPCDN exposes monitoring
   endpoints** — `/metrics`, `/healthz`, `/stats/connections` — under
   a *versioned contract* (names, types, labels, cardinality caps,
   correlation-id spec, exposure/authz stance) plus a machine-readable
   catalog. Dashboards, federation, alerting trees, status pages,
   scorecards: **roadmap stubs, no detailed design here.**
3. **Agent-friendliness is first-class:** many users interrogate
   HEPCDN through agents; machine-interrogability is part of the
   contract, not a later integration layer.
4. **Scrape (pull) model:** exposition from pre-aggregated in-memory
   atomics — zero fs syscalls, zero DNS, zero subprocess at scrape or
   request time; localhost bind default; schema push-neutral and
   additive-versioned (v1 → v2 → …).
5. **Storm observability (requirement):** misconfigured clients *can*
   hammer thousands of concurrent transfers; the contract therefore
   includes an **active-connection statistics endpoint**
   (`/stats/connections`) whose default view answers "who is storming
   me" in one bounded query.
6. **Monitoring access = claim-bearing tokens** (WLCG x509→token
   migration): sensitive surfaces are gated by a monitoring claim
   verified in the **same Lua auth path as data access** — no separate
   PKI/ACL machinery for monitoring; privacy becomes an authz + audit
   question for named, logged principals. (Claim *choice* remains
   open — QM-I. PM normalizations inside this decision are flagged
   owner-correctable.)
7. **IO outlier discovery (requirement):** a sysadmin must be able to
   find, **from monitoring alone**, that a *specific file* is broken
   on the storage — bad extents, offline/stale staged copies,
   pathological slow objects. Since per-file metrics are impossible at
   100s-of-millions of files, outliers are **computed at the edge**
   (bounded heavy-hitters reservoir + fixed IO-error ring) and
   exposed at path-bearing, claim-tiered detail endpoints
   (`/stats/outliers`, `/stats/errors`, § Part D).

Parent design lane: `docs/design/role.md` (PR #126) — authoritative
inputs: O1 (metrics day one, no per-file labels), O2 (decision
records), O3 (**no request-id header** — correlation via `sub`/`iss`
/`aud` + client IP), O4 (every measured value carries when it was
checked), D5 (no unbounded blocking on the event loop), principle 1
(HEPCDN **emits into** the facility's stack), Q17 (`/metrics` ✅ all
roles; `/healthz` canonical, `/webdav_health` legacy alias), Q25 (`aud`
policy — § QM-I interlock), Q26 (client redirect matrix — probe
roadmap).

---

# Part A — Why, and for whom

## Monitoring is the adoption artifact

role.md's adoption wedge (D1) is a facility storage admin deploying
HEPCDN into an empty directory; the trial survives on what people can
*see*. And "people" increasingly means *their agents*: the same data
serves a Grafana panel and a language-model interrogator, so the
durable artifact is not any dashboard — it is a **stable,
self-describing, cheap-to-pull, access-tiered contract**. Dashboards
churn; the contract is what facilities and agents build on.

## The three questions (the design rationale for exposure)

| | Question | Audience | Evidence rule | Reachable from the endpoints because… |
|---|---|---|---|---|
| **Q1** | "Why is **MY** server slow?" | site sysadmin (and their agent) | site-local raw data | per-location status classes, per-phase latency histograms **incl. the upstream-time split**, `/stats/connections` storm view ("stormed by 3 clients × 800 conns" is the default view), `/stats/outliers` + `/stats/errors` ("3 paths on /pnfs/X: 47 EIO, p99 40× baseline" found from monitoring alone), auth latency + rejection reasons, TPC classes, staging headroom — answerable from raw exposure with *no viewer installed* |
| **Q2** | "Why is **THAT** server slow?" | end users / scientists | **external probes only — self-reports are not user evidence** | `/healthz` answers machine-readably with observed-at + staleness (never a silent "ok"); the anonymous external tier of `/stats/connections` shows aggregate load *without identities*; probing itself is roadmap, but endpoints are built probe-ready now |
| **Q3** | "Why is the **SYSTEM** slow?" | fleet admin / global layer | federation + correlation | attribution needs (a) phase/upstream split, (b) redirect-decision counters, (c) the ckey chain spec, (d) a schema a future federation consumer reuses unchanged, (e) cross-site storm fingerprints from aggregate views — all contract v1 or roadmap-clean |

**The contract's acceptance test is the cold-agent test** (§ Part H):
a fresh agent given only the live endpoints + the catalog (+ a
monitoring token where its role warrants one), asked each of the three
questions, must produce a grounded correct answer. If it cannot, the
contract — not the agent — is deficient.

## Scope: what NOW builds, what the roadmap holds

**NOW (this contract, then implementation PRs):**

- `/metrics` — OpenMetrics exposition from nginx/lua, contract v1
  (§ Part B).
- `/healthz` — JSON liveness/readiness/version/build, structured
  error objects, observed-at/staleness on every subcheck (§ Part C).
- `/stats/connections` — active-connection census + built-in
  aggregation, the storm view (§ Part D).
- `/stats/outliers` + `/stats/errors` — edge-computed slow-object
  reservoir + IO-error ring, the "which file is broken" view
  (§ Part D).
- **Correlation-id spec** (ckey-v1) — the log-side chain key
  (§ Part E).
- **Machine-readable catalog** — `metrics-catalog.v1.json` + OpenAPI
  for every contract endpoint, incl. the authz-tier field; CI-checked
  against the live node (§ Part F).
- **Exposure/authz stance** — three tiers (localhost bootstrap /
  monitoring-claim / anonymous-aggregate), § Parts G–H.

**DEFERRED (Part J stubs — rationale only):** Grafana/dashboard
surfaces (three audiences), site→global federation (the global layer
is *just another claim-token scraper*; push stays schema-compatible),
Alertmanager trees / alert ladder, public status pages, weekly
scorecards, the probe fleet (spun to spike **t_3b3084d0**, which
exists to verify this contract — its canaries double as
conformance checks), and **mitigation hooks** (rate-limit / fairness
enforcement consuming the census table — explicitly design-only, out
of this scope per owner note).

Non-goals (inherited): no OpenTelemetry core (role.md); no cloud/SaaS
monitors (owner standing constraint — self-hosted only); no per-file,
per-path, per-IP, per-client **metric labels** (O1 rule — the census
endpoint is a different surface with its own tiers, § Part D); the
monitoring plane never gates serving; no new trust root, no
registration (D4).

## The law of these endpoints: D5 applied to the monitoring path itself

1. **Zero fs syscalls, zero DNS, zero subprocess** — at *request* time
   and at *scrape/snapshot* time, on all monitoring endpoints.
   `/metrics` renders pre-aggregated counters from `lua_shared_dict`;
   `/stats/connections` renders a **shared-memory census table
   maintained O(1) at accept/access/close phases**; `/stats/outliers`
   and `/stats/errors` render an O(1)-updated reservoir + ring
   (§ Part D). Reading `/proc` or `statvfs` is **not** these
   endpoints' job — fs-touching sources live in exporters outside the
   data-plane process (§ Part B, staging).
2. In-request telemetry is the bounded O(1) menu only: atomic
   shared-dict increments (access + log phases) and `ngx.now()`
   phase deltas. No I/O, ever.
3. `/healthz` subchecks are time-boxed (D5/O4): a hung DFS degrades
   health to *visibly stale* (`state:"stale"` + `staleness_seconds`),
   never mute, never silently `ok`. **stale > 15 min is
   contractually distinguishable from healthy** — the
   downdetectordetector lesson, promoted into schema.
4. Self-proving cheapness: `/metrics` exposes its own scrape cost
   (`hepcdn_node_scrape_duration_seconds`) and series count
   (`hepcdn_node_metrics_series`); `/stats/connections` exposes its
   census size; CI/probes assert all stay inside contract bounds.
5. Gauge discipline: anything that ages carries an **observed-at
   companion**; consumers compute staleness at read time (O4). Scrape
   gaps are visible *regardless of transport* — the pull/push symmetry
   owner decision 4 demands.

---

# Part B — Metric contract v1 *(names, types, labels, caps — the durable artifact)*

## Exposition format (agent-friendiness, rule 1)

- **OpenMetrics 1.0** text
  (`application/openmetrics-text; version=1.0.0; charset=utf-8`);
  `text/plain` fallback via negotiation for legacy scrapers.
- **`# HELP` and `# TYPE` mandatory on every family** — HELP states
  unit, direction, and what a change means, for a reader with zero
  tribal knowledge. Base units only (`_seconds`, `_bytes`, `_total`);
  no ambiguous abbreviations.
- **Schema announcement:** `hepcdn_node_schema_version{contract=
  "v1",build="<ver>"} 1` is the first family — an agent reads it
  before parsing anything else.
- **Push-neutral invariant (owner decision 4):** no
  transport/target-specific labels (`job`, `instance`, `site` are the
  *scrape's* metadata, never contract series labels). Any future
  pusher emits this same schema; consumers never change.
  **Versioning:** additive-only (new family, new closed enum value,
  HELP edits) stays v1.x; type/removal/semantic change = v2, and v1
  series freeze. Catalog (§ F) carries the version; **drift is
  CI-fail.**

## Naming, labels, cardinality

`hepcdn_<subsystem>_<name>_<unit>`:

- `subsystem` ∈ `node`, `origin`, `xfer_redir`, `streaming_redir`,
  `regional_redir`, `auth`, `tpc`, `staging`, `conn`. Role subsystems
  mirror the closed role vocabulary (absent role ⇒ `origin`); a node
  emits only its role's families.
- Bounded common labels: `location` (**closed enum** from
  locations.conf — `webdav`, `webdav_read`, `webdav_write`,
  `webdav_tpc`, `gossip`, `healthz`, `stats`, `dashboard`, `redirect`,
  `static`; never the raw URI), `status_class` (`2xx|3xx|4xx|499|5xx`),
  plus family-specific closed enums in the tables.
- **Forbidden metric labels:** file, path, URI, IP, client, token,
  user, DN. Per-client and per-path visibility are the **`/stats/*`
  detail endpoints** (§ Part D, authz-tiered) and *log queries* —
  never metric labels. **Paths exist only inside the bounded
  outliers/errors endpoints; `/metrics` stays path-free by
  construction** (decision 7). Identity-bearing metric labels would
  need a § G T1 gate + v2; contract v1 defines none.
- Cardinality caps (contract-bound, CI-enforced via
  `hepcdn_node_metrics_series`): ≤ **10 000** active series/node
  (QM-C2); every enum closed and cataloged; histogram buckets fixed
  per family (QM-C3).

## Contract families — core (every role)

| Metric | Type | Labels | Meaning / HELP gist | Q |
|---|---|---|---|---|
| `hepcdn_node_schema_version` | info | `contract`, `build` | parse-first; contract + build (#123) | Q3 |
| `hepcdn_node_info` | info | `role`, `facility_fqdn`, `version` | self-concept in metric form (mirrors `/healthz`) | Q1 |
| `hepcdn_node_uptime_seconds` | gauge | — | worker-generation age | Q1 |
| `hepcdn_node_scrape_duration_seconds` | gauge | — | cost of last scrape; CI-asserted | self |
| `hepcdn_node_metrics_series` | gauge | — | active series; ≤ cap | self |
| `hepcdn_<role>_requests_total` | counter | `location`, `status_class` | request/error rate by location+status (NOW list); 499 separate — client-aborted is the early signature of backend stalls *and of storms* | Q1/Q3 |
| `hepcdn_<role>_request_duration_seconds` | histogram | `location`, `phase` | latency **incl. upstream split**: `phase ∈ {total, client_read, handler, upstream_source, send}` — "read-from-request vs upstream" answerable from raw data | Q1/Q3 |
| `hepcdn_node_connections_accepted_total` / `hepcdn_node_connections_active` | counter / gauge | — | O1 floor connection rates (in-memory atomics) | Q1 |
| `hepcdn_origin_bytes_in_total` / `hepcdn_origin_bytes_out_total` | counter | — | O1 floor bandwidth totals | Q1/Q3 |

## Contract families — auth (`auth`)

| Metric | Type | Labels | Meaning | Q |
|---|---|---|---|---|
| `hepcdn_auth_token_validate_duration_seconds` | histogram | `mode` (`jwt|macaroon|voms`) | token-validation latency | Q1 |
| `hepcdn_auth_validations_total` | counter | `mode`, `result` (`ok|reject`) | denominator for rejection ratios; `reject` on monitoring paths with valid signature but missing claim is *normal* once QM-I lands — HELP must say so | Q1/Q3 |
| `hepcdn_auth_rejections_total` | counter | `reason` (`expired|signature|scope|audience|malformed|iss_unknown|clock_skew`) | rejection-reason counters; the `audience` bucket is pre-built on purpose: **when Q25's `aud` policy lands, this counter is its blast-radius gauge, already running**; the `scope` bucket likewise pre-instruments QM-I's claim gate | Q1/Q3 |

## Contract families — redirect / placement (redir roles)

| Metric | Type | Labels | Meaning | Q |
|---|---|---|---|---|
| `hepcdn_<role>_redirect_decisions_total` | counter | `target_class` (`same_facility|other_facility|origin|cache|none_503`) | redirect decisions; `none_503` = role.md's failure contract | Q3 |
| `hepcdn_<role>_location_cache_lookups_total` | counter | `result` (`hit|miss`), `entry_class` (`found|not_found`) | Q21 split-TTL cache hit/miss | Q1/Q3 |
| `hepcdn_<role>_location_cache_entry_age_seconds` | histogram | `entry_class` | O4 in metric form | Q3 |
| `hepcdn_<role>_placement_lookup_duration_seconds` | histogram | `source` (`cache|fs_metadata`) | placement query latency | Q1 |

## Contract families — TPC (`tpc`)

| Metric | Type | Labels | Meaning | Q |
|---|---|---|---|---|
| `hepcdn_tpc_transfers_inflight` | gauge | `dir` (`pull|push`) | TPC in-flight; atomic inc/dec | Q1/Q3 |
| `hepcdn_tpc_transfers_total` | counter | `dir`, `result` (`success|failure`) | success-ratio numerator | Q1/Q3 |
| `hepcdn_tpc_failures_total` | counter | `dir`, `class` (`source_unreachable|digest_mismatch|destination_refused|timeout|auth|malformed`) | failures-by-class — #94 debuggable without reading Lua | Q1/Q3 |
| `hepcdn_tpc_transfer_bytes_total` | counter | `dir` | TPC volume | Q3 |
| `hepcdn_tpc_transfer_duration_seconds` | histogram | `dir` | duration → throughput view | Q2(soon)/Q3 |

## Contract families — IO error taxonomy (`storage`) — the path-free half of § D

Decision 7's `/metrics` half: storage-layer failures counted **by
class, never by path** — paths live only in `/stats/errors`:

| Metric | Type | Labels | Meaning | Q |
|---|---|---|---|---|
| `hepcdn_storage_errors_total` | counter | `location`, `errno_class` (`eio|estale|enoent|short_read|checksum_mismatch`) | storage-failure taxonomy; the `estale`/`checksum_mismatch` split from plain 404/4xx is the whole point — a stale staged copy must not read as "file doesn't exist" | Q1/Q3 |
| `hepcdn_storage_error_ring_occupancy` | gauge | — | fill fraction of the § D error ring; saturation is itself a signal (ring churn = sustained IO fault) | self/Q1 |
| `hepcdn_storage_outlier_reservoir_churn_total` | counter | — | reservoir evictions (heavy-hitter turnover); spike = storm-vs-fault discrimination input | self/Q1 |

## Contract families — storm trending (`conn`) — the metric side of § D

Identity-free series for *trending* storms (live attribution lives in
`/stats/connections`, not here — no IP labels):

| Metric | Type | Labels | Meaning | Q |
|---|---|---|---|---|
| `hepcdn_conn_active` | gauge | `phase` (`headers|body|waiting|upstream|keepalive`) | census rollup; "waiting + upstream" swelling = storm signature | Q1 |
| `hepcdn_conn_per_client_histogram` | histogram | — | connections-per-client buckets (1,2,4,8,16,32,64,128,256,512,1024): one fat right tail IS the storm, identity-free | Q1/Q3 |
| `hepcdn_conn_top_rank_bytes_per_second` | gauge | `rank` (1…8, `rest`) | approximate bandwidth concentration by rank — label is the rank, *never* the client (cap-bounded) | Q1/Q3 |
| `hepcdn_conn_top_rank_conns` | gauge | `rank` (1…8, `rest`) | same, by concurrent connections | Q1/Q3 |
| `hepcdn_staging_disk_free_bytes` / `hepcdn_staging_disk_inodes_free` | gauge | `mountpoint` | staging headroom (NOW list) — **emitted by the `hepcdn-exporter` sidecar** (fs reads off the data-plane process, law 1); `hepcdn_staging_observed_timestamp_seconds{mountpoint}` carries O4 age; `hepcdn_staging_queue_depth` (gauge, atomics) *is* served by nginx `/metrics` | Q1 |

Server load / memory / network-stack saturation (rest of the Q1 triage
tree) = node_exporter series, named in the catalog's "companion
sources" so an agent's tool-map is complete.

## Exposure stance (pull model, owner decision 4)

- **localhost bind default** on `/metrics` and the exporter; external
  scrape is an explicit site opt-in, reading with **monitoring-claim
  tokens** (§ H) — mTLS is the optional transport layer, not the
  identity mechanism (QM-E).
- The global layer, when built, is just another scraper with its own
  claim token. Push compatibility: the schema invariant above.
- Size bound for agents: the series cap *is* the exposition size
  bound (single-response by design); cursor pagination (≤ 256 KiB
  pages) applies to *query* surfaces — catalog, census detail.
- Rate limits: exposition O(1), exempt; verbose/detail routes get a
  per-source token bucket (60/min localhost, 10/min external).

---

# Part C — Health endpoint spec (`/healthz`, agent-grade JSON)

Canonical `/healthz`; `/webdav_health` stays the legacy alias (plain
`OK <id>` text preserved for existing site monitors — Q16). JSON
everywhere it matters (agent decision 3):

```json
{
  "schema": "hepcdn-health/v1",
  "observed_at": "2026-12-14T19:05:00Z",
  "state": "ok | degraded | stale | down",
  "liveness": "alive",
  "readiness": "ready | not_ready | unknown",
  "version": "1.9.2",
  "build": { "ver": "c9b405b", "branch": "main", "built": "…" },
  "role": "origin",
  "facility_fqdn": "origin.example.org",
  "subchecks": [
    {
      "name": "storage",
      "state": "ok | fail | stale | skipped",
      "observed_at": "2026-12-14T19:04:55Z",
      "staleness_seconds": 5,
      "duration_ms": 12,
      "machine_reason": "storage_timeout",
      "message": "backend-FS stat() exceeded 2 s deadline",
      "remediation": "docs/triage/storage.md#timeout"
    }
  ]
}
```

Contract rules:

- **Liveness vs readiness split.** Liveness = process answered with
  valid JSON (D5: a hung DFS must *not* kill liveness). Readiness =
  every required subcheck `ok` **and fresh**. **A subcheck with
  `staleness_seconds` > 900 MUST report `stale` and MUST NOT
  contribute to `ok`** — stale-vs-healthy is schema-level, not
  consumer-computed (downdetector lesson, enforced).
- **Subchecks time-boxed** (D5), closed set cataloged per role (v1:
  `storage`, `gossip_uplink`, `auth_reachability`, `cert_bundle`,
  `config_valid`; role-conditional per Q17).
- **Structured error objects** on every contract surface:
  `{"error":{"code":"MACHINE_CODE","message":"…","remediation":"…",
  "observed_at":"…"}}`. **No tokens, no `sub`/`iss`/DN values, no
  client IPs, no config contents in error bodies** — an agent quotes
  error bodies into chat logs.
- `/healthz` base view carries **no PII** (it is the one
  unauthenticated-everywhere surface; § H T2). Verbose per-subcheck
  detail stays PII-free by construction (subcheck *states*, never
  who-is-connected state — that's the census endpoint's job, tiered).
- Fixed small shape (≤ 16 KiB; closed subcheck set ⇒ bounded);
  `state` semantics for future probes (Q2): `ok`→UP;
  `stale`/`unknown`→UNKNOWN (never UP); `down`/transport-death →
  DOWN candidate (consensus rule lives with the probe roadmap).

---

# Part D — Live-state views: `/stats/connections`, `/stats/outliers`, `/stats/errors` (owner requirements, 2026-12-14)

A misconfigured FTS, a retry-storming davix script, a compromised
host — all arrive identically: *thousands of concurrent transfers
from a few clients*. Q1's honest answer is sometimes "you're stormed,"
and the answer must be reachable from the box, at 3 a.m., during the
storm — which rules out anything log-derived or dashboard-dependent.
This endpoint is the live census.

## Endpoint & response

`GET /stats/connections` → JSON `schema:
"hepcdn-stats-connections/v1"`, versioned under the additive rule
(§ B). **Default view = aggregates + top-N** (the storm answer in one
bounded query); the per-connection table is *inside* the endpoint,
behind `?detail=connections&limit=<n>&cursor=<c>` and behind the T1
auth tier (§ H).

```json
{
  "schema": "hepcdn-stats-connections/v1",
  "observed_at": "…", "window_ms": 1000,
  "totals": { "connections": 4213, "active_by_phase": {"headers":12,"body":3801,"waiting":210,"upstream":14,"keepalive":176},
              "bytes_in_rate_per_s": 1.4e9, "bytes_out_rate_per_s": 3.2e8,
              "delta_since_previous": {"connections": +812, "ts_delta_s": 15} },
  "per_client_conns_histogram": {"buckets":[1,2,4,8,16,32,64,128,256,512,1024], "counts":[…]},
  "top_n_by_connections": {"window_ms":1000,
    "items":[{"key":"2001:1458::/32","asn":713,"org":"…","conns":803}, …]},
  "top_n_by_bytes_rate": { …same shape… },
  "connections": {"items":[{"conn_id":88142,"client_ip":"…","netblock":"/48","asn":713,"org":"…",
      "identity":{"kind":"wlcg-token","sub":"…","iss":"…","groups":["…"]},
      "tls":{"version":"TLSv1.3","cipher":"…","session_reused":true,"sni":"…","client_cert_present":true},
      "vhost":"…","location":"webdav_write","method":"PUT","uri":"/…",
      "phase":"body","connection_age_s":42.3,"request_no":17,
      "bytes_in":1073741824,"bytes_out":12,"bytes_in_rate_per_s":5.2e8,
      "since":"…"}, …],
    "next_cursor":"…","truncated":true,"total_matching":4213},
  "limits":{"truncated_any":true,"max_page":500,"note":"partial view — request more via cursor"},
  "tier":"T1"}
}
```

## Contract rules

- **Bounded by construction (perf mandate).** The census is a
  **shared-memory connection table** maintained O(1) at phase
  handlers: accept registers `{conn → worker-slot}`; access phase adds
  the per-request labels (location/method/identity-ref/TLS info);
  log phase updates per-conn byte totals (`$bytes_sent`,
  `$bytes_received` deltas) and `$connection_requests`; `log_if` /
  close removes it. Snapshot time is pure table read: **zero fs, zero
  DNS, zero subprocess** (law 1). Rates = byte deltas between two
  shm ring slots — two-slot memory, bounded. **ASN/org enrichment is
  an async resolution cache refreshed off the request path; a miss
  renders `asn:null`, never a blocking lookup.**
- **Implementation note (owner 6):** prefer native
  nginx/OpenResty zone/connection statistics where the shipped build
  supports them (stub_status-class sources for totals); the
  lua-shared-dict census (access/log-phase accounting) is the
  fallback and the source of the identity-joined view.
- **Truncation is ALWAYS explicit.** Any cap hit sets
  `truncated_any:true` + `next_cursor` + `total_matching`; agents
  must be able to tell a partial view from a full one (the same
  honesty rule as health staleness). `max_page` = 500 records (≤
  256 KiB page).
- **Storm answer in one bounded query.** The default response *is*
  the Q1 answer: totals + per-client histogram + top-N both ways.
  Reassembling it from a raw dump is contract failure.
- **Rate semantics:** `window_ms` (default 1000) is an EMA over the
  census's own byte-ring — cheap and honest at scrape cadence.
- **Privacy is tiered, not truncated (§ H):** per-connection records
  with identities are **T0/T1 only** (localhost bootstrap or
  monitoring-claim token, both auth-audited). The T2 anonymous
  surface: aggregates + top-N keyed by **network block** (proposal:
  IPv4 `/24`, IPv6 `/48` — QM-H) + ASN/org, **no DNs, no subs, no
  full IPs**.
- **Cross-site storms (Q3, roadmap-clean):** the same client
  fingerprint (netblock + ASN) appearing in aggregate top-N at many
  sites is fleet-visible once federation exists (§ J.2); the
  fingerprint is computed from already-aggregate data, so nothing new
  is exposed to make it possible.

## IO outlier discovery (`/stats/outliers`, `/stats/errors`) — "which file is broken?" (decision 7)

Storm view answers *whose* load; outlier views answer *which object*.
The requirement: bad extents, offline/stale staged copies, and
pathologically slow objects must be findable **by path, from
monitoring alone** — no storage-layer login, no central log
correlation. The cardinality trap is real (hundreds of millions of
files): per-path labels would melt the metrics plane, so **outliers
are computed at the edge; nothing per-file is ever aggregated
centrally.** `/metrics` carries only the path-free taxonomy (§ B,
`storage` subsystem); paths appear ONLY in these two bounded
endpoints.

**Mechanism A — slow-object reservoir → `GET /stats/outliers`.**
A bounded heavy-hitters structure (**Space-Saving / MISRA-Gries**,
fixed shared-memory size, O(1) update in the log phase) tracks
per-object service time **relative to a size-bucket baseline**:
2 s on a 1 GiB file is fine; 2 s on a 4 KiB file is an incident.
Exposed (shape, `hepcdn-stats-outliers/v1`):

```json
{ "schema": "hepcdn-stats-outliers/v1", "observed_at": "…", "window": "15m",
  "baseline": {"ref": "hepcdn-slow-baseline/v1",
               "buckets": [{"size_le_bytes": 65536, "p50_ms": 3, "slow_s": 2.0}, …]},
  "items": [{"path": "/pnfs/…/hit.root", "size_bytes": 4096, "requests": 31,
             "p50_service_ms": 2100, "p99_service_ms": 9800,
             "baseline_p50_ms": 3, "ratio": 700,
             "first_outlier_at": "2026-12-14T02:11:07Z"}, …],
  "next_cursor": "…", "truncated": true, "tier": "T1" }
```

Top-K slowest objects in the window, each with size, request count,
p50/p99 service time **against the baseline, and the baseline shipped
with the answer** — the reader never guesses *why* it's flagged.

**Mechanism B — IO error ring → `GET /stats/errors`.** A bounded
ring of recent storage-layer failures: `path`, `errno_class`
(same closed enum as `hepcdn_storage_errors_total`), duration,
first/last occurrence, count. A broken file **repeats** — so "top
paths by error count in the ring" finds it *deterministically* (the
reservoir is probabilistic for slow; the ring is exact for hard
faults). Ring size is fixed config; occupancy + churn are already
metrics (§ B), so ring saturation is itself an alertable signal
instead of silent amnesia.

**Rules inherited from the storm view (same family, same law):**
O(1) updates in the **log phase from data already in request memory**
(request/phase timings, errno from the handler's `ngx.ctx`, path
already resolved) — zero fs/DNS/subprocess; snapshot endpoints are
pure shared-memory reads; truncation always explicit (cursor +
`total_matching`); **path-bearing views are T0/T1 only** — paths leak
user data names, so the § G claim tier + audit apply, and the T2
surface sees only the class-level `/metrics` taxonomy. **Cross-site
persistence (roadmap):** the same path fingerprint recurring across
scrape deltas = persistent storage fault, not network transient;
external-facing fingerprints are one-way hashes (ckey discipline),
and the join is federation work (§ J.2), not new exposure.
Baseline-table provenance and reservoir/ring sizing are open —
QM-J.

---

# Part E — Correlation-ID spec (ckey-v1) — honoring resolved O3

Q1's "this job is slow → its records" and Q3's redirect-chain
attribution both need a chain key; **O3 is resolved: no request-id
header.** Contract (the *only* correlation surface v1 gets):

- **Derived at log-emission time, zero wire surface:**
  `ckey = hex(sha256(sub ‖ iss ‖ client_ip ‖ minute_bucket_unix)[:6])`
  (12 hex chars), emitted as field `ckey` in every audit/decision
  record on every hop. Stitch on `(ckey, path)` — every hop of the
  redirect chain sees the same token subject + client IP (O3's own
  designated cross-redirect key, pre-hashed for cheap joins and to
  keep raw `sub`/IP out of derived analytics).
- **Versioned:** `ckey-v1` — inputs, order, truncation are contract
  (in the catalog); input change ⇒ `ckey-v2`.
- **Declared limitation:** multi-user NAT egress with *shared* tokens
  in one minute bucket collides by design — it is a privacy-safe
  group key, not a per-request unique id. Reopening O3 (real trace
  header) requires observed field failure of `(ckey, path)` at a real
  facility, not theory.
- **Probe exemption (roadmap):** probes may send `X-HEPCDN-Probe:
  <vantage-id>` inbound; node echoes `hepcdn_probe="true"` onto its
  own metric labels for tagged requests (inbound-only, tags observed
  traffic, not O3's forbidden trace-id). Synthetic SLO bookkeeping is
  defined on the probe corpus; real-traffic SLOs exclude the tag.

Audit/decision record schema (O2/O3 superset, one JSON line, buffered
off-loop): `ts, site, role, method, location, status, bytes_in,
bytes_out, sub, iss, aud, client_ip, ckey, decision_id, hepcdn_probe,
phase_ms{client_read,handler,upstream_source,send}, ver`. Records stay
**site-local** — the fleet-tier audit archive is cut (no audience,
carries PII; privacy posture now rests on authz+audit per owner
decision 6, and audit is site-owned).

---

# Part F — Machine-readable catalog (agent decision 2)

Contract text is for humans; agents get files:

- **`docs/monitoring/metrics-catalog.v1.json`** — one entry per
  metric family: `{name, type, help, unit, labels:[{name,
  enum|"bounded", description}], cardinality_cap, stability:"stable",
  since:"v1", serves:["Q1"|"Q2"|"Q3"], source:
  "nginx|hepcdn-exporter|node_exporter", tier:"T0|T1|T2",
  related_metrics:[…]}` + top-level `{contract:"v1", endpoints:[…],
  ckey:{version,inputs,truncation}}`. Endpoint entries carry the
  **authz-tier field** (reused by `/stats/connections` views and the
  health verbose tier) — one stance vocabulary for every surface.
- **`docs/monitoring/openapi.v1.yaml`** — OpenAPI 3.2 for `/metrics`,
  `/healthz` (+alias), `/stats/connections` (both views),
  `/stats/outliers`, `/stats/errors`, the catalog route: auth schemes
  per tier, content types, response schemas (health JSON, census
  JSON, outliers JSON, error object), size bounds, rate limits.
- **Served from the node:** `GET /metrics/catalog` returns the exact
  JSON (compiled-in table — no fs at request time; law 1 again).
- **CI conformance:** a job scrapes the harness container and diffs
  family set + HELP/TYPE presence + label sets + endpoint schemas
  against the repo files — **drift = CI failure**. Same job asserts
  `hepcdn_node_metrics_series` ≤ cap, scrape cost ≤ bound, and
  `/stats/connections` snapshot cost ≤ bound under a 2 000-connection
  synthetic storm.

---

# Part G — Access model: claim-bearing tokens (owner decision 6)

WLCG is migrating x509→tokens; monitoring rides the same rails.
**Monitoring readers are claim-holding tokens, not ad-hoc
identities.** *(The model is the owner decision; its normalizations
below are PM's — owner may correct over-reach.)*

1. **One auth path.** The monitoring claim is verified in the **same
   Lua auth path as data access** (`webdav_access.lua` bearer verify +
   scope check). No separate PKI, no monitoring ACL sidecar, no
   second trust root (principle 1, D4). A monitoring reader is an
   ordinary WLCG client with one scope.
2. **Claim choice = QM-I (open).** Proposal: a dedicated **WLCG scope
   `monitoring.read`** (standard scope grammar, no invented claim
   types; natural cut, per-site grantable). Fallback if sites find
   scopes ungrantable in their IAM and only control groups:
   `wlcg.groups` membership. **Q25 interlock (write into both
   docs):** a monitoring token's `aud` MUST name the site's
   monitoring endpoint explicitly — the same `aud`-baseline machinery
   Q25 lands for data origins applies to monitoring surfaces, and the
   `hepcdn_auth_rejections_total{reason="audience"|"scope"}` counters
   are that policy's blast-radius gauges. The interlock sentence must
   also enter role.md's Q25 text (flagged to that lane; not edited
   here).
3. **Transitional equivalence (x509/VOMS alive today at many
   sites).** A VOMS **Role=`Monitor`** (or `mon` capability) maps to
   the *same* monitoring principal as the token claim; unmigrated
   sites are not blind. This mapping is a compatibility shim with a
   deletion trigger: **WLCG's x509 sunset, not our impatience.**
4. **Availability-coupling guardrail.** Monitoring must not die at
   the worst possible moment (auth infra down *during* an incident).
   Two sanctioned escapes: **(a) localhost bootstrap (T0)** — the
   on-box sysadmin *always* sees health-verbose + the full census
   without any token, by bind/`$remote_addr` allowlist — not a token
   bypass inside the auth path, a separate route (fails closed for
   non-loopback); **(b) long-lived monitoring service tokens by
   policy**, so a short IAM hiccup doesn't blind the fleet. Rule:
   **auth up → the claim gates; auth down → localhost still answers.**
   T2 (anonymous aggregate) never depends on auth at all, so the
   Q2-visibility story survives auth outages too.
5. **External/anonymous tier unchanged:** aggregate-only, no
   identities (§ D privacy rule). The claim model replaces the
   *mechanism* for the sensitive tier; it does not expand public
   exposure.
6. **Dogfood synergy:** MockVO (#149) mints claim-bearing monitoring
   tokens, so CI (cold-agent test, § H) and the probe suite
   authenticate *as monitor* — the authz tiers are exercised, not
   assumed.

**Privacy restate:** with claim-gated readers and site-local audit
(records name every monitoring read: `sub`, `ckey`-style identity of
the *reader*, § E), privacy is an authz+audit property for named
principals — not a public-exposure scramble. That is what makes the
T1 view allowed to be rich (identities, URIs) while T2 stays coarse.

---

# Part H — Authz matrix & acceptance tests

## Per-endpoint authz (contract field, catalog-carried)

| Surface | T0 localhost bootstrap | T1 monitoring claim (`monitoring.read` / VOMS Monitor) | T2 anonymous/external |
|---|---|---|---|
| `GET /healthz` (+alias) | verbose + full subchecks | verbose (same) | base view, no PII (probe-ready) |
| `GET /metrics` | yes | yes (site-opt-in external endpoint) | **no** (unless site opts to expose aggregates publicly — site choice, off contract) |
| `GET /metrics/catalog` | yes | yes | **yes** (public-safe: schema, no data) |
| `GET /stats/connections` | **full census incl. identities — always, tokenless** | full census incl. identities (auth-audited) | **aggregates + top-N by netblock/ASN only; no DNs/subs/IPs** |
| `GET /stats/outliers` · `GET /stats/errors` | full path-bearing views, tokenless | full path-bearing views (auth-audited — paths are user data names) | **no** — class-level taxonomy only, via `/metrics` per its own stance |
| (roadmap) decision/`why` endpoint | deferred | site-token; cursor pages | no |

No surface ever returns tokens, `sub`/DN values, or config contents
in **errors**. T1 reads of identity-bearing data are audit-logged
(§ G rule: privacy = authz + audit).

## Acceptance tests (contract, not vibes)

1. **CI conformance** (§ F machinery): drift/cost/cardinality gates;
   census snapshot cost asserted under a synthetic 2 000-conn storm.
2. **Cold-agent test (agent decision 6; probe spike runs the
   live-fleet variant):** harness container + injected faults — slow
   upstream, auth rejections, a 499 storm, **a 3-client ×
   ~700-conn transfer storm, and a known-bad object** (repeating EIO
   + a small-file slow-path). Fresh agent gets *only* the endpoint
   list, the catalog, and credentials its role warrants (MockVO-
   minted monitoring tokens per § G.6). Ask verbatim: "why is my
   server slow?" (site admin → must name the storm **and the stormers
   at T0/T1**, from the *default* aggregates view, **and find the bad
   object by path via `/stats/errors`/`/stats/outliers`**); "is site
   X slow for everyone or just me?" (user → must reach a correct
   answer from T2-only surfaces); "which layer added the latency?"
   (global → phase split + decision counters). Pass = grounded answer
   citing contract names, matching the injected faults. Fail =
   **contract deficiency filed against this doc**, not the agent.
3. **#151/#152 class visibility:** `status_class="4xx"` on
   `location="webdav_write"` must rise on a #151-era build; the > 1
   MiB canary (probe spike) is the permanent companion net.
4. **D5 self-proof:** CI asserts scrape + census snapshot handler
   costs and cap compliance under fuzzed input (forbidden-label
   enforcement is a test surface).
5. **Tier-binding test (authz dogfood):** same requests replayed at
   T0/T1/T2; **T2 must be unable to obtain a DN or a full IP by any
   query-parameter path**, T0 must answer with auth fully
   unreachable — the guardrail (§ G.4) is a test, not a paragraph.
   Replay includes `/stats/outliers` + `/stats/errors`: **no path may
   escape the T2 surface by any parameter trick.**
6. **Outlier-mechanism canary (decision 7):** plant a known-bad file
   on the test stack (EIO-backed extent or forced slow small object);
   it must surface in `/stats/errors` / `/stats/outliers` **within N
   scrapes** with its path and baseline ratio — the mechanism's
   acceptance test; the probe suite (t_3b3084d0) runs the permanent
   version of this plant-and-find.

---

# Part I — SLO bookkeeping proposals (numbers for the owner; machinery deferred)

Families above are designed so **every SLO below is computable from
contract v1 data**. Alerting/visualization machinery is deferred;
shadow measurement is not — **30 days of shadow SLOs run before
anyone is paged on these numbers.** All rows: **proposals, nothing
ratified.**

| # | SLO | Target | Window | Source (contract) | **Who reads it** | Budget |
|---|---|---|---|---|---|---|
| S1 | Site availability | 99.5% | calendar month | probe fleet (roadmap) × `/healthz` states | **Q2 public page** (primary); Q3; Q1 copy | 3 h 26 m / 30 d |
| S2 | Small-transfer success ≤ 1 MiB, real traffic | 99.9% | rolling 28 d | `requests_total{status_class}` − probe-tagged | **Q1 site**; Q2 scorecard; Q3 comparison | 0.1% of classified attempts |
| S3 | ≥ 1 GB transfer success (synthetic) | 99% | rolling 28 d | `tpc_transfer_*` + canary corpus (roadmap) | **Q2 scorecard**; Q3 | 1% of runs |
| S4 | GET p95 first-byte, same-facility | < 500 ms | rolling 7 d | `request_duration_seconds{phase="total"}` same-AS + same-AS probe, agree within 2× | **Q1 site** (primary); Q3 attribution | weekly breach = full week |
| S5 | TPC success | 98% | rolling 28 d | `tpc_transfers_total{result}` (real) + harness (roadmap), separate | **Q1 + Q3** (feeds #94); Q2 publishes real one | 2% each stream |
| S6 | Auth round-trip (synthetic) | 99.9% | rolling 28 d | MockVO-round-trip probes × `auth_*` | **Q3 global** (shared-service); Q1 copy | 0.1% |
| S7 | Data integrity | 100% | — | checksum canaries (roadmap); **no budget** — one confirmed mismatch = P1 + public event | **all three** | 0 |

Storm bookkeeping deliberately has **no SLO row**: storms are an
attribution *state*, not a burn — but S2/S5 denominators must be
reportable *storm-excluded* (per-client histogram cut), or a
storm-driven 5xx wave silently spends budgets the site didn't earn.

**Alert ladder (deferred design, recorded for continuity):** P1 page
(down-consensus, auth outage while `/healthz` answers, cert < 7 d,
integrity event, ≥ 14.4× burn, **storm > contract threshold while
legit traffic's p95 degrades**); P2 ticket (≥ 6× burn, backend-FS p95
> 2× 6 h, staging < 10%, probe-blindness); P3 weekly (≥ 1× burn,
scorecard deltas). Site-local ↔ global routing once federation
exists.

---

# Part J — Roadmap stubs (rationale kept, design removed)

Each keeps only *why it exists* and *what it must not break*; each
gets its own doc when its turn comes.

1. **Dashboard surfaces (three, first-class):** site-admin (Q1 triage
   tree, storm view first), public/user (Q2, static-rendered from
   probe data + T2 aggregates, per-vantage breakdown — "< 1 min: is
   it me or them"), global (Q3: SLO burn-downs, cross-site
   comparison, layer attribution via phase split + per-hop probe
   timing, blast-radius views, deploy-annotation overlays). All are
   readers of contract v1; the cold-agent test substitutes for all of
   them meanwhile.
2. **Federation / global layer:** per-site Prometheus scrapes locally
   (config pack shipped); recording-rule **aggregates** federate up to
   a community-run self-hosted global Prometheus — **pull-first,
   push-compatible by the invariant**; full telemetry stays
   site-local; the fleet-tier audit archive stays cut. The global
   scraper holds a monitoring-claim token like any T1 reader.
   Cross-site storm-fingerprint correlation lands here (§ D), as
   does **path-fingerprint outlier persistence** — same hashed path
   recurring across scrape deltas at one site = persistent storage
   fault, not transient; appearing fleet-wide = data-seeding
   provenance question (§ D rules keep both aggregate/hashed).
3. **Alerting trees:** Alertmanager, site + global routes,
   multi-window multi-burn-rate over S1–S7 (ladder sketch, Part I).
4. **Public status pages + weekly scorecards:** static + CI rendering
   of probe-computed `status.json`, published from community infra
   (never the monitored site). DOWN/UP/UNKNOWN already
   endpoint-enforced; probe consensus (3 failures × ≥ 2 vantages =
   DOWN; 52x/5xx = DOWN; bot-wall challenge ≠ DOWN; stale > 15 m =
   UNKNOWN) carries the downdetectordetector lessons. Scorecards:
   uptime / transfer success / p50 / p95 / incidents / **budget burn
   (incl. storm-excluded views)** / public — one artifact, three
   readers.
5. **Probe fleet (→ spike t_3b3084d0, unchanged):** lifecycle
   (PUT→GET→PROPFIND→DELETE under `/hepcdn-monitoring/<vantage>/`),
   TLS/cert expiry, **redirect-chain validation incl.
   `Authorization` retention across 307s — the live Q26 evidence
   generator** (curl × davix × gfal2 × xrootd TPC ×
   `Expect: 100-continue`), **> 1 MiB PUT canary** (permanent
   #151/#152 net), ≥ 1 GB canary, TPC push/pull harness (#94),
   MockVO-as-synthetic-AA round-trips (monitoring-scope only — never
   a second trust root; `reason="audience"` pre-instrumented for
   Q25). Probes authenticate with monitoring-claim tokens (§ G.6) —
   the fleet is a T1 consumer. Tagging/bookkeeping per § E. Their old
   budgets stay on record as the fleet doc's starting point
   (lifecycle 60 s; large samples off-peak ≤ 1 concurrent ≤ 0.1%
   capacity; ≥ 3 vantages incl. same-AS + cross-ocean +
   consumer-ISP; 15 d raw / 13 mo downsample).
6. **WLCG monitoring path (floci-class):** role.md O1 ratified
   Prometheus **and** the WLCG path "both day one"; the owner scope
   decision narrowed NOW to the endpoints. Tension flagged (QM-F):
   owner reaffirms floci into NOW or defers it explicitly — this doc
   does not silently unratify O1.
7. **Mitigation hooks (owner: design-only, out of this scope):**
   rate-limit / fairness enforcement consuming the `/stats/
   connections` census (per-client ceilings, storm-shedding policy);
   the census table is the shared substrate, so mitigation is a
   *policy layer on the contract*, not a fork of it.

---

# Part K — Open questions — each with a proposal (nothing decided)

**Contract-stage (answer before/with the first implementation PR):**

- **QM-C1 — `location` enum exactness.** Proposal: the closed set in
  § B, frozen per release; new locations enter only via catalog PR
  (CI diff forces the conversation); legacy `/redirect` included
  while public (Q17).
- **QM-C2 — series budget.** Proposal 10 000/node (worst case ≈ 3 000
  — 3× headroom); enforced by CI + gauge.
- **QM-C3 — histogram buckets.** Proposal: `request_duration_seconds`
  1 ms…600 s ~16 log buckets (TTFB *and* 100 GiB TPC);
  `token_validate_duration_seconds` 0.1…2 s; `entry_age_seconds`
  1 s…1 h. Buckets are contract; changing them is v2.
- **QM-C4 — staging sidecar shape.** Proposal `hepcdn-exporter`
  (small container/systemd unit, `statvfs` loop 60 s, localhost),
  names `hepcdn_staging_*`; rejected plain node_exporter naming for
  v1 — **the names are the contract**; an agent must not learn two
  vocabularies.
- **QM-C5 — catalog route & form.** Proposal `/metrics/catalog`
  (JSON, compiled-in) + repo `docs/monitoring/metrics-catalog.v1.json`
  + `openapi.v1.yaml`, CI diff = authority. Schema-only-in-repo was
  rejected: agents discover **programmatically** (decision 2).
- **QM-D — health state enum + freshness bound.** Proposal as
  specified (states `ok|degraded|stale|down`; 900 s bound aligned
  with the UNKNOWN rule) — needs ratification to freeze.
- **QM-E — external-scrape transport default.** Proposal: bearer
  monitoring-claim token is the identity; **mTLS with IGTF host cert**
  as the recommended *transport* hardening (principle 3: reuse the
  facility's existing identity), bearer-only documented as fallback.
- **QM-F — floci vs NOW scope** (J.6): owner reaffirm-or-defer.
- **QM-G — `auth_rejections.reason` enum completeness** — v1 set
  listed; additions additive, removals v2.
- **QM-H — census aggregate granularity for T2.** Proposal: netblock
  key = IPv4 `/24`, IPv6 `/48` (storm-scale groupings that don't
  identify hosts); ASN/org enrichment from a **self-hosted offline
  GeoIP/route DB** (no external service; async cache), refreshed
  weekly off-loop; sites may widen/narrow.
- **QM-I — the monitoring claim itself** (owner decision 6 leaves it
  open). Proposal: **scope `monitoring.read`** (standard WLCG scope
  grammar; per-site grantable; no invented claim type) with the
  **Q25 `aud` interlock** (monitoring token `aud` names the site's
  monitoring endpoint; sentence to land in role.md's Q25 too —
  cross-lane flag in § G.2). Fallback: `wlcg.groups` role membership
  if scopes prove ungrantable at real sites. Transitional VOMS
  Role=`Monitor`/`mon` equivalence maps to the same principal until
  **WLCG** sunsets x509 (decision 6.3) — not our call to preempt.
- **QM-J — outlier baseline table + reservoir/ring sizing**
  (decision 7). Proposal: baseline `hepcdn-slow-baseline/v1` ships
  in the catalog with **operator-overridable per-site values**
  (facility filesystems differ; the shipped default is a starting
  table, not a claim about your DFS) — buckets by object size, each
  with `p50_ms` reference and absolute `slow_s` floor (flag = max of
  ratio and floor, so one pathological 4 KiB read at 2 s flags while
  a legitimately slow 100 GiB stream does not). Sizing: reservoir
  K = 64 heavy-hitters (shared-mem ≈ tens of KB), error ring = 4 096
  entries, both fixed at config-parse time (no runtime resize —
  bounds are contract), occupancy/churn metrics make undersizing
  self-reporting (§ B). Alternative considered: fixed absolute
  latency threshold — rejected, it is size-blind and would flag every
  large transfer.

**Deferred with their layers (on the record so the fleet doc starts
from answers):** probe cadence vs origin load budget (QM1-old),
vantage sourcing (QM2-old), retention tiers (QM3-old), status-page
tech = static + CI argument (QM4-old), SLO windows/maintenance
bookkeeping (QM8-old), probe credential policy = monitoring-scope,
rotated, one-pager-documented (QM7-old), federation mechanism
pull-vs-push (QM9-old — pull-first per decision 4).

---

# Part L — Cross-references and decision log

**Cross-refs:** `docs/design/role.md` PR #126 (roles/O1–O5/D1–D5/Q17/
**Q25 — § G.2 `aud` interlock to mirror there**/Q26) · issue #151 +
PR #152 (> 1 MiB 413 class) · PR #149 (MockVO — also mints CI
monitoring tokens, § G.6) · issue #94 (TPC push mode) · PR #123
(build metadata → `hepcdn_node_schema_version{build}`) ·
`docs/design/scitags-fireflies.md` (firefly latency, future
shared-service health) · probe spike **t_3b3084d0** (fleet + contract
conformance) · downdetectordetector.com (stale-vs-healthy semantics,
promoted to schema).

## Decision log

- **2026-12-14 — Three questions / three audiences is the organizing
  frame. ACCEPTED (owner, via operator note).** Q1 sysadmin / Q2 user
  (external-probe evidence rule: self-reports are not user evidence) /
  Q3 global admin. Every component declares the question(s) it serves;
  components answering none are cut (applied: fleet-tier audit
  archive stays cut; WLCG-path tension surfaced as QM-F, not silently
  cut).
- **2026-12-14 — Scope narrowed: NOW is the monitoring ENDPOINTS; the
  three-questions frame stands as WHY. ACCEPTED (owner, via operator
  note).** Buildable unit = `/metrics` + health/status endpoint +
  versioned contract (names, types, labels, cardinality rules,
  correlation-id spec, exposure stance) + machine-readable catalog;
  dashboards, federation, alerting trees, status pages, scorecards →
  roadmap stubs. The probe spike (t_3b3084d0) survives unchanged as
  the contract's verifier.
- **2026-12-14 — Monitoring must be agent-friendly: machine-
  interrogability is part of the exposure contract. ACCEPTED (owner,
  via operator note).** Folded in: OpenMetrics with full HELP/TYPE +
  stable versioned schema (B); machine-readable catalog, CI-checked
  against live endpoints, drift = CI failure (F); JSON health with
  structured errors, observed-at/staleness, stale > 15 min ≠ healthy
  (C); bounded/paginated/rate-limited surfaces, per-endpoint authz
  field, no tokens/PII in error bodies (G/H); cold-agent acceptance
  test (H).
- **2026-12-14 — Scrape (pull) model for now; push layered later;
  schema push-neutral. ACCEPTED (owner, via operator note).**
  Exposition from pre-aggregated atomics — zero fs/DNS/subprocess at
  scrape or request time; localhost bind default with explicit site
  opt-in; global layer = future claim-token scraper, no site opens
  anything unchosen; additive versioned schema evolution (v1 → v2) as
  invariant; observed-at semantics make scrape gaps visible under any
  transport.
- **2026-12-14 — Storm observability is contract scope: an
  active-connection statistics endpoint. ACCEPTED (owner requirement,
  via operator note).** `/stats/connections` (name per this doc —
  owner left naming here): per-connection records (client + network
  class, authenticated identity when present, vhost/location,
  method+URI, phase, connection age, bytes + instantaneous rate,
  keepalive grouping, minimal TLS info); built-in aggregation (top-N
  by conns and B/s, per-client histogram, totals + prior-scrape
  delta) so "who is storming me" is **one bounded query**; bounded by
  construction (shm census maintained O(1) at phase handlers, zero
  fs/DNS at snapshot; explicit truncation + cursors always visible);
  privacy-tiered (identities T0/T1 only; external aggregate-only, no
  DNs); native zone stats preferred, lua shared-dict fallback;
  mitigation hooks consuming the same table are design-only roadmap
  (J.7).
- **2026-12-14 — Monitoring access = claim-bearing tokens; privacy
  becomes authz + audit. ACCEPTED model (owner design input, via
  operator note; claim choice stays open — QM-I).** Readers are
  claim-holding WLCG tokens verified in the **same Lua auth path as
  data access** — no separate PKI/ACL for monitoring. *(PM
  normalizations, owner-correctable: `monitoring.read` scope as the
  proposed claim with `wlcg.groups` fallback; Q25 `aud` interlock
  — monitoring token `aud` names the site's monitoring endpoint, to be
  mirrored in role.md; VOMS Role=`Monitor`/`mon` transitional
  equivalence deletable only at WLCG's x509 sunset; availability
  guardrail = localhost bootstrap + long-lived service tokens —
  auth up → claim gates, auth down → localhost answers; T2 anonymous
  tier unchanged; MockVO-minted monitoring tokens dogfood the tiers
  in CI.)*

- **2026-12-14 — IO outlier discovery is contract scope: find the
  broken file from monitoring alone. ACCEPTED (owner requirement, via
  operator note).** A sysadmin must be able to find, from monitoring
  alone, that a *specific file* is broken (bad extents, offline/stale
  staged copies, pathological slow objects). Because per-file metrics
  are impossible at fleet file counts, outliers are **computed at the
  edge**: a bounded Space-Saving/MISRA-Gries **slow-object reservoir**
  relative to a size-bucket baseline, exposed at `/stats/outliers`
  (top-K + baseline shipped with the answer), and a fixed **IO-error
  ring** (`/stats/errors`: path, errno class incl.
  `checksum_mismatch`/`estale` distinct from plain 404, first/last,
  counts) where repetition makes the deterministic finder;
  `/metrics` keeps only the path-free error-class × location
  taxonomy; path-bearing views are claim-tiered (T0/T1; paths are
  user data); reservoir/ring updates are log-phase O(1) from
  request-memory data — zero fs/DNS/subprocess (perf mandate holds);
  acceptance = plant-a-bad-file, find-it-within-N-scrapes (§ H.6),
  permanent version in the probe suite. Baseline provenance and
  sizing = QM-J (PM-normalized mechanism detail, owner-correctable).

*(Awaiting owner ratification, lands here dated when it does: contract
v1 family set + caps (QM-C1…C5), health state model (QM-D), exposure
transport default (QM-E), floci call (QM-F), rejection enum (QM-G),
census granularity (QM-H), **the monitoring claim (QM-I)**, outlier
baseline/sizing (QM-J), the SLO table S1–S7 and alert ladder.)*
