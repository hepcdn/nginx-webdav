# HEPCDN Server Roles & Deployability — Design

Status: **DRAFT — under iteration.** No implementation yet. Part I
defines what roles *are* before any code enforces them; Part II (after
the roles' open questions) covers what makes HEPCDN good to deploy for
the sysadmins who actually run it.

## Problem

Every HEPCDN server today runs identical software with identical behavior:
the same WebDAV handlers, the same gossip mesh, the same dashboard. There is
no concept of a server *type* anywhere in the codebase — `config.lua` has no
role key, gossip carries no role (its per-node record is
URL/epoch/status/timestamp/version/failures — `gossip.lua:8-13`), and nothing
can treat one server differently from another.

We know the fleet will not stay homogeneous. The servers we build today are
**origins** — durable storage where files can be placed and read back later
— but the architecture needs named slots for other functions (discovery,
seeding, aggregation, …) so that behavior, gossip, and topology decisions can
hang off a well-defined identity rather than ad-hoc config keys bolted on per
feature.

## What a role is (proposal)

A role is a **static, operator-declared identity** for a server instance that
answers: *"what job does this server perform in the CDN?"*

Proposed properties:

1. **Declared, not elected.** The operator sets it at deploy time (env var /
   config.json). Servers do not negotiate or vote on roles at runtime.
2. **One role per server.** A server is exactly one role. Composite
   deployments run multiple containers, not one multi-role container.
   ACCEPTED — see Decision log; the architecture itself (data-plane origins
   vs. control-plane intelligencers) makes collocation the one thing roles
   must prevent.
3. **A closed, versioned vocabulary.** Roles are a known set enumerated in
   code. An unknown role string must fail closed at startup, not silently
   degrade — a misconfigured server should refuse to run, not run wrongly.
   Adding a role later means a code release, never just a config change.
4. **Advertised to peers.** Gossip and the health endpoint report the role,
   so peers and the dashboard can distinguish server types without
   out-of-band knowledge.
5. **Behavior gate, not access token.** Role changes what a server *does*
   (endpoints it serves, peers it talks to); it is not a credential and must
   never grant a client or peer anything. Authorization stays with WLCG
   scopes / `hepcdn.access` as today.

## Architectural principle: origins are the durable data plane; everything else directs or copies

Target topology (driver of this whole design):

- **An `origin` is durable storage: files can be placed there and read back
  later.** It reads/writes backend filesystems and makes no decisions about
  *where* a client should go. The name follows the HEP computing term of art
  (a site's primary storage), *not* the CDN "leaf/edge" sense — the defining
  property is durability, not position in a tree.
- **All other roles either *direct* or *copy*.** They perform "some sort of
  intelligence" to select a destination for a client (control plane,
  data-location-service-shaped), or they hold *non-durable* copies of
  origin data to serve
  users closer/faster (`cache` — data plane, but revocable and
  reconstructible, never authoritative). No single node may do both
  thinking and storing — that is exactly what rule 2 forbids. (The one
  sanctioned exception: the degenerate single-server facility, where DNS
  makes the lone origin the facility endpoint — see Decision log
  2026-11-30; rule 2 constrains facilities with more than one node.)

Consequences worth stating explicitly:

- **No separate ingress role.** Writing data *into* the CDN is just writing
  to an origin — the write path already does this.
- **`cache` is its own role, never a flavor of `origin`.** Durability
  remains the dividing line: a cache can lose everything and be refilled
  from origins; an origin losing data is an outage. A `hub`/`intermediate`
  tier that mixes caching *with* routing intelligence still violates rule 2
  — split it into `cache` + `redirector` instead.

## Clients: two classes

| | Inter-node bulk | End users |
|---|---|---|
| Who | Other HEPCDN nodes moving files between different storage | Arbitrary users |
| Traffic | Bulk file transfer | A file, or byte-ranges of a file |
| Shape | Few, huge, long-lived streams (TPC-shaped) | Many, small, interactive, partial (HTTP Range) |
| Lands on | Facility **transfer endpoint** → origins | Facility **user endpoint** → cache or origin |

Two design consequences:

- **A cache refilling from an origin *is* an inter-node bulk client.** No
  special backfill protocol is needed — the cache uses the same transfer
  path any node uses to move files between storage. Likewise placement
  (writes into the CDN) rides this class exclusively.
- **Users are effectively readers** (files / byte-ranges). Keeping the
  user surface small — GET + Range (+ listing) — also splits the auth
  profiles cleanly: machine credentials for node-to-node transfer, OIDC
  users on the user side.

## Facility endpoints and the data location service

A facility exposes two stable DNS names — **the endpoint names are the
client-class discriminator**: each class is pointed at its own name. Both
names are served by redirectors (in-path standard HTTP redirect, never
touch bytes), but they answer different questions:

| | `xfer-redir` | `streaming-redir` |
|---|---|---|
| Its clients | bulk movers (nodes, cache backfills) | readers of files / byte-ranges of existing files |
| Scope | **within** the facility | **across** facilities |
| Answer | load-balances across the facility's origins (constrained to placement-eligible hosts on node-local FS) | best reader for the range: local origin, cache, or a redirect to a *closer facility* (AS locality) |
| Needs to know | the facility's origins: health + affinity | a cross-facility map of facilities and contents |

- A facility **can run multiple redirector instances**, DNS-resolved
  behind the endpoint names, for redundancy and scale. The backend is the
  facility's one large distributed filesystem; its origins provide access
  to it.
- Endpoint names resolve to the facility's redirectors — not to storage
  nodes directly (Q3, as amended); the chosen server's address comes back
  in the redirect's `Location:`.

Because clients reach the data location service before any random origin,
the placement-filesystem hazard disappears *by construction*: the
facility's redirectors are what know which origin serves a file.
(Direct-to-origin access after a redirect is inherent — that's the data
path. Whether clients may *start* at an origin address directly remains
open. See Open questions.)

"Origins are the exclusive readers/writers" means exclusive readers and
writers of the backend filesystem's **data bytes**. A redirector querying
the facility filesystem's *metadata service* for "where is X?" is
control-plane consultation, not storage access — the two statements are
compatible.

**Where the answer comes from.** In placement filesystems (dCache-style:
a file lives as RAID6 on one pool host), the file→host fact is held by
the facility filesystem itself (its name/metadata service), not by any
HEPCDN-side inventory. So the redirector's data-location view is partly
*consulted from the FS* rather than built from node reports — and the
service answers two queries, not one: **"where is X?"** and, for writes,
**"where should a new X go?"** (placement is the FS's choice; the
redirector relays it).

For now those answers are served from **per-instance lookup caches**
with separate found/not-found entries — not-found entries expiring sooner
— rather than a live FS query per request.

**Read-after-write must be stated, not assumed (review 2026-12-01):**
FTS stats/checksums the destination through the same endpoint after a
transfer; with N instances and no shared invalidation, a not-found entry
cached on instance A before a write can make a successful transfer look
failed when the post-write stat lands on A. Amendment (D6, log): a
successful write or TPC that a redirector itself redirects **invalidates
that path's negative entry** on the instance that saw the completion, and
negative entries are not consulted for post-write verification traffic the
redirector can identify as such (stat/checksum following its own
redirect). Cross-instance invalidation remains a known gap until the
shared-state revision; the semantics above are the contract.

A future revision replaces independent caches with shared facility state
(message-bus candidate) keeping every origin/redirector's cache current
together.

## Role: `origin`

Target behavior (per the principle above):

- Provides access to the facility's durable, large distributed backend
  filesystem; serves user traffic (WebDAV GET/PUT/DELETE, TPC pull/push)
  against it. Files placed here persist (in the facility filesystem) and
  can be read back later. Durability belongs to that filesystem — an
  origin node itself holds nothing unique.
- Does **not** select origins for clients, does not host the intelligence,
  and ideally does not need to know about other origins at all.
- Reports its state (contents, health) *upward* to the control plane,
  however that channel gets defined — contents declared per the
  facility's mode: **group-complete** (all peers' files) or **node-local**
  (own files only).

**Status quo vs. target.** Today's software is "origin + control functions
co-located": it participates in the flat gossip mesh, answers redirects to
other servers, and hosts the dashboard UI — all intelligence the principle
above wants on other nodes. That is fine as a transitional state, but role
definitions describe the *target*: the gossip machinery itself survives,
**repointed upward toward redirectors** (Q7) instead of a flat peer mesh;
redirect-to-peers logic belongs to the redirector roles; the dashboard
**stays on origins** (Q14 decided).

Any implementation must default `role = "origin"` so every existing
deployment and config file keeps working unchanged.

## Other candidate roles (deliberately open)

**Data plane:** `cache` — serves user reads (including byte-ranges) from
non-durable copies. **Demoted to minor scope** (see Decision log: ~20%
one-shot reads ⇒ structurally low hit rates), but **placement is not
facility-bound**: PoP-hosted network caches and RTT-neighbor facilities
acting as each other's caches are both in the model. Decided properties,
valid wherever a cache sits: **pull-only** population (refills as a bulk
client against the source facility's transfer endpoint; no direct
writes), **no modification-invalidation** (CMS files are immutable —
eviction is capacity-only), and **admin-listed** (no self-announcement;
caches and their position are explicitly enumerated in
redirector/registry config).

**Intelligence side** — **named now (Q1)**: the data location service
enters the vocabulary as two roles split by client class:

| Role / candidate | Status | Slice of "select an origin/cache" |
|---|---|---|
| `xfer-redir` | **named** | Data-transfer endpoint: "where is X for bulk?" / "where should a new X go?" |
| `streaming-redir` | **named** | Remote-file-access endpoint: "where do I read X (or a range)?" → cache or origin |
| `regional-redir` | **named** (Q4; renamed from proposed `global-redir` same day) | Distinct role, first hop for roaming users: client AS → close facility (Q4) |
| `registry` | candidate | Facility/origin membership & health directory; may fold into the global tier at first |
| `policy` / `governor` | candidate | AS preference, site preferences, quotas; split out only when it earns the seam |

Both redirector roles are instances of one service shape — in-path
redirect, never touch bytes — and a facility may run multiple instances
of each.

Explicitly rejected: `hub`/`intermediate` as a *combination* of caching and
routing (rule 2 — split into `cache` + `redirector`), `seed` (a *capability*
of a long-lived well-known origin — what `seed_peers` already points at),
`monitor` (an observability consumer of the control plane, not a selector).

My lean: the two redirector roles land with their first implementing
PRs; the mechanism (config + validation + advertising) can ship first —
it already knows all four legal values (`origin`, `xfer-redir`,
`streaming-redir`, `regional-redir`).

## Mechanics to decide (once roles are settled)

- **Config surface:** env `HEPCDN_SERVER_ROLE` + `server_role` key in
  config.json, mirroring the `SERVER_ADDRESS`/entrypoint pattern.
- **Wire format (ratified, Q16):** role in gossip payload +
  `/healthz` response (canonical health name; `/webdav_health` is a
  legacy alias; payload additive); absent field ⇒ `origin`; hosts
  may optionally gossip their **facility FQDN**; measured values carry
  observation timestamps (O4).
- **Gating:** which Lua locations/handlers each role serves (origins
  **keep** the dashboard (Q14), drop redirect-to-peers logic, and
  repoint gossip upward (Q7); the redirectors serve no `/webdav`
  storage at all). The full table is Q17.
- **Trust (amended by review 2026-12-01; see Decision log D-Trust):**
  "self-asserted" does not survive contact with today's gossip code —
  `Gossip.handle_message` applies *any* entry to *any* node name
  (`gossip.lua:160-169`) and `update_peerdata` accepts future timestamps
  (`gossip.lua:101-123`), so any `hepcdn.access` holder could set another
  node's role/AS/affinity and pin it. Minimum requirements accepted, in
  the mechanism PR: routing facts (`role`, AS, affinity, facility FQDN)
  are accepted **only from the node they describe** (own direct exchange
  or its `/healthz` — never third-party claims), and incoming timestamps
  are clamped to *now + small skew*. Full authenticity (per-entry signed
  self-attestations) is designed in
  `docs/design/gossip-signed-self-attestations.md`, tracked as #130;
  token-bound variants wait on CMS IAM advertising
  `tls_client_certificate_bound_access_tokens` (expected 2027). This is
  a *real* question the moment the data location service exists: whoever
  it steers a client to is whoever the client sends its credentials and
  bytes to.

## Decision log

- **2026-11-30 — Single role per server. ACCEPTED.** Changing role ==
  redeploying the server. Features that look like extra roles must first
  pass the "is this a capability of an existing role?" test (e.g. seed)
  before any set-valued role model is entertained. If genuine collocation
  demand ever survives, widen the wire additively (optional `roles` array;
  absent ⇒ `role` string ⇒ `origin`).
- **2026-11-30 — Fleet splits on the data/control-plane axis. ACCEPTED
  (user-stated vision).** Origins = exclusive readers/writers of backend
  filesystems *(of data bytes — redirector consultation of the FS
  metadata service is control-plane, see "Facility endpoints")*; all
  other roles = intelligence that selects an origin for a
  client. Consequences: no separate ingress role, no caching-hub role,
  gossip/redirect/dashboard functions in today's origin are transitional.
  *(Amended by Q14 the same day: the **dashboard is not transitional** —
  origins keep it. Transitional = flat gossip mesh + redirect-to-peers.)*
- **2026-11-30 — Storage role named `origin`, not `leaf`. ACCEPTED
  (user).** Aligns with the HEP computing term of art; a draft round had
  rejected "origin" believing it implied a separate ingress node — the
  actual HEP meaning is simply the site's durable primary storage, which is
  exactly this role's definition. Backward compat rule follows the rename:
  absent role field ⇒ `origin`.
- **2026-11-30 — Two client classes + two per-facility endpoints. ACCEPTED
  (user-stated vision).** Inter-node bulk transfer and end-user
  file/byte-range lookups are distinct client classes. Each facility keeps
  one transfer endpoint (→ origins) and one user endpoint (→ cache or
  origin). See "Clients" / "Facility endpoints".
- **2026-11-30 — `cache` re-admitted as its own future role.** An earlier
  round excluded caching tiers from the taxonomy; the vision directs users
  to cache nodes, so caches are real. The durability rule stands unchanged:
  a cache is never a flavor of origin.
- **2026-11-30 — Changing role == redeploying the server (Q2). ACCEPTED.**
- **2026-11-30 — Facility endpoints are DNS addresses (Q3). ACCEPTED,
  amended same day.** DNS is the addressing mechanism for the two facility
  endpoint names; what those names resolve to is fixed by the later
  "two redirectors" entry: the facility's redirector processes.
- **2026-11-30 — User endpoint: per-facility with global fallback; AS
  locality (Q5). ACCEPTED.** Every node advertises its **AS number** as
  part of its advertised state; selection preferentially redirects a client
  to a node in the client's own AS, falling back to global answers when
  same-AS can't serve. (How a client's AS is learned — inferred from source
  IP vs self-reported — and how a node's advertised AS is validated: open.)
- **2026-11-30 — Selection is in-path and plain-HTTP transparent (Q6).
  ACCEPTED, verification condition attached (review 2026-12-01).** Users
  hit the facility user endpoint with unmodified HTTP clients; the
  selection answer is a standard HTTP redirect any client follows. No
  HEPCDN client library is required — which means the intelligence sits
  on the hot read path and needs nginx-class throughput. **Condition:**
  the redirect dependency is unverified against the actual client
  population — libcurl ≥7.58 and Python requests drop custom
  `Authorization` headers on cross-host redirects (XRootD's HTTP-TPC
  active party included), and Davix/gfal2/FTS behaviour on 307 for
  GET/PUT/COPY is untested. Until the client matrix passes (test task in
  Open questions), Q17a/Q17b are accepted *on paper*; fallbacks (one-time
  capability URLs in the redirect target, as dCache does for pools) exist
  and must be kept on the table.
- **2026-11-30 — Facility model (Q8, consolidated). ACCEPTED; supersedes
  the same-day "one shared filesystem" and "regular filesystems"
  phrasings.** Each facility has **one large distributed filesystem**, and
  HEPCDN's job at the facility is to *provide access* to it. Origins are
  access workers exposing that filesystem — durability lives in the
  facility filesystem, not in any individual origin. **Backend affinity
  is a property of the facility's filesystem:** the *regular* case is all
  files accessible from all nodes; but some filesystems (e.g., dCache)
  store individual files as RAID6 on individual hosts, so reads **and
  writes** must be directed to the host holding (or assigned for) that
  file. Where it exists, affinity is a **routing constraint the
  redirector must honor as correctness** — not a performance score — and
  origins advertising it is first-class advertised state. Caches hold
  separate, non-durable copies and are not part of a facility.
- **2026-11-30 — Config surface ratified (Q15).** Env `HEPCDN_SERVER_ROLE`
  + `server_role` in config.json; default `origin`; unknown value fails
  closed at startup.
- **2026-11-30 — Role claims self-asserted for now (Q18). ACCEPTED with
  expiry.** Revisit before the control plane can grant anything by role;
  signed assertions (cf. cert-bound gossip, PR #79 — closed, work
  re-tracked as **#130**, and not indefinitely blocked: CMS IAM is
  expected to advertise `tls_client_certificate_bound_access_tokens` in
  2027) are the known upgrade. **Amended 2026-12-01 (review, D-Trust):**
  bare self-assertion was exploitable — the gossip merge applies entries
  to arbitrary node names and honours future timestamps, so *assertion
  ownership* is added to this decision: routing facts only from the
  subject node, incoming timestamps clamped to now+skew, stale-entry
  policy per O4. Signing (#130) upgrades authenticity, not who may
  claim.
- **2026-11-30 — One repo: the intelligence lives in this codebase,
  role-gated (Q19). ACCEPTED.** One image; role decides which locations
  answer.
- **2026-11-30 — Two facility endpoint names, served by the redirector.
  ACCEPTED, superseded by the next entry.** One name fronts data transfer
  (bulk client class), one remote file access (user client class); the
  client-class split is mirrored on the endpoint side.
- **2026-11-30 — `redirector` ≡ data location service; N instances per
  facility. ACCEPTED.** A redirector answers "where is this data?" with
  in-path HTTP redirects and never touches bytes. Facilities run
  **multiple** instances (DNS-resolved, for HA and scale) over ordinary
  filesystem backends. Consequence: the shared, consistent
  data-location view across redirector instances is the role's core
  design problem — folded into Q7 / Q23, not a per-endpoint process law.
- **2026-11-30 — Initial closed role vocabulary: `origin`, `xfer-redir`,
  `streaming-redir` (Q1). ACCEPTED.** The data location service enters
  the wire vocabulary as two roles split by client class — `xfer-redir`
  (data-transfer endpoint, bulk) and `streaming-redir` (remote file
  access endpoint, users/byte-ranges) — mirroring the two endpoints and
  two client classes. `origin` stays the implicit default (absent role ⇒
  origin). Unknown values fail closed (rule 3). Global-tier naming stays
  open (Q4).
- **2026-11-30 — Redirector responsibilities split: intra-facility
  balancing vs. cross-facility steering. ACCEPTED (user).** The endpoint
  DNS names are the client-class discriminator. `xfer-redir` answers bulk
  clients and load-balances within its facility's origins (bounded by
  placement constraints on node-local FS). `streaming-redir` answers
  byte-range readers of existing files and may redirect clients to other,
  *closer* facilities (AS locality). Asymmetry: **only `streaming-redir`
  needs cross-facility visibility** — the global-fallback machinery of
  Q4/Q5 is a streaming concern; bulk movers pick facilities themselves
  and get origin-level fan-out on arrival.
- **2026-11-30 — Global "last effort" fallback required (Q4, partially
  resolved). ACCEPTED (user).** Roaming users — airports, consumer ISPs,
  anywhere off academic networks — are a first-class case. A globally
  reachable endpoint must answer "where can I fetch this?" when
  facility-local streaming logic doesn't apply or no facility is a
  natural first hop. Required properties: public-internet reachable,
  usable without institutional context, and able to answer when IP→AS
  mapping is at its weakest (which is exactly where these users live).
  Role-naming/topology of this tier remains open (Q4 remainder); note it
  is still a data location service — the same service shape, global
  scope.
- **2026-11-30 — Last-effort fallback granularity: continent is enough.
  ACCEPTED (user).** Roaming-user reads are low-bandwidth, so the global
  tier need only redirect to *a facility on the client's continent* —
  no latency probing, no per-user optimization. Consequences: facility
  metadata needs a coarse region/continent tag (operator-set, trivially
  correct); client geography only needs country→continent precision
  (crude GeoIP suffices where AS mapping fails); and the answer is
  itself a facility's streaming endpoint, so the redirect-chase
  continues from there — global tier picks the continent, the facility's
  streaming-redir picks the server.
- **2026-11-30 — Two contents-declaration modes for origins. ACCEPTED.**
  Per facility (a property of its filesystem), origins declare contents in
  one of two modes:
  1. **Group-complete** — each origin in a group declares it can serve
     *all* its peers' files. Honest for uniform distributed filesystems:
     "has" means *can serve*, not *bytes on this host*. The redirector's
     view collapses to facility-granularity ("facility F has X") and any
     healthy origin may be picked (AS/load decide).
  2. **Node-local** — each origin declares only what it can serve from
     its own position. Required for placement filesystems (dCache-style):
     the view is (node, file) and selection must match the file's host.

  A facility runs one mode (1 facility = 1 filesystem = 1 behavior);
  mixed declarations inside a facility are invalid. Side effects: mode 1
  gives O(files-per-facility) state and survives any single origin's
  failure by peer choice; mode 2 gives O(files-per-node) state and churn,
  and per-file facts likely come from the FS's own metadata (Q21).
- **2026-11-30 — Global tier is a distinct role (Q4). ACCEPTED.** A
  "unique state" separate from facility `streaming-redir`: it takes the
  client's AS (guessed from public source IP, Q20) and maps it to a
  close facility — the continent-level closeness bar satisfies "close".
  Its answer stays a facility streaming endpoint, continuing the
  redirect-chase. Literal wire string settled as `global-redir`,
  **renamed same day to `regional-redir`** (see below).
- **2026-11-30 — State channel = gossip; credentials are the trust
  boundary (Q7). ACCEPTED; mechanism precondition added 2026-12-01
  (review).** Node state reaches redirectors via gossip, repointed from a
  flat peer mesh toward the control plane rather than replaced by a new
  protocol. Any server with the proper authentication credentials is
  trusted — self-asserted state, consistent with Q18 (as amended by
  D-Trust). **Review correction:** "gossip.lua evolves rather than dies"
  overstated today's protocol — repointing is *impossible* without a
  protocol change: every `/gossip` POST is answered with the responder's
  full view (`gossip_content.lua:14`) and every unseen name becomes a
  peer (`gossip.lua:115-119`), so an origin seeded only with redirectors
  re-forms the flat mesh within one round. Q7 therefore **requires**
  directional exchange (redirectors do not echo origin entries back, or
  exchanges carry a scope hint) as part of the mechanism work, not as an
  emergent property.
- **2026-11-30 — Client geography: guess from the public IP (Q20).
  ACCEPTED.** Server-side inference from the source address; no
  validation machinery, because a lying or roaming client only harms
  itself (a worse redirect). Node advertised AS remains self-asserted.
- **2026-11-30 — Placement lookups: per-instance caches with split TTLs
  (Q21). ACCEPTED; amended 2026-12-01 (review, read-after-write).**
  Redirectors/origins cache found/not-found lookups as separate entries;
  not-found entries expire sooner (shorter negative TTL). Review finding
  accepted: per-instance negative caches break FTS read-after-write (see
  "Facility endpoints" for the contract) — a redirector that redirects a
  successful write/TPC invalidates the path's negative entry, and
  post-write verification traffic must not be answered from negative
  entries. Cross-instance invalidation stays a declared gap until the
  shared-state revision. A future HEPCDN revision replaces independent
  learning with shared state (message-bus candidate) that updates the
  caches of every origin/redirector in a facility together — same future
  as Q23's shared store.
- **2026-11-30 — Redirector bypass allowed, no rescue (Q22). ACCEPTED.**
  Origin addresses stay reachable. A client that skips redirectors and
  reaches a host that can't serve the file "can be stupid if they want
  to": origins answer as they normally would — no proxying duty, no
  special re-redirect for bypassers.
- **2026-11-30 — Facility redirector instances: stateless clones for
  now (Q23). ACCEPTED.** Each instance learns independently (Q21
  caches); a future revision introduces the shared store.
- **2026-11-30 — Single auth door (Q9). ACCEPTED.** No distinct auth
  profiles per client class: machine client-credentials and OIDC user
  tokens keep hitting the same auth surface as today. The client-class
  split lives in DNS endpoints, not in auth.
- **2026-11-30 — Keep today's write behavior (Q10). ACCEPTED.** Origins
  continue to accept user writes (PUT) exactly as today; placement is
  not restricted to the bulk class.
- **2026-11-30 — Cache: pull-only (Q11). ACCEPTED.** Caches populate
  exclusively by pulling from origins; no direct writes. The poisoning
  surface is the origin's contents, nothing more.
- **2026-11-30 — No modification-invalidation: CMS files are immutable
  (Q12). ACCEPTED.** CMS data files are never modified once written, so
  cached content cannot go stale via modification; eviction is purely a
  capacity concern. Scoped assumption (the CMS workload), not claimed as
  universal law.
- **2026-11-30 — Caches are admin-listed (Q13). ACCEPTED.** No
  self-announcement for now: admins explicitly enumerate caches in the
  redirector/registry configuration.

- **2026-11-30 — `cache` demoted to minor scope.** ACCEPTED (user).
  Workload reality: clients typically read ~20% of a file, and that byte
  range is unlikely to be read again — hit rates are structurally low
  regardless of cache sophistication. Caches stay in the plan (all
  properties already decided remain valid) but lose design focus and
  roadmap priority to core paths: origins, redirectors, and
  observability.
- **2026-11-30 — Caches may live outside facilities. ACCEPTED (user).**
  Placement scope widens beyond facilities: network caches at internet
  PoPs (no facility at all), and RTT-adjacent facilities serving as each
  other's caches. Model impact is deliberately small: an external cache
  is still the same pull-only, admin-listed cache role — *position*
  (site, AS, RTT anchors) is advertised state, not a new role. The
  demotion stands: this widens the map, not the priority. Note the two
  different bets — in-facility caches bet on per-client re-reads (the
  rare 20%-again case); external/PoP caches bet on cross-client
  locality of popular data and egress economics.
- **2026-11-30 — Wire format ratified (Q16). ACCEPTED; health naming
  corrected 2026-12-01 (review).** Nodes advertise `role` in the gossip
  payload and in **`/healthz`** (canonical health name — an earlier
  draft said `/webdav_health`; that path stays the *legacy alias* and
  keeps its plain `OK <id>` text response, which the test harness
  (`tests/conftest.py`) parses; the additive JSON payload — role,
  facility FQDN, O4 timestamps — is served at `/healthz` only). Absent
  gossip field ⇒ `origin`. Hosts **may optionally gossip the FQDN of
  their facility**, letting other redirectors make intelligent locality
  decisions. Measured values carry observation timestamps (O4).
- **2026-11-30 — Global tier role string: `global-redir` (Q4).
  ACCEPTED, then renamed — see next entry.** The initial closed
  vocabulary is complete: `origin` (implicit default), `xfer-redir`,
  `streaming-redir`, + the regional-tier string.
- **2026-11-30 — Rename: `global-redir` → `regional-redir`.
  ACCEPTED (user).** The final closed vocabulary is **`origin`**
  (implicit default), **`xfer-redir`**, **`streaming-redir`**,
  **`regional-redir`**.
- **2026-11-30 — Cache backfill confirmed (Q24). ACCEPTED.** Refills
  travel as bulk clients through the source facility's transfer
  endpoint; direct-to-origin backfill is rejected on record.
- **2026-11-30 — streaming-redir cache visibility requirement (Q6,
  partial). ACCEPTED.** Requirement locked: every `streaming-redir`
  must have information about **all "nearby" caches** to decide where
  to send clients. The selection logic and how "nearby" is populated
  are deferred.
- **2026-11-30 — Origins keep the dashboard (Q14). ACCEPTED.** Origins
  do not drop the UI; it stays a first-class origin surface.
- **2026-11-30 — `xfer-redir` serves the front-door dashboard (Q17).
  ACCEPTED (user).** The transfer endpoint is the facility's public
  face; its dashboard shows the front-door view (topology, placement,
  health).
- **2026-11-30 — Degenerate single-server facilities are legal.
  ACCEPTED (user).** A facility may be exactly one server. No role
  mixing: the facility endpoints DNS-resolve to the lone origin, which
  answers bytes directly, serves its dashboard (Q14), and terminates
  redirect-chase trivially. Consequence: the currently deployed
  software already *is* a degenerate facility — role-aware upgrades are
  no-ops there, which makes the D1 empty-directory trial the
  zero-risk first deploy by construction.

- **2026-11-30 — TPC enters only at `xfer-redir` (Q17a). ACCEPTED
  (user).** TPC requests arrive at the transfer endpoint, which
  redirects to a chosen origin; origins serve TPC directly only in
  degenerate facilities. Rationale: facilities run tens-to-hundreds of
  origins — `xfer-redir` load-balances that fleet and absorbs origin
  churn transparently to clients.
- **2026-11-30 — PUT at `xfer-redir` redirects, never proxies (Q17b).
  ACCEPTED (user); Expect-handling requirement added 2026-12-01
  (review).** A PUT answers with 307/308 to an appropriate origin; no
  write proxying. Clients that follow write-redirects get placement;
  others get the 307 itself (or 405 where redirect policy forbids).
  "Never proxies" only holds if the redirector **never accepts the
  body**: honor `Expect: 100-continue` by answering the redirect
  *without* issuing `100 Continue` (RFC 7231 §5.1.1 — the client then
  discards its body). For clients that send `Expect` (Davix — to be
  confirmed on the client matrix), this preserves bandwidth; for those
  that don't, the redirector must still 307 promptly and discard/close
  the arriving body — stating the wasted-WAN-bandwidth cost rather than
  pretending it away. Consistent with redirectors never touching bytes.

## Endpoint gating (Q17 — RESOLVED)

Scale context (Q17a): the facilities that matter run **tens to hundreds
of origins**. `xfer-redir` is the key component making that work — it
load-balances bulk traffic and lets origins **come and go transparently
to clients**, because no client's write or TPC relationship terminates
on an origin's public surface.

Key: ✅ serves · **3xx** answers with redirects, never touches bytes ·
❌ 404 · **int** internal primitive. Every role answers the *same URL
shapes* (plain-HTTP redirect-chase demands it); the role gate picks
proxy vs redirect vs 404 — one image, role-conditional includes (Q19).

| Endpoint | `origin` | `xfer-redir` | `streaming-redir` | `regional-redir` |
|---|---|---|---|---|
| `/healthz` (+ legacy `/webdav_health` alias) | ✅ additive payload (role, facility FQDN, timestamps) | ✅ | ✅ | ✅ |
| `/gossip` | ✅ reports upward (Q7) | ✅ sees facility state | ✅ + nearby-cache state | ✅ sees facility list w/ FQDN+region |
| `/webdav`, `/webdav_read` | ✅ proxies backend FS | **3xx** placement / where-is | **3xx** origin / cache / closer facility | **3xx** → a facility's streaming endpoint FQDN |
| `/webdav_write` | ✅ PUT (single auth door, Q9) | **3xx** 307/308 → chosen origin; never proxied (Q17b) | ❌ | ❌ |
| `/webdav_tpc` | ✅ degenerate facilities only | **3xx** → chosen origin; TPC's only public entry point (Q17a) | ❌ | ❌ |
| `/` dashboard + `/appconfig` | ✅ (Q14: stays) | ✅ **front door of the facility (Q17)** | ❌ | ❌ |
| `/redirect` (legacy redirect-to-peers) | **public today** (`locations.conf:16-19`; `tests/test_cluster.py` consumes it) — becomes internal only in the coordinated change that retires it once redirectors land | int primitive | int primitive | int primitive |
| `/webdav_default` | ✅ internal catch-all | ❌ | ❌ | ❌ |
| `/metrics` *(new, O1)* | ✅ | ✅ | ✅ | ✅ |
| audit + decision records *(not endpoints)* | ✅ | ✅ | ✅ | ✅ |

- `xfer-redir` hosts the facility's **front-door dashboard**: topology,
  placement, health at a glance (user decision 2026-11-30).
- **Degenerate single-server facilities are legal:** deploy one origin;
  the facility's endpoint DNS simply points at it. No role mixing is
  required — front-door-ness there is a property of DNS, not of the
  server; redirect-chase terminates trivially; the origin answers bytes
  and serves its own dashboard (Q14). This *is today's deployed
  behavior* and exactly the D1 empty-directory test deploy.

## Open questions

Not zero (corrected 2026-12-01 after review; the earlier "all resolved"
claim was ahead of the code):

- **Q25 — `aud` policy.** Origins today ignore token `aud`
  (`webdav_access.lua:12-17`, #107); the redirect-chase (global tier →
  facility endpoint) ships client tokens to other organizations' hosts.
  Proposed baseline: origins accept only their facility endpoint name(s).
  Blocking for cross-facility streaming (blast-radius analysis in
  Part II).
- **Q26 — client redirect matrix.** Davix, gfal2, FTS, and XRootD-TPC
  behavior on 307 for GET/PUT/COPY + `Expect: 100-continue`, and
  Authorization-header retention across cross-host redirects, must be
  verified before Q6/Q17a/Q17b are load-bearing (see Q6 condition).
- **Q7 remainder — directional gossip exchange** (mechanism work:
  responders must stop echoing the full view back to origins).
- **Q5 remainder — advertised-AS validation** (unchanged from original
  text: open).
- **Q6 remainder — streaming-redir cache visibility:** how "nearby
  caches" gets populated (unchanged from original text: deferred).

## Failure modes (added 2026-12-01 after review)

| Situation | Contract |
|---|---|
| `xfer-redir` finds no eligible origin | **503 + `Retry-After`** — FTS and gfal2 retry 503; a 404 here would be treated as final and fail a recoverable condition |
| `streaming-redir` / global tier has no candidate | Same: 503 + `Retry-After`, never 404 |
| Redeploy with a changed role | Only the node asserts its own role (D-Trust) and timestamps are clamped; the new entry wins on merge, the old one ages out under the redirector's O4 staleness policy — no expiry mechanism is needed beyond that, and third parties cannot pin either version |
| Two redirector instances disagree | Legal within Q23's stateless-clones window (bounded by cache TTLs); decision records (O2) make it debuggable; the shared-state revision is the eventual fix |
| Gossip uplink unreachable | Node keeps serving from its last view; `/healthz` degrades to visibly stale (O4), never mute (D5); redirectors steer away on staleness, not on a new failure channel |
| Origin wedged but still answering `/healthz` | D5 time-boxed subchecks: storage failure shows as `storage: timeout, last-ok <age>`; redirectors must treat stale-storage origins as ineligible before the wedge shows up as client errors |

---

# Part II — Deployability

Covers what makes HEPCDN good to deploy for the sysadmin who actually
runs it. Part I decides *what*; this decides whether anyone says yes.

## Framing

HEPCDN adoption is a yes/no decision made by facility sysadmins, not by
physics. Every component in the role model is also a deployment ask:
containers to run, ports to open, credentials to mint, risks to explain
to a university security office. The bar: **saying yes to HEPCDN should
cost a sysadmin less than saying no costs their scientists.**

## Principles (proposal)

1. **Zero new infrastructure.** No database, no message bus, no new
   trust root, no external services. The Q21/Q23 "shared state is a
   future revision" decisions are not laziness — they are deployability:
   a facility deploys *containers*, never new stateful services to
   babysit. Revisit later only with the adoption cost stated.
2. **Stateless nodes.** All durable truth lives in the facility
   filesystem and in config files. A node can be killed, rebuilt, or
   deleted at any time; rolling upgrades are just `pull + restart`.
   Uninstall is the inverse of install: nothing left behind.
3. **Reuse the facility's existing identity.** CMS IAM clients, IGTF
   host certs, WLCG tokens — nothing HEPCDN-specific. The single-auth-
   door decision (Q9) keeps this true server-side. A sysadmin should
   never create an account "for HEPCDN".
4. **Config-file-is-truth.** The env vars + `config.json` fully
   describe the node; no hidden generated state. Validation fails
   closed *at startup* with an actionable message (roles already
   decided this way) — a misconfigured node should say what's wrong in
   its first log line, not limp along wrongly.
5. **Plain protocols, few ports.** HTTPS in, HTTP out (redirects);
   plain-HTTP clients (Q6) means no client installs anywhere. A
   facility should be describable to a firewall team in one sentence.
6. **Bounded, not best-effort.** HEPCDN must be provably unable to
   starve the facility's primary mission — bandwidth/concurrency
   ceilings, cache high-water marks. Sysadmins deploy neighbors, not
   strangers. (Mechanism open; see candidate requirements.)
7. **Self-observability.** One URL (health) says what the node thinks
   it is and whether it believes itself healthy; one command proves the
   whole join path (the compose-harness `verify.sh` pattern, shipped to
   sites). Debugging a node should not require reading Lua.
8. **Runtime-agnostic by contract.** podman / docker / nerdctl parity
   (standing repo directive), SELinux labels handled by default,
   rootless where possible.

## Honest inventory

Already deployable (say it loud in docs):
- Container-first; ghcr images published multi-arch.
- `absent role ⇒ origin`: every existing deployment is already
  conformant with the role design; upgrades have zero behavior delta.
- `testing-install/` pattern: systemd **user** unit + runner script
  that health-gates itself and relaunches onto new published images — a
  zero-root test node in one command. *(Lives on the stacked
  test-harness PRs, not yet on `main` — not a today-property until those
  merge.)*
- No database or middleware anywhere (principle 1).

Liabilities (fix or disclose):
- **Workers run as root** in the current image — the first thing a
  security reviewer will flag; rootless/unprivileged is a candidate
  requirement below.
- Entrypoint *generates* config (site.conf, config.json) — clashes
  with principle 4 until generated vs declared inputs are cleanly
  separated.
- No metrics endpoint; health exists but says little about
  gossip/readiness state.
- **D5 violations in current code (review 2026-12-01):** write/TPC data
  streams run through Lua `io` (`fileutil.lua:118-142`,
  `webdav_tpc_content.lua:84`), and `/redirect` stats the backend
  synchronously on the request path (`redirect_content.lua:17`). On a
  hanging DFS these stall workers — fixing them (off-loop I/O or
  streaming-proxy paths) is a prerequisite for the redirector roles'
  nginx-class throughput claim (Q6), not an optimization.
- No resource ceilings of any kind (principle 6 is aspiration today).
- Onboarding doc requires a CMS IAM self-service client-registration
  sequence — real friction minutes before first container start.

## Candidate requirements (unranked, open)

- **Read-only mode** — REJECTED (D2): testing sites bind-mount a
  temp directory with no critical data; safety by mount choice, not a
  software mode.
- **Rootless operation** — RETIRED as such (D3): workers stay root for
  v1, because the actual future requirement is multi-UID POSIX I/O
  (read/write as different users) — in flight as **PR #113**, which
  maps verified tokens to unix accounts for file I/O. See Deployment
  decision log.
- **`/metrics`** — see **Monitoring & observability** below for the full
  draft.
- **Resource governor** — bandwidth cap, concurrent-transfer ceiling,
  cache eviction high-water mark (Q12 decided eviction is
  capacity-only, so the knob is load-bearing).
- **`verify-join` self-check** — one command from a fresh container
  proving: auth works, gossip reached the control plane, role
  advertised, storage visible. Failure output names the failing layer.
- **Blessed upgrade policy** — manual pin vs `testing-install`
  auto-update; document one as the site default.
- **Security-review one-pager** — what a node can do, what a
  *compromised* node can do (self-asserted trust, Q7/Q18 as amended by
  D-Trust: a bad node can mislead redirects — and since origins do not
  check token `aud` today (`webdav_access.lua:12-17`, tracked by #107),
  a node that can steer clients to itself also collects *other nodes'*
  bearer tokens for replay anywhere the audience permits: the blast
  radius is **not** just its facility's reputation until an `aud` policy
  exists — origins accepting their facility endpoint name is the
  proposed baseline, open as Q25), and what it can never do.
- **Minimal spec + time-to-first-serve target** — documented floor
  (CPU/RAM/disk-net) and an advertised "≤ N minutes to a serving test
  node".

## Non-blocking discipline (D5)

Workload reality: HEPCDN moves **a lot of data**, and the backend is a
**distributed filesystem that can occasionally hang** — an expected
state, not an exceptional one. The event loop is shared by every
concurrent transfer, so one stuck syscall is a facility-wide stall.

- **Rule: no unbounded blocking operation on the event loop, ever.**
  Every DFS-touching operation — `open()`, `stat()`, `setfattr()` (the
  checksum xattr), `mkdir`, `rename`, `remove` — must run on a path
  that cannot block or is deadline-bounded. Realistic mechanism: a
  small pool of helper threads that can *abandon* an operation on
  timeout (`O_NONBLOCK` is not trusted — NFS/FUSE-style hangs ignore
  it).
- **Hang behavior:** the affected request fails fast with a clear
  error class; nothing retries unboundedly on the loop; everything
  else the node does keeps working. O4 freshness makes it visible —
  a failed storage check shows as `storage: timeout, last-ok <age>`,
  and redirectors steer away on their own staleness policy.
- **`/healthz` must answer *during* a DFS hang** — that is exactly
  when the control plane needs to hear from the node. Every health
  subcheck is time-boxed; a hang degrades health to visibly stale,
  never to mute.
- **Byte movement *must stay* off Lua** (aspiration today, see
  Liabilities): the target is proxy_pass/sendfile streaming with Lua
  hooks O(1) and no synchronous DFS calls on read/write paths. Today
  this is **not true**: writes and TPC stream through Lua
  `io.open`/`file:write` (`fileutil.lua:118-142`,
  `webdav_tpc_content.lua:84`), and `/redirect` performs a synchronous
  `stat()` on the request path (`redirect_content.lua:17`) — all three
  are in the Liabilities inventory as D5 violations to fix, not
  properties to preserve. Audit and decision records are buffered,
  written off-loop.
- **Interaction with PR #113:** the identity-switched `open()` runs in
  a no-yield C window; a DFS hang *inside that window* freezes the
  worker for all its concurrent requests. The designs must reconcile:
  likely by executing the switched syscall on a dedicated worker thread
  that carries the mapped credentials — preserving both properties
  (no yield in the window, no block on the loop).

## Monitoring & observability (draft)

Principle restated for this area: HEPCDN **emits into** whatever the
facility already runs; it never carries its own monitoring stack
(principle 1 again). Four surfaces, roughly one per audience:

1. **Health — liveness probes.** `/healthz` answers (canonical name;
   `/webdav_health` is a legacy alias), unauthenticated
   and cheap: version, role, facility id, AS, and whether the node can
   see the plane it believes in (gossip uplink seen, origins reachable,
   storage visible). Every subcheck is time-boxed (D5): a hung
   filesystem degrades health to visibly stale, never to mute. It must
   stay a plain GET so Icinga/Nagios-class site
   checks work unmodified. Every value reports **when it was checked**
   (O4) — a claim without a check time is a rumor.
2. **Metrics — trending.** Prometheus text endpoint **plus the WLCG
   monitoring path, both day-one (O1)**. Cardinality rule:
   **no per-file labels.** Required floor (O1), so facility-wide views
   are aggregations of node output: server load, user connection rates,
   total imported/exported bandwidth. Per role:
   - *origin*: requests, bytes in/out, TPC transfers, error classes,
     backend-FS latency, plus the existing transfer performance
     markers surfaced as metrics.
   - *xfer-redir*: query rate, per-origin distribution,
     backend-placement lookup latencies and cache hit rates (found vs
     not-found entries).
   - *streaming-redir*: query rate, redirect destination distribution
     (facility / same-AS vs cross-facility), AS-guess distribution,
     location-cache freshness/age.
3. **Audit log — accounting, and decision records.** One structured line
   per request or transfer: actor (token `sub` + `iss` + `aud`) and
   client IP (the designated cross-redirect correlation key — no
   request-id header, O3), path + range, decision, bytes, outcome.
   Machine-parseable, ship it to whatever the site
   collector is; WLCG sites expect accounting to exist at all.
   Alongside it, **decision records** (O2): every redirect/placement
   decision — candidates considered, why each loser lost, the pick —
   written somewhere another process can come in and study offline.
4. **Why — human debugging.** The redirector's *decision is the
   product*, so decisions must be explainable: an optional admin-scoped
   output (response header or endpoint) showing the same content as the
   decision records, live. Turns "why is it sending my jobs to Japan"
   into one curl. `verify-join` (candidate above) is the scripted
   cousin.

Explicit non-goals: no OpenTelemetry core (poor Lua support, agent
overhead violates principle 1); HEPCDN itself never runs a monitoring
backend — the facility-wide view (O1) is built in the site's own
Prometheus/WLCG stack from what nodes expose; the decision-record
corpus (O2) is written, not streamed, until a consumer exists.

### Open questions — observability

*(O1–O5 all resolved 2026-11-30 — see Deployment decision log. No
request-id header: audit records carry token SUB/ISS/AUD + client IP
for best-effort tracing across redirect chains; no log hashing for
now.)*

## Deployability open questions

*(Corrected 2026-12-01 after review: the design phase is **not** closed —
D3's blocking set is proposed but unratified, and Part I's review reopened
Q25/Q26. Both logs below keep the full trail.)*

- **D3 (open — proposed split awaiting ratification)** — When you hand the
  role-aware release in a container, which of the six remaining
  candidates must ship **in that same artifact** for the trial — and
  the production deploy right after it — to succeed? An item is
  launch-blocking if its absence would (a) get the deploy rejected by
  the site's security review, (b) make the trial fail mysteriously, or
  (c) let a first real deployment hurt the site. Candidates:
  1. **Rootless operation** — today workers run as root; would a
     security review veto that?
  2. **`/metrics` at the O1 floor** — arguably already blocking by the
     O1 decision ("both day-one"); confirm it ships with v1.
  3. **Resource governor** — bandwidth cap + concurrent-transfer
     ceiling; without it, "HEPCDN saturated our WAN at 3am" is a
     possible first impression.
  4. **`verify-join` self-check** — one command proving the fresh
     container is healthy, visible, and serving.
  5. **Blessed upgrade policy** — manual pin vs `testing-install`
     auto-tracking published images.
  6. **Security-review one-pager + minimal spec / time-to-first-serve
     target** — the docs a sysadmin's security team will ask for.

  Proposed split (for ratification or amendment): **blocking** —
  `/metrics` floor, `verify-join`, one-pager + getting-started (4, 6,
  and 2 — all cheap, all disproportionately buy trust);
  **v1-lite** — governor as simple config caps only (3);
  **follow-on** — rootless (1, unless a target site's review vetoes
  first), blessed-upgrade policy beyond "pin the tag you tested" (5).

## Deployment decision log

- **2026-11-30 — Monitoring is layered and day-one (O1). ACCEPTED.**
  Prometheus AND the WLCG monitoring path are both first-class from the
  start (not a later shim). Required metric floor: per-server load,
  user connection rates, and total imported/exported bandwidth — enough
  that a **facility-wide view** (load on servers, user connection rates,
  egress/ingress totals) is built by aggregating what every node
  exposes.
- **2026-11-30 — Decisions are written as machine-readable records
  (O2). ACCEPTED.** Every redirect/placement decision is written
  somewhere another process can come in and study offline — the
  interactive "why" surface is just its human-facing view. The decision
  corpus is also the raw material for future locality intelligence.
- **2026-11-30 — Truthful freshness: every value carries when it was
  checked (O4). ACCEPTED.** Health, advertised state, location-cache
  entries — anything measured reports its observation time so other
  processes make their own data-locality judgments about staleness.
  Ripple: values in gossip payloads and health (Part I, Q16) should
  carry observation timestamps so age is computable downstream.
- **2026-11-30 — Adoption wedge: the facility admin, empty-directory
  test deploy (D1). ACCEPTED.** The first yes comes from a facility
  storage admin willing to deploy HEPCDN into an **empty directory**
  for testing — real filesystem shape, zero real-data exposure. This
  supersedes the cache-contributor wedge guess: the prize *is* the
  wedge, made non-scary by directory choice, not by node role.
- **2026-11-30 — No read-only mode (D2). REJECTED (user).** Testing
  sites are instructed to **bind-mount a temporary directory with no
  critical data**; safety comes from mount choice, not a software mode.
  One less config surface, one behavior path. (Supersedes the
  read-only-candidate and its cache-first-wedge speculation.)
- **2026-11-30 — Health endpoint canonicalized as `/healthz`.
  ACCEPTED (user, via verify-join).** The self-concept endpoint —
  version, role, facility FQDN, plane visibility, O4 timestamps — is
  served at **`/healthz`**, the convention every probe, load balancer,
  and uptime robot already knows. `/webdav_health` becomes a legacy
  alias to the same handler (only in-repo consumers reference the old
  path today; sites' existing monitors keep working). `verify-join` is
  scripted against `/healthz`: one command = health answers, fields
  sane, and node visible on its plane.
- **2026-11-30 — D3 ratified with amendment: workers stay root for v1;
  the real future need is multi-UID I/O. ACCEPTED (user).** Root
  workers ship as-is. The durable requirement isn't "rootless" — it's
  that HEPCDN will eventually **read/write as different POSIX users**
  (grid storage ownership semantics), which needs per-operation
  identity (seteuid/setegid or a helper) that a rootless worker can't
  provide. The security-shaped "rootless" candidate is therefore
  retired and redefined: multi-UID I/O is already in flight as
  **PR #113** (`feature/per-user-file-ownership`, open): opt-in
  verified-token→unix-account mapping, with per-operation identity
  switching done in a C module (`as_user.c`) around the open/metadata
  syscalls — exploiting the kernel fact that DAC checks happen at
  `open()`, not on read/write of an open fd, so the root worker still
  streams bytes. No yield inside the switch window, so LuaJIT
  coroutines can't leak credentials. The root worker stands as the
  interim capability it builds on, not a defect. Remaining D3 columns
  as proposed: **blocking** —
  `/metrics` floor, `verify-join`, security one-pager + getting-started;
  **v1-lite** — governor as simple config caps; **follow-on** —
  blessed-upgrade policy beyond pinning.
- **2026-11-30 — Admins are trusted; no registration step (D4).
  ACCEPTED.** Admins are operators, not adversaries — consistent with
  credentials-as-trust (Q7). HEPCDN stays anonymous-by-credentials:
  no site-contact or registration requirement.

- **2026-11-30 — Non-blocking discipline is a standing requirement
  (D5). ACCEPTED (user).** The workload is massive data against a DFS
  that hangs occasionally; no unbounded blocking operation may ever run
  on the event loop — explicitly including `setfattr()` for the
  checksum xattr, `stat()`, and the identity-switched `open()` of PR
  #113's no-yield window (the two designs must reconcile, likely via a
  credentials-carrying worker thread). Hangs are an expected state:
  fail the request, keep the node serving, degrade `/healthz` to
  visibly stale rather than mute. See **Non-blocking discipline**.

*(role/architecture decisions live in Part I's log)*
