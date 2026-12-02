# Signed gossip self-attestations (cache-poisoning defense)

Status: **v1 implemented on `feature/gossip-claims`** (warn-mode default; see
decision log D3–D6). Open questions 1, 3, 7 remain open below; v1 ships
recommendation-conformant behavior for 2, 4, 5, 6.

## Problem

Gossip today trusts any holder of a `hepcdn.access` bearer token to supply the entire
mesh's view of itself (`nginx/lua/gossip.lua` on `main`). The merge logic in
`update_peerdata` has exactly one ordering rule — the **wall-clock `timestamp`** — and
accepts **third-party claims** about any `name`. The `epoch` field exists in `PeerData`
but is never compared on merge. Consequences, in severity order:

| # | Vector | Effect |
|---|--------|--------|
| V1 | Inject a phantom peer (any URL matching our http/https scheme; `failures` is attacker-supplied) | Every cache adds it; redirect logic steers **clients and their credentials** to it |
| V2 | Assert `status = "failed: ..."` for a healthy peer with a large timestamp | Peer removed from every cache — mesh partition/blackout. Reachable **accidentally** by one misconfigured clock (timestamp domination) |
| V3 | Replay an old view whose timestamps are newer than stored | Rollback of the mesh view |
| V4 | `failures` is gossiped cross-node and merged as if factual | One actor's opinion becomes everyone's eviction decision |

Design context: the server-roles direction (`design/role.md`) already flags leaf
state/contents reports as a client-steering attack surface once the control plane
selects leaves for clients, and asks that the wire format leave room for that.
#106 (validating and safely rendering gossip data) shares this trust model.

## Where #79/#130 fit (corrected premise)

#79 (RFC 8705 certificate-bound access tokens via mTLS) was closed 2026-12-01 and
tracked in #130 with the framing "for now, a peer holding a token with the
`hepcdn.access` scope is fully trusted." That framing is **explicitly interim, and
time-bounded**:

> **P1 (user, 2026-12-01):** CMS IAM is expected to advertise
> `tls_client_certificate_bound_access_tokens` **next year (2027)**. The `#79` branch
> already probes for this and falls back, so transport binding can light up when IAM
> ships without a fleet-side release.

> **P2:** RFC 8705 fixes *transport* identity (token-replay by a third party). It does
> not give *content* integrity: a legitimately authenticated but rogue or merely
> misconfigured peer can still forge third-party rows, timestamp-dominate, and inject
> phantom peers, because the merge rule never asks who asserted a row. Transport
> binding and content attribution are orthogonal; this document is the latter.

## Proposed mechanism: gossip relays, nodes attest

The shift: signatures go on **claims a node makes about itself**, not on the view a
sender happens to carry. A relay carrying signatures proves only who *spoke*;
self-attestations prove who *asserted*, and a merge rule keyed on the subject's own
signature removes third-party assertion from the trust path entirely ("gossip about
gossip").

1. **Attestation**: each node publishes one signed claim:
   `{server_address, seq, timestamp, status, server_version}`, JWS over a canonical
   encoding, `kid` = `x5t#S256` of the node's IGTF host certificate, signed with the
   host-cert key.
2. **Merge rule**: a cache entry for peer X updates **only** on X's own valid signature,
   and only if `seq` is higher than the stored one (making `epoch` load-bearing;
   timestamp demoted to staleness/TTL only). Relay-sourced third-party rows are not a
   merge input at all.
3. **Verification path**: lua-resty-openssl (already in the image; #79 built and
   test-verified `cert_auth.lua` on it). Chain validation result cached per-fingerprint
   in `lua_shared_dict`; verification itself is CPU-only (~0.1 ms ECDSA), **no
   CRL/OCSP/DNS on the event loop** (HEPCDN no-blocking mandate) — revocation posture
   is carried by cache TTL.
4. **Rollout**: config knob `gossip_enforce_signatures: warn|enforce`. `warn` accepts
   unsigned (old) peers and logs; `enforce` rejects. Tests via the `setup_server`
   config dict with dedicated values.
5. **Format survives gossip's death**: the same attestation envelope is what the
   future control plane (tracker/registry) consumes for leaf-state reports, per
   `design/role.md`'s "leave room in the wire format" requirement.

### What this eliminates vs what it doesn't

- **Eliminates**: V1 (phantom peers never self-attest), V2/V3 (X's signed seq always
  outranks a relay's claim; seq ordering defeats rollback and clock skew), V4 (see
  open question 1). A rogue/misconfigured relay degrades to *delay or drop* —
  availability, not integrity.
- **Does not eliminate**: a node lying about *itself* (signing `alive` while serving
  garbage). Signatures buy **attribution and quarantine, not truth**: non-repudiable
  `kid` on every cache entry makes "exclude this fingerprint" an operator action.
  Local, direct failure observation remains each node's own truth.

## Decision log

- **D1** (2026-12-01, ACCEPTED, user-provided): premise P1 — CMS IAM expected to
  advertise RFC 8705 binding in 2027; #130's full-trust posture is interim with a date,
  not permanent.
- **D2** (2026-12-01, PROPOSED): defense operates at the content layer (per-entry
  self-attestation) and is independent of #79's transport layer.
- **D3** (2026-12-02, IMPLEMENTED): claims are a JWS (RS256) signed with the node's TLS
  host key, certificate carried in the `x5c` header (full chain, per RFC 7515 §4.1.6)
  rather than a bare `kid` thumbprint — receivers pin the chain to `announce_ca` and
  bind the certificate identity (SAN DNS entry or CN) to the peer name the claims are
  attached to. Thumbprint-based `kid` logging/quarantine tooling remains future work.
  Self-assertions ride in the payload: `epoch`, `status`, `ver`, plus optional `load1`,
  `ips`, `asn` (`ANNOUNCE_IPS`/`ANNOUNCE_ASN`); `iss` is the signer's own address,
  `exp` = `iat` + `claims_freshness` (default 180 s, re-signed every tick).
- **D4** (2026-12-02, IMPLEMENTED, resolves Q5): `seq`/`epoch` is floored at
  `floor(now)` — the per-process counter's high-water mark is taken as
  `max(stored + 1, wall-clock seconds)`, so restarts can never hand peers an epoch
  below the last seen one. Clock rollback tolerance is bounded by the existing
  iat/exp skew leeway (±60 s).
- **D5** (2026-12-02, IMPLEMENTED, rollout per §4 as `gossip_enforce_signatures`):
  `warn` (default) accepts unsigned rows for peers with **no** signed claim on record;
  once any valid claim is stored for a peer, third-party rows about that peer are not
  a merge input at all (signed-once ⇒ signed-from-then-on). `enforce` rejects unsigned
  third-party rows outright. Local failure observation (`handle_peer_error`) is never
  gated — each node's own connectivity truth stays authoritative everywhere.
- **D6** (2026-12-02, IMPLEMENTED): V1 phantom-peer gate without full URL validation —
  claims for a peer whose URL scheme is not `http`/`https` are refused, and phantom
  peers can never appear as *signed* entries (they cannot produce a chain-valid cert
  binding to their name). Full URL shape validation remains #106's scope.
- **D7** (2026-12-02, IMPLEMENTED): removing a peer (`remove_peer`) clears its
  `claims:`/`facts:`/`sepoch:`/`siat:` state so a rejoined peer's fresh claims are not
  blocked by stale high-water marks or stale signed-once gating.

## Open questions

1. **Cross-node failure propagation** (V4): delete it (each node's `failures` comes
   only from its own exchanges and never propagates), or keep gossiping it as
   explicitly-signed *opinions* with authorship so a single actor can't dominate?
   Recommendation: delete — it is the last content-level poisoning vector, and local
   observation converges through the mesh anyway via reconnects.
2. **Key material**: IGTF host certificate directly (`kid` = its thumbprint), or a
   short-lived mesh sub-cert derived from it? Recommendation: host cert — no second
   PKI; the #79 crypto layer already loads it.
3. **Revocation posture**: invalid signature/chain fails closed (reject entry). For
   *uncheckable* revocation (no network fetch on the event loop by design): soft-accept
   until the per-fingerprint cache TTL expires, or fail closed? Recommendation: soft,
   with a short TTL — fail-closed here converts a CRL outage into a mesh partition.
4. **Sequencing vs #79**: ship signing first (it needs nothing from IAM), then #79
   lands when CMS IAM ships and auto-probes on; or hold signing until #79 revives?
   Recommendation: sign first — content integrity is the standing exposure, transport
   binding becomes defense-in-depth later.
5. **`seq` persistence**: a node restarting with a reset `seq` is either ignored
   (locked out at its old high-water mark) or opens a rollback window. Recommendation:
   persist monotonically (file next to the config; worst case derive a floor from boot
   epoch), and document that seq never decreases.
6. **`seed_peers` bootstrap**: in `enforce` mode, seed entries are only *contact
   addresses* — a seed's cache row still requires its self-attestation. Any config
   that pre-trusts seed *rows* reintroduces V1. Recommendation: contacts only.
7. **Key rotation**: host certs renew on their own schedule; a grace window accepting
   old+new fingerprints (both chain-valid) avoids a split-brain at each renewal. How
   long? Recommendation: window = cert overlap + gossip cache TTL; operators can also
   pin "thumbprint A or B for fingerprint subject X" if needed.

## Related

- #79 (closed; branch `feature/cert-bound-gossip-auth` @ `479579c`; remaining review
  items #4–#9 noted on the PR), #130 (tracking), #106 (gossip data validation/rendering
  — shares the trust model; the attestation format gives it verified inputs).
- Prior art in-repo: `docs/design/cert-bound-gossip-auth.md` (on the #79 branch) for the
  crypto plumbing this reuses.
