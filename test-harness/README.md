# HEPCDN test cluster (self-contained, docker/podman/nerdctl compose)

Two **sites** (EU, US), each with **2 leaves + 1 access + 1 xfer** server,
**per-site redirectors** and **per-region redirectors** above them — all
trusting a single mock OIDC IdP and one self-signed test CA. No external
services are required — the IdP, the CA and all certificates live here; the
server images are built from the `nginx/` directory of **this repository**
(whatever commit is checked out).

```
                        redirector-reg-eu :20093     redirector-reg-us :20094
                        (regional redirector)        (regional redirector)
                                |   \                   /   |
                     /redirect/ |    \                 /    | /redirect/
                    +-----------v-----v---------------v-----v-----------+
                    | redirector-site-eu :20091   redirector-site-us :20092 |
                    +-----------+---------------------------+-----------+
                                |  (probes /webdav of its site only)    |
             +------------------+                   +-------------------+
   EU site (gossip mesh)                             US site (gossip mesh)
   node-eu-leaf-1   :20081                           node-us-leaf-1   :20083
   node-eu-leaf-2   :20082                           node-us-leaf-2   :20084
   node-eu-access   :20085                           node-us-access   :20087
   node-eu-xfer     :20086                           node-us-xfer     :20088
             \        |         |         |   gossip + TPC over https,
              +-------+---------+---------+     CA-verified, 8/8 mesh
     (the two sites gossip with each other too: one flat data plane)

   idp :20443 — mock OIDC IdP (WLCG JWT profile), trusted by everyone
```

Roles (see `topology.sh`, the single source of truth):

- **leaf** — storage server; answers reads/writes/TPC for its own volume.
- **access / xfer** — xrootd-style site *pools*: the same leaf software with
  its own volume, labeled by intended use (client-facing vs bulk transfer).
  Pool membership is operator placement, not a different program.
- **site redirector** — control plane: no volume, no data-plane gossip.
  `GET /redirect/<path>` HEAD-probes its **own site's 4 servers** at
  `/webdav/<path>` and 307s to the first holder.
- **regional redirector** — control plane: probes the region's **two site
  redirectors** at `/redirect/<path>` (accepting their 307 as the answer)
  and 307s to the selected holder. Selection is strictly hierarchical:
  region → site → holder.
- The 8 servers form **one flat gossip mesh** (8/8 mesh) — the
  redirectors deliberately stay out of it (config `redirect_peers` replaces
  the transitive gossip peer set for redirect queries; `verify.sh` asserts
  no redirector ever appears in a server's peer list).

Host ports are all >20000 on purpose: this host runs other services
(k8s, etc.) on the low ports. Container-internal ports stay 8443 (IdP)
and 8080 (servers); all cluster-internal names are DNS names on the
compose network (`idp:8443`, `<service>:8080`).

## Quickstart

From this directory (`test-harness/`):

```sh
./setup.sh                   # generate CA + certs + per-service config, compose up --build (from ../nginx)
python3 tests/test_idp.py    # mock IdP unit test: 53 checks (token endpoint, WLCG claims, RS256 sig, negatives)
./verify.sh                  # drift guard, health, token minting, 8/8 data-plane formation,
                             # hierarchical redirect + TPC + 404 path, host port forwarding
```

The stack runs on **docker** by default. On a podman host, point every
script at podman (and `podman compose`) with one flag:

```sh
export CONTAINER_RUNTIME=podman
./setup.sh
```

The same flag selects **nerdctl** (`nerdctl compose`, against containerd
directly — e.g. nerdctl hosted in Rancher Desktop):

```sh
export CONTAINER_RUNTIME=nerdctl
./setup.sh
```

Tear down — removes the stack, the test images and all generated state
(`certs/` incl. the test CA key, `config/`, `run/` incl. minted tokens):

```sh
./teardown.sh                # or: CONTAINER_RUNTIME=podman ./teardown.sh
                             #      / CONTAINER_RUNTIME=nerdctl ./teardown.sh
./teardown.sh --keep-images  # keep the images (rebuild compiles OpenResty, ~2 min)
```

(Partial teardown: `docker compose down -v` / `podman compose down -v` /
`nerdctl compose down -v` removes only the stack — containers, network,
volumes — not the images or the generated state.)

## Container runtimes

| `CONTAINER_RUNTIME` | Engine | Notes |
|---|---|---|
| *(unset)* / `docker` | `docker compose` | default |
| `podman` | `podman compose` | needs a running podman machine |
| `nerdctl` | `nerdctl compose` | nerdctl + containerd directly (no dockerd); e.g. Rancher Desktop |

`setup.sh` and `verify.sh` additionally check that the **published ports
are reachable from the host** (20443 IdP + every service port in
`topology.sh`, all bound to 127.0.0.1, TLS against the test CA):
in-cluster health does not prove that, because host-side port forwarding is
a separate layer that can be wedged while everything inside the compose
network works. `setup.sh` only *warns* when this fails (publishing has
multi-minute ECONNREFUSED windows on some runtimes); `verify.sh` treats it
as fatal. The helpers are shared via `lib.sh` (timeout:
`HARNESS_HOST_PORT_TIMEOUT`, default 90s).

**nerdctl / Rancher Desktop.** Rancher Desktop with containerd
integration provides a ready containerd plus a `nerdctl` wrapper in
`~/.rd/bin` (add it to `PATH`); the wrapper runs nerdctl inside RD's VM
via `rdctl` and exits with a clear message if the VM is down. `setup.sh`
pre-flights that containerd is reachable and fails early with the fix if
not. The VM's nerdctl uses the `default` namespace (also plain nerdctl's
default), so no extra flags are needed; elsewhere nerdctl honours
`NERDCTL_HOST` / `NERDCTL_NAMESPACE` for other containerd instances.

If the published-port check fails on this runtime, the usual cause is a
stale/stuck RD VM agent (see the pitfall below). The scripts then print
the fix (fully quit and relaunch Rancher Desktop) but do **not** restart
it by default: `rd-recover.sh` kills the VM, taking down every other
workload in it. Run with `HARNESS_RD_RESTART=1` to opt in to the automatic
recovery (bounded `rdctl shutdown` → app quit → kill orphaned `limactl`
processes → relaunch → wait for containerd) and re-check.

## Layout

| Path | Purpose |
|---|---|
| `topology.sh` | cluster shape (source of truth): data-plane servers, site/regional redirectors, published ports, site mapping — sourced by `setup.sh`/`verify.sh`/`tpc-copy-test.sh`/`lib.sh` |
| `docker-compose.yml` | idp + 8 servers + 4 redirectors (shared image, per-service cert/config; redirectors have **no** storage volume); `verify.sh` step 0 asserts it matches `topology.sh` |
| `setup.sh` | generates everything below, then `<runtime> compose up -d --build` (docker by default; `CONTAINER_RUNTIME=podman`/`nerdctl` for those), then warns if host port forwarding is down |
| `verify.sh` | end-to-end check (exit 0 = cluster fully functional); steps 0-4 in-cluster via the IdP container, step 5 host port forwarding (hard check) |
| `lib.sh` | shared host-port-check helpers (sourced by `setup.sh` and `verify.sh`) |
| `teardown.sh` | full teardown: `compose down -v` (containers/network/volumes) + image removal + generated state (`certs/`, `config/`, `run/`); `--keep-images` keeps the images |
| `rd-recover.sh` | restarts Rancher Desktop to restore host port forwarding (used by `setup.sh`/`verify.sh` on an RD host only when opted in with `HARNESS_RD_RESTART=1`; kills other VM workloads) |
| `hepcdn_http.py` | urllib HTTP helper (mint/health/gossip/put/get/get-follow/copy) addressed by service name; host or `IN_CLUSTER=1` mode |
| `tests/test_idp.py` | standalone mock-IdP test (stdlib + optional `cryptography`), hits the live IdP on :20443 |
| `mock-idp/` | mock OIDC IdP: `POST /token` (client_credentials, what the nodes call), `POST /mint` (test backdoor for client tokens), `GET /.well-known/openid-configuration` |
| `certs/` | `HEPCDN Test CA` + per-service self-signed certs (SAN: service name + localhost), `ca-bundle.pem` and `ca-bundle-dir/` (hashed) — generated, not committed |
| `config/*.json` | per-service `config.json`: data plane = full-mesh `seed_peers`; redirectors = empty seeds + `redirect_peers` (static upstream probe URLs); all = issuer, IdP public key, client credentials, health id — generated, not committed |

## Redirect model

`config.lua` gained one key, `redirect_peers`: a comma-separated list of
**probe-prefix URLs** (each ending in the endpoint to query). When set,
`GET /redirect/<path>` probes exactly those upstreams instead of the
transitive gossip peer list, and a 3xx from an upstream counts as its
answer (so a regional can consume a site's selection without recursion).
When unset, behavior is unchanged (leaves probe their gossip peers at
`/webdav/`). This is what makes redirectors pure, static selectors: they
hold no data, join no gossip, and their whole selection set is one line of
operator config.

## Trust model

- One test CA signs: the IdP cert, and one cert per service (SAN `DNS:<name>,DNS:localhost`).
- Each server mounts the CA bundle over the image's
  `lua_ssl_trusted_certificate` path (`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`)
  **and** into `SSL_CERT_DIR` (hashed) — so cosocket TLS to the IdP, peer gossip,
  TPC pulls and redirect probes verify chain *and* hostname against the test CA.
- Client JWTs (WLCG profile, RS256) are verified against the IdP public key
  embedded in each server's `config.json`; every service's gossip timer
  refreshes its own `storage.read:/ hepcdn.access` token from the IdP
  (client `hepcdn` / `hepcdn-secret`) — redirectors need it to probe
  upstreams and to answer `/gossip` and `/redirect` auth.
- The tokens' `aud` uses the RFC 2606 placeholder `https://fake-iam.example.org/jwt/v1/any`
  rather than the real WLCG audience identifier, so harness tokens can never be
  mistaken for real WLCG tokens (the gateway does not validate `aud`).

## Endpoints (from the host)

Use `--cacert certs/ca-bundle.pem` with curl, e.g.:

```sh
curl --cacert certs/ca-bundle.pem https://localhost:20081/webdav_health
curl --cacert certs/ca-bundle.pem -d "scope=openid offline_access storage.read:/ storage.create:/" \
     https://localhost:20443/mint                                   # -> raw JWT
```

Port map (published, loopback-only; also in `topology.sh`):

| service | port | service | port |
|---|---|---|---|
| idp | 20443 | node-us-leaf-1 | 20083 |
| node-eu-leaf-1 | 20081 | node-us-leaf-2 | 20084 |
| node-eu-leaf-2 | 20082 | node-eu-access | 20085 |
| redirector-reg-eu | 20093 | node-eu-xfer | 20086 |
| redirector-reg-us | 20094 | node-us-access | 20087 |
| redirector-site-eu | 20091 | node-us-xfer | 20088 |
| redirector-site-us | 20092 | | |

Servers (8): `/webdav/...` (WebDAV, COPY = TPC), `/webdav_health`,
`/gossip` (needs `hepcdn.access` scope), `/redirect/<path>` (peer fan-out).
Redirectors (4): `/webdav_health`, `/redirect/<path>` (hierarchical
selection), `/gossip` (always just themselves). Redirect Location URLs use
cluster names — follow them from inside the compose network (e.g. via
`hepcdn_http.py get-follow`), not from the host.

## Environment pitfalls (observed)

- **Bearer tokens via `curl -H` get redacted in some environments.** A
  credential-redaction layer can rewrite the value after
  `Authorization: Bearer ` in a process's argv to `***` (3 chars) before
  exec, so the cluster answers `401 invalid jwt: invalid jwt string`. That
  is a *client-side* artifact — the token, the IdP and the servers are all
  fine. Always send tokens through `hepcdn_http.py` (urllib; tokens travel
  in files/memory, never argv).
- **Host port forwarding can be wedged independently of the cluster.**
  Multi-minute ECONNREFUSED windows on the published ports while
  container-to-container traffic is unaffected have been observed. On
  Rancher Desktop the root cause is in lima's hostagent: its port
  forwarding coprocesses can fall into a macOS fork/atfork-handler
  infinite loop (pinned at 100% CPU), silently stopping forwarding of
  new published ports; stale hostagent processes can even survive an app
  quit. `verify.sh` therefore runs the functional checks inside the
  compose network via `docker exec hepcdn-idp python3 /hepcdn_http.py`
  (`IN_CLUSTER=1`) — the same path real cluster clients use — and
  *separately* verifies the published ports from the host (step 5);
  `setup.sh` does the same after `up`. When the port check fails on an
  RD host, the scripts restart Rancher Desktop via `rd-recover.sh`
  (opt in with `HARNESS_RD_RESTART=1`) and re-check. The published
  ports (all >20000) remain available for ad-hoc use when the host
  forwarding layer is healthy.

## Notes

- The stack builds `nginx/` from the current checkout, so re-run `./setup.sh`
  (existing certs are kept) after updating the branch. `./setup.sh --force`
  regenerates the CA — services and IdP must all come back up together
  (`docker compose down && docker compose up -d`).
- First image build compiles OpenResty (~2 min); later builds are fast.
  12 services share that one image (compose builds it once).
- Image tags are `hepcdn-test-nginx-webdav` / `hepcdn-test-idp` so this stack
  never collides with other nginx-webdav images on the host.
- One runtime per cluster: container names are fixed (`hepcdn-idp`,
  `hepcdn-<service>` for every service in `topology.sh`) and the runtimes
  do not share containers or volumes, so tear the stack down with the
  runtime that started it before switching `CONTAINER_RUNTIME` (a
  docker-started cluster is invisible to podman/nerdctl compose, and vice
  versa).
