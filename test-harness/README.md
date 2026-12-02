# HEPCDN test cluster (self-contained, docker/podman/nerdctl compose)

Four `hepcdn/nginx-webdav` storage gateways (`node-eu-1`..`node-us-2`) federated as one
gossip cluster, all trusting a single mock OIDC IdP and one self-signed test CA.
No external services are required — the IdP, the CA and all certificates live
here; the node images are built from the `nginx/` directory of **this
repository** (whatever commit is checked out).

```
        +-----------+        +------------------+  https://localhost:20081
        |   idp     |        | node-eu-1 :20081 |
        | :20443    |<:=====>| node-eu-2 :20082 |   gossip + TPC over
        +-----------+  (TLS, | node-us-1 :20083 |   https, CA-verified
              shared CA      | node-us-2 :20084 |
                             +------------------+
```

Host ports are all >20000 on purpose: this host runs other services
(k8s, etc.) on the low ports. Container-internal ports stay 8443 (IdP)
and 8080 (nodes); all cluster-internal names/URLs (`idp:8443`,
`node-{eu,us}-N:8080`) are unchanged.

## Quickstart

From this directory (`test-harness/`):

```sh
./setup.sh                   # generate CA + certs + per-node config, compose up --build (from ../nginx)
python3 tests/test_idp.py    # mock IdP unit test: 53 checks (token endpoint, WLCG claims, RS256 sig, negatives)
./verify.sh                  # health, token minting, 4/4 cluster formation, PUT/GET/TPC-COPY, host port forwarding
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
are reachable from the host** (20443 IdP, 20081-20084 nodes, all bound to
127.0.0.1, TLS against the test CA): in-cluster health does not prove that,
because host-side port forwarding is a separate layer that can be wedged
while everything inside the compose network works. `setup.sh` only *warns*
when this fails (publishing has multi-minute ECONNREFUSED windows on some
runtimes); `verify.sh` treats it as fatal. The helpers are shared via
`lib.sh` (timeout: `HARNESS_HOST_PORT_TIMEOUT`, default 90s).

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
| `docker-compose.yml` | idp + node-eu-1..node-us-2 (shared image, per-node cert/config/volume) |
| `setup.sh` | generates everything below, then `<runtime> compose up -d --build` (docker by default; `CONTAINER_RUNTIME=podman`/`nerdctl` for those), then warns if host port forwarding is down |
| `verify.sh` | end-to-end check (exit 0 = cluster fully functional); steps 1-4 in-cluster via the IdP container, step 5 host port forwarding (hard check) |
| `scale-test.sh` | on-demand N-node cluster (default 20) under `scale/`: generates its own CA/certs/configs/compose (hub+ring gossip seeds), waits for full convergence, does a cross-cluster TPC copy, and gates total container memory; `./scale-test.sh down` removes it. See "Scale test" below |
| `lib.sh` | shared host-port-check helpers (sourced by `setup.sh` and `verify.sh`) |
| `teardown.sh` | full teardown: `compose down -v` (containers/network/volumes) + image removal + generated state (`certs/`, `config/`, `run/`); `--keep-images` keeps the images |
| `rd-recover.sh` | restarts Rancher Desktop to restore host port forwarding (used by `setup.sh`/`verify.sh` on an RD host only when opted in with `HARNESS_RD_RESTART=1`; kills other VM workloads) |
| `hepcdn_http.py` | urllib HTTP helper (mint/health/gossip/put/get/copy); host or `IN_CLUSTER=1` mode |
| `tests/test_idp.py` | standalone mock-IdP test (stdlib + optional `cryptography`), hits the live IdP on :20443 |
| `mock-idp/` | mock OIDC IdP: `POST /token` (client_credentials, what the nodes call), `POST /mint` (test backdoor for client tokens), `GET /.well-known/openid-configuration` |
| `certs/` | `HEPCDN Test CA` + per-service self-signed certs (SAN: service name + localhost), `ca-bundle.pem` and `ca-bundle-dir/` (hashed) — generated, not committed |
| `config/node-{eu,us}-{1,2}.json` | per-node `config.json`: seed peers, `openidc_iss=https://idp:8443/`, IdP public key, client credentials, health id — generated, not committed |

## Scale test

`./scale-test.sh` brings up an **isolated N-node cluster** (`NODE_COUNT`, default 20)
to exercise gossip and memory behaviour at a size the 4-node harness cannot:

- everything is generated under `scale/` (own CA, per-node certs/configs, a
  generated `docker-compose.yml`) — the 4-node harness cluster is untouched,
  and no host ports are published, so both clusters coexist;
- gossip seeds are **hub + ring** (every node seeds node-1 and its two ring
  neighbours): connected for any N with O(1) seeds per node, so convergence
  exercises real epidemic propagation instead of an all-pairs cheat sheet;
- checks: N/N healthy → N/N alive peers on every node → PUT on node-1 →
  TPC COPY node-1 → node-N → byte-verified GET on node-N;
- memory gate: per-node `mem_limit` (`MEM_LIMIT_MIB`, default 256m) plus a
  total `docker stats` budget (`MEM_BUDGET_MIB`, default 4096) so a Lua/gossip
  leak fails the run loudly instead of silently growing;
- the cluster stays up afterwards — `./scale-test.sh down` tears it down.

CI runs it on demand: *Actions → Test harness → Run workflow* (the
`scale-test` job, `node_count` input). On free `ubuntu-latest` runners a
20-node run fits comfortably: measured node RSS is ~35 MiB at start-up and
~60 MiB when seasoned, on any of docker/podman/nerdctl.

## Trust model

- One test CA signs: the IdP cert, and one cert per node (SAN `DNS:<name>,DNS:localhost`).
- Each node mounts the CA bundle over the image's
  `lua_ssl_trusted_certificate` path (`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`)
  **and** into `SSL_CERT_DIR` (hashed) — so cosocket TLS to the IdP, peer gossip
  and TPC pulls verify chain *and* hostname against the test CA.
- Client JWTs (WLCG profile, RS256) are verified against the IdP public key
  embedded in each node's `config.json`; the node's gossip timer refreshes its
  own `storage.read:/ hepcdn.access` token from the IdP every ~10 min via the
  `client_credentials` grant (client `hepcdn` / `hepcdn-secret`).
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

Per node (eu-1→20081, eu-2→20082, us-1→20083, us-2→20084): `/webdav/...`
(WebDAV, COPY = TPC), `/webdav_health`,
`/gossip` (needs `hepcdn.access` scope), `/redirect/<path>` (federation redirect).

## Environment pitfalls (observed)

- **Bearer tokens via `curl -H` get redacted in some environments.** A
  credential-redaction layer can rewrite the value after
  `Authorization: Bearer ` in a process's argv to `***` (3 chars) before
  exec, so the cluster answers `401 invalid jwt: invalid jwt string`. That
  is a *client-side* artifact — the token, the IdP and the nodes are all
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
  (opt out with `HARNESS_NO_RD_RESTART=1`) and re-check. The published
  ports (all >20000) remain available for ad-hoc use when the host
  forwarding layer is healthy.

## Notes

- The stack builds `nginx/` from the current checkout, so re-run `./setup.sh`
  (existing certs are kept) after updating the branch. `./setup.sh --force`
  regenerates the CA — nodes and IdP must all come back up together
  (`docker compose down && docker compose up -d`).
- First image build compiles OpenResty (~2 min); later builds are fast.
- Image tags are `hepcdn-test-nginx-webdav` / `hepcdn-test-idp` so this stack
  never collides with other nginx-webdav images on the host.
- One runtime per cluster: container names are fixed (`hepcdn-idp`,
  `hepcdn-node-eu-1..4`) and the runtimes do not share containers or
  volumes, so tear the stack down with the runtime that started it
  before switching `CONTAINER_RUNTIME` (a docker-started cluster is
  invisible to podman/nerdctl compose, and vice versa).
