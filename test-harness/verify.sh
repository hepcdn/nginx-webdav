#!/usr/bin/env bash
# End-to-end verification of the HEPCDN test cluster:
#   1. all four nodes healthy
#   2. mock IdP mints WLCG tokens
#   3. gossip forms a 4-node cluster (every node sees 4/4 alive peers)
#   4. WebDAV PUT/GET on node-eu-1 + TPC third-party copy node-eu-1 -> node-eu-2 + GET
#   5. host port forwarding: the published ports (20443, 20081-20084)
#      answer TLS handshakes from the host
#
# Steps 1-4 run INSIDE the compose network via the IdP container
# (`docker exec hepcdn-idp`, or `podman exec` / `nerdctl exec` when
# CONTAINER_RUNTIME=podman/nerdctl): container-to-container traffic is
# the stable path, and it is the same path real cluster clients use.
# Step 5 exercises the separate host-side forwarding layer (docker
# daemon, podman machine, or Rancher Desktop's VM agent), which can be
# wedged even while the in-cluster checks pass. The docker-published
# ports (IdP 20443, nodes 20081-20084, all >20000 to avoid host service
# conflicts) remain available for ad-hoc use.
#
# Runtime: docker by default; CONTAINER_RUNTIME=podman or =nerdctl uses
# that runtime (e.g. nerdctl + "nerdctl compose" hosted in Rancher
# Desktop) instead of docker.
#
# Authenticated HTTP goes through hepcdn_http.py (urllib). Tokens live in
# ./run/tok (== /tok inside the IdP container), never in process argv:
# `curl -H 'Authorization: Bearer ***'` gets the bearer value rewritten to
# '***' by this environment's credential redaction layer, which made every
# such request fail with 401 "invalid jwt: invalid jwt string".
set -uo pipefail
cd "$(dirname "$0")"

mkdir -p run/tok
fail() { echo "FAIL: $*" >&2; exit 1; }

# Container runtime: docker by default; CONTAINER_RUNTIME=podman|nerdctl
# uses that runtime (exec / compose logs) instead of docker.
RUNTIME="${CONTAINER_RUNTIME:-docker}"
case "$RUNTIME" in
  docker|podman|nerdctl) ;;
  *) fail "CONTAINER_RUNTIME must be 'docker', 'podman' or 'nerdctl' (got '$RUNTIME')" ;;
esac
command -v "$RUNTIME" >/dev/null || fail "$RUNTIME not found in PATH"

# CLI node index (1..4, used by hepcdn_http.py and the loops below) -> cluster name.
declare -a NODES=(_ node-eu-1 node-eu-2 node-us-1 node-us-2)

# The stack must already be up: verify checks, it does not build. Without
# this probe a missing cluster surfaces as a confusing "node-eu-1 not healthy"
# (docker exec fails with "no such container", which looks like a health
# problem instead of "the stack was torn down").
if ! $RUNTIME exec hepcdn-idp true >/dev/null 2>&1; then
  fail "cluster is not up (no running hepcdn-idp container under $RUNTIME). Run ./setup.sh first, with the same CONTAINER_RUNTIME that started the stack - all checkouts of this harness share one cluster (fixed container names), so a teardown from any checkout removes it."
fi

# Host port forwarding check (step 5): the published ports must accept a
# TLS handshake from the host against the test CA. In-cluster health does
# not prove this — the host-side forwarding layer (docker daemon, podman
# machine, or Rancher Desktop's VM agent) can be wedged while everything
# inside the compose network works. Returns 0 once all five ports
# respond, 1 if any is still down after <timeout> seconds.
probe_host_ports() {
  local timeout="${1:-60}" fails
  local deadline=$(( $(date +%s) + timeout ))
  while :; do
    fails=$(python3 - <<'PYEOF'
import socket, ssl
ctx = ssl.create_default_context(cafile="certs/ca-bundle.pem")
bad = []
for name, port in [("idp", 20443), ("node-eu-1", 20081), ("node-eu-2", 20082),
                   ("node-us-1", 20083), ("node-us-2", 20084)]:
    try:
        with socket.create_connection(("localhost", port), timeout=3) as s:
            ctx.wrap_socket(s, server_hostname="localhost").close()
    except Exception:
        bad.append(f"{name}:{port}")
print(" ".join(bad))
PYEOF
)
    if [[ -z "$fails" ]]; then
      return 0
    fi
    echo "    waiting for host forwarding: not yet reachable: $fails"
    if (( $(date +%s) >= deadline )); then
      echo "    still unreachable: $fails" >&2
      return 1
    fi
    sleep 5
  done
}

# Runtime-specific remediation for a broken host->published-port path.
port_forwarding_hint() {
  case "$RUNTIME" in
    nerdctl)
      { echo "  The containers work inside their own network, but the host cannot"
        echo "  reach the published ports. With nerdctl hosted in Rancher Desktop,"
        echo "  host port forwarding is done by RD's VM agent (lima hostagent),"
        echo "  and a stuck agent silently stops forwarding (in-cluster traffic"
        echo "  keeps working). Fix: fully quit and relaunch Rancher Desktop,"
        echo "  then re-run ./verify.sh (or let rd-recover.sh do it: unset"
        echo "  HARNESS_NO_RD_RESTART)."
      } >&2
      ;;
    podman)
      echo "  podman: is the podman machine running? (podman machine start)" >&2
      ;;
    *)
      echo "  docker: published ports are served by the docker daemon;" >&2
      echo "  restart it if it is wedged (this host's forwarding layer)." >&2
      ;;
  esac
}

# True when this is the nerdctl runtime on a Rancher Desktop host (rdctl in
# PATH) and the user did not disable auto-recovery.
can_auto_restart_rd() {
  [[ "$RUNTIME" == "nerdctl" ]] || return 1
  if [[ "${HARNESS_NO_RD_RESTART:-0}" == "1" ]]; then
    echo "    (auto-restart disabled: HARNESS_NO_RD_RESTART=1)" >&2
    return 1
  fi
  command -v rdctl >/dev/null 2>&1
}

# Probe the published ports; on failure on an RD host, restart Rancher
# Desktop once (known hostagent fork-loop wedge) and probe again.
check_host_ports() {
  if probe_host_ports 60; then
    return 0
  fi
  if can_auto_restart_rd; then
    echo "    host forwarding wedged - restarting Rancher Desktop"
    echo "    (known RD hostagent bug; escape: HARNESS_NO_RD_RESTART=1)"
    bash rd-recover.sh restart && probe_host_ports 120
  else
    return 1
  fi
}

# Run the helper inside the IdP container (in-cluster mode). Retries
# transient failures; keeps stdout (results) and stderr (diagnostics)
# separate so callers see clean output.
runpy() {
  local errf out rc=1
  errf=$(mktemp)
  for _ in 1 2 3; do
    out=$($RUNTIME exec hepcdn-idp env IN_CLUSTER=1 python3 /hepcdn_http.py "$@" 2>"$errf")
    rc=$?
    [[ $rc -eq 0 ]] && break
    sleep 1
  done
  cat "$errf" >&2
  rm -f "$errf"
  printf '%s\n' "$out"
  return $rc
}

SRC1="https://node-eu-1:8080"   # in-cluster name, resolvable from node-eu-2 (TPC source)

echo "==> 1/5 node health"
for i in 1 2 3 4; do
  body=$(runpy health $i) || fail "${NODES[$i]} not healthy (see: $RUNTIME compose logs ${NODES[$i]}) - $body"
  [[ "$body" == OK\ * ]] || fail "${NODES[$i]} unexpected health body: $body"
  echo "  ${NODES[$i]}: $body"
done

echo "==> 2/5 minting tokens from the mock IdP"
runpy mint hepcdn "storage.read:/ hepcdn.access" > /dev/null || fail "IdP /mint unreachable"
runpy mint rw "openid offline_access storage.read:/ storage.create:/" > /dev/null || fail "IdP /mint unreachable (rw token)"
echo "  minted hepcdn.access + read/create tokens (issuer https://idp:8443/)"

echo "==> 3/5 cluster formation (every node must see 4/4 alive peers)"
ok=0
for attempt in $(seq 1 30); do
  ok=0
  for i in 1 2 3 4; do
    n=$(runpy gossip-count $i hepcdn 2>/dev/null | tail -1 || echo 0)
    [[ "$n" == "4" ]] && ok=$((ok+1))
  done
  echo "  attempt $attempt: $ok/4 nodes have the full peer view"
  [[ $ok -eq 4 ]] && break
  sleep 2
done
[[ $ok -eq 4 ]] || { $RUNTIME compose logs --tail=50; fail "cluster did not form within 60s"; }

echo "  peer view reported by node-eu-1:"
runpy gossip-view 1 hepcdn | sed 's/^/    /'

echo "==> 4/5 WebDAV + TPC"
FNAME="hello-$$-$RANDOM.txt"   # fresh name per run: PUT is always 201-created
put=$(runpy put 1 /webdav/$FNAME rw "Hello, HEPCDN test cluster!" | head -1)
[[ "$put" == "201" ]] || fail "PUT to node-eu-1 returned $put"
echo "  PUT  node-eu-1 /webdav/$FNAME -> 201 created"

got=$(runpy get 1 /webdav/$FNAME rw)
[[ "$got" == "Hello, HEPCDN test cluster!" ]] || fail "GET from node-eu-1 returned: $got"
echo "  GET  node-eu-1 /webdav/$FNAME -> OK"

copy=$(runpy copy 2 /webdav/$FNAME rw "$SRC1/webdav/$FNAME" rw | head -1)
[[ "$copy" == "202" ]] || fail "TPC COPY returned $copy"
echo "  COPY node-eu-1 -> node-eu-2 (TPC) -> 202 accepted"

got2=$(runpy get 2 /webdav/$FNAME rw)
[[ "$got2" == "Hello, HEPCDN test cluster!" ]] || fail "GET from node-eu-2 returned: $got2"
echo "  GET  node-eu-2 /webdav/$FNAME -> OK"

echo "==> 5/5 host port forwarding (published ports from the host)"
if check_host_ports; then
  echo "  idp 20443 + node-eu-1..node-us-2 20081-20084 all reachable from the host"
else
  port_forwarding_hint
  fail "host port forwarding failed: published ports unreachable from the host"
fi

echo
echo "ALL CHECKS PASSED"
