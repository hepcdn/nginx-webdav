#!/usr/bin/env bash
# End-to-end verification of the HEPCDN test cluster (2 sites x 4 servers +
# site/regional redirectors, topology.sh is the source of truth):
#   0. docker-compose.yml services match topology.sh (drift guard)
#   1. every service healthy (12: 8 servers + 4 redirectors)
#   2. mock IdP mints WLCG tokens
#   3. data plane forms: every server sees 8/8 alive peers; control plane
#      stays separate: no redirector appears in any server's peer list, and
#      each redirector sees only itself
#   4. WebDAV PUT/GET; hierarchical redirect (GET via regional redirector ->
#      site redirector -> holder, byte-compared); cross-site TPC copy;
#      404 through the redirect chain for a missing file
#   5. host port forwarding: the published ports (topology.sh
#      SERVICE_PORTS + IdP 20443) answer TLS handshakes from the host
#
# Steps 0-4 run INSIDE the compose network via the IdP container
# (`docker exec hepcdn-idp`, or `podman exec` / `nerdctl exec` when
# CONTAINER_RUNTIME=podman/nerdctl): container-to-container traffic is
# the stable path, and it is the same path real cluster clients use.
# Redirect checks must run in-cluster: redirectors hand out cluster-name
# Location URLs that do not resolve on the host. Step 5 exercises the
# separate host-side forwarding layer (docker daemon, podman machine, or
# Rancher Desktop's VM agent), which can be wedged even while the
# in-cluster checks pass.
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
cd "$(dirname "$0")" || exit 1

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

source "$(dirname "$0")/topology.sh"   # cluster shape (single source of truth)

# The stack must already be up: verify checks, it does not build. Without
# this probe a missing cluster surfaces as a confusing "node-eu-leaf-1 not healthy"
# (docker exec fails with "no such container", which looks like a health
# problem instead of "the stack was torn down").
if ! $RUNTIME exec hepcdn-idp true >/dev/null 2>&1; then
  fail "cluster is not up (no running hepcdn-idp container under $RUNTIME). Run ./setup.sh first, with the same CONTAINER_RUNTIME that started the stack - all checkouts of this harness share one cluster (fixed container names), so a teardown from any checkout removes it."
fi


source "$(dirname "$0")/lib.sh"   # shared host-port check helpers (also used by setup.sh)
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

SRC1="https://node-eu-leaf-1:8080"   # in-cluster name, resolvable from peers (TPC source)

echo "==> 0/5 topology drift guard (docker-compose.yml vs topology.sh)"
want=$(printf '%s\n' idp "${ALL_SERVICES[@]}" | sort)
have=$($RUNTIME compose config --services 2>/dev/null | sort)
if [[ "$want" != "$have" ]]; then
  diff <(printf '%s\n' "$want") <(printf '%s\n' "$have") || true
  fail "docker-compose.yml services do not match topology.sh"
fi
echo "  compose services match topology.sh (${#ALL_SERVICES[@]} services + idp)"

echo "==> 1/5 service health"
for n in "${ALL_SERVICES[@]}"; do
  body=$(runpy health "$n") || fail "$n not healthy (see: $RUNTIME compose logs $n) - $body"
  [[ "$body" == OK\ * ]] || fail "$n unexpected health body: $body"
  echo "  $n: $body"
done

echo "==> 2/5 minting tokens from the mock IdP"
runpy mint hepcdn "storage.read:/ hepcdn.access" > /dev/null || fail "IdP /mint unreachable"
runpy mint rw "openid offline_access storage.read:/ storage.create:/" > /dev/null || fail "IdP /mint unreachable (rw token)"
echo "  minted hepcdn.access + read/create tokens (issuer https://idp:8443/)"

echo "==> 3/5 cluster formation"
ok=0
for attempt in $(seq 1 30); do
  ok=0
  for n in "${DATA_PLANE[@]}"; do
    c=$(runpy gossip-count "$n" hepcdn 2>/dev/null | tail -1 || echo 0)
    [[ "$c" == "${#DATA_PLANE[@]}" ]] && ok=$((ok+1))
  done
  echo "  attempt $attempt: $ok/${#DATA_PLANE[@]} data-plane servers see the full peer view"
  [[ $ok -eq ${#DATA_PLANE[@]} ]] && break
  sleep 2
done
[[ $ok -eq ${#DATA_PLANE[@]} ]] || { $RUNTIME compose logs --tail=50; fail "data plane did not form within 60s"; }

# Control/data plane separation: redirectors must never appear in a server's
# peer list (they seed nobody and gossip nothing), and each redirector's own
# view must contain only itself.
for n in "${DATA_PLANE[@]}"; do
  leak=$(runpy gossip-peers "$n" hepcdn | grep -c 'redirector' || true)
  [[ "$leak" == "0" ]] || fail "$n leaked redirector(s) into its data-plane peer list"
done
for n in "${SITE_REDIRECTORS[@]}" "${REGIONAL_REDIRECTORS[@]}"; do
  view=$(runpy gossip-peers "$n" hepcdn | grep -v "^https://${n}:8080/$" | grep -c . || true)
  [[ "$view" == "0" ]] || fail "redirector $n joined the data plane: $(runpy gossip-peers "$n" hepcdn | tr '\n' ' ')"
done
echo "  data plane converged 8/8; redirectors verified OUT of the data plane"

echo "  peer view reported by node-eu-leaf-1:"
runpy gossip-view node-eu-leaf-1 hepcdn | sed 's/^/    /'

echo "==> 4/5 WebDAV + hierarchical redirect + TPC"
FNAME="hello-$$-$RANDOM.txt"   # fresh name per run: PUT is always 201-created
BODY="Hello, HEPCDN test cluster!"

put=$(runpy put node-eu-leaf-1 /webdav/$FNAME rw "$BODY" | head -1)
[[ "$put" == "201" ]] || fail "PUT to node-eu-leaf-1 returned $put"
echo "  PUT  node-eu-leaf-1 /webdav/$FNAME -> 201 created"

got=$(runpy get node-eu-leaf-1 /webdav/$FNAME rw)
[[ "$got" == "$BODY" ]] || fail "GET from node-eu-leaf-1 returned: $got"
echo "  GET  node-eu-leaf-1 /webdav/$FNAME -> OK"

# Hierarchical read: client -> regional redirector -> site redirector ->
# holder. The redirector chain must land on the holder (node-eu-leaf-1) and
# the bytes must match.
rf=$(runpy get-follow redirector-reg-eu /redirect/$FNAME rw) \
  || fail "GET /redirect/$FNAME via redirector-reg-eu failed"
[[ "$rf" == *"$BODY"* ]] || fail "regional redirect GET returned wrong bytes: $rf"
[[ "$rf" == *"node-eu-leaf-1"* ]] || fail "regional redirect chain did not resolve to the holder: $rf"
[[ "$rf" == "#HOPS "* ]] || fail "get-follow printed no hop line: $rf"
echo "  REDIRECT via redirector-reg-eu -> node-eu-leaf-1 -> OK ($(printf '%s' "$rf" | sed -n 's/^#HOPS //p;q'))"

# A missing file must be a clean 404 all the way through the hierarchy.
if runpy get-follow redirector-reg-us /redirect/nope-$$-$RANDOM.txt rw >/dev/null 2>&1; then
  fail "redirect GET for a missing file did not 404"
fi
echo "  REDIRECT missing file -> 404 through the hierarchy (expected)"

copy=$(runpy copy node-us-leaf-2 /webdav/$FNAME rw "$SRC1/webdav/$FNAME" rw | head -1)
[[ "$copy" == "202" ]] || fail "TPC COPY returned $copy"
echo "  COPY node-eu-leaf-1 -> node-us-leaf-2 (TPC, cross-region) -> 202 accepted"

got2=$(runpy get node-us-leaf-2 /webdav/$FNAME rw)
[[ "$got2" == "$BODY" ]] || fail "GET from node-us-leaf-2 returned: $got2"
echo "  GET  node-us-leaf-2 /webdav/$FNAME -> OK"

# Cross-region visibility through the hierarchy, asserted deterministically:
# a SECOND file that exists ONLY in the US (landed there via TPC into the
# xfer pool), so the redirector has exactly one legal answer.
FNAME2="cross-$$-$RANDOM.txt"
copy2=$(runpy copy node-us-xfer /webdav/$FNAME2 rw "$SRC1/webdav/$FNAME" rw | head -1)
[[ "$copy2" == "202" ]] || fail "TPC COPY to node-us-xfer returned $copy2"
rf2=$(runpy get-follow redirector-reg-eu /redirect/$FNAME2 rw) \
  || fail "GET /redirect/$FNAME2 via redirector-reg-eu failed"
[[ "$rf2" == *"node-us-xfer"* ]] || fail "regional redirect did not resolve the US-only copy to node-us-xfer: $rf2"
[[ "$rf2" == *"$BODY"* ]] || fail "cross-region redirect GET returned wrong bytes: $rf2"
echo "  REDIRECT via redirector-reg-eu finds the US-only TPC copy on node-us-xfer -> OK"

echo "==> 5/5 host port forwarding (published ports from the host)"
if check_host_ports; then
  echo "  IdP + all ${#ALL_SERVICES[@]} services reachable from the host on their published ports"
else
  port_forwarding_hint
  fail "host port forwarding failed: published ports unreachable from the host"
fi

echo
echo "ALL CHECKS PASSED"
