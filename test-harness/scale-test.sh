#!/usr/bin/env bash
# N-node scale test for HEPCDN (developer machine or CI):
#
#   1. generate an isolated N-node cluster under ./scale/   (own CA + per-node
#      certs, own per-node config.json with hub-and-ring seed peers, generated
#      docker-compose.yml) — the 4-node harness cluster is untouched
#   2. bring it up            (<runtime> compose -p hepcdn-scale up -d --build)
#   3. wait for readiness     (IdP mints tokens, N/N nodes healthy)
#   4. gossip convergence     (every node must see N/N alive peers)
#   5. cross-cluster data path (PUT node-1 -> TPC COPY node-1->node-N -> GET node-N)
#   6. memory report          (per-node + total vs MEM_BUDGET_MIB; a leak in
#                              the Lua/gossip code fails the run, not just the health check)
#
# The cluster keeps running afterwards; tear it down with:  ./scale-test.sh down
#
# Usage:
#   ./scale-test.sh                       # 20 nodes (default)
#   NODE_COUNT=50 ./scale-test.sh         # any N >= 2
#   MEM_BUDGET_MIB=8192 ./scale-test.sh   # total memory gate (default 4096)
#   MEM_LIMIT_MIB=256 ./scale-test.sh     # per-node hard limit (default 256)
#   CONTAINER_RUNTIME=podman ./scale-test.sh          # podman + podman compose
#   ./scale-test.sh down                  # compose down -v + remove scale/
#
# No host ports are published: every check runs INSIDE the compose network
# through the scale IdP container (same in-cluster path as verify.sh), so the
# scale cluster coexists with the 4-node harness on a dev machine.
#
# Exit 0 = all checks passed, 1 = any failure.
set -uo pipefail
cd "$(dirname "$0")" || exit 1

fail() { echo "FAIL: $*" >&2; exit 1; }
now() { date +%s; }

RUNTIME="${CONTAINER_RUNTIME:-docker}"
case "$RUNTIME" in
  docker|podman|nerdctl) ;;
  *) fail "CONTAINER_RUNTIME must be 'docker', 'podman' or 'nerdctl' (got '$RUNTIME')" ;;
esac

PROJECT=hepcdn-scale
SDIR=scale                                    # all generated state lives here
NODE_COUNT="${NODE_COUNT:-20}"
READY_TIMEOUT="${READY_TIMEOUT:-300}"
CONVERGE_TIMEOUT="${CONVERGE_TIMEOUT:-300}"
MEM_BUDGET_MIB="${MEM_BUDGET_MIB:-4096}"      # total gate for all node containers
MEM_LIMIT_MIB="${MEM_LIMIT_MIB:-256}"         # per-node hard cap (guard, not measurement)

# --- teardown mode ------------------------------------------------------------
if [[ "${1:-}" == "down" ]]; then
  if [[ -f "$SDIR/docker-compose.yml" ]]; then
    ( cd "$SDIR" && $RUNTIME compose -p "$PROJECT" down -v --remove-orphans )
  fi
  rm -rf "$SDIR"
  echo "scale cluster removed"
  exit 0
fi

# --- 0. prerequisites -----------------------------------------------------------
for c in "$RUNTIME" openssl python3; do
  command -v "$c" >/dev/null || fail "required command not found: $c"
done
$RUNTIME compose version >/dev/null 2>&1 || fail "$RUNTIME compose not found"
[[ "$NODE_COUNT" =~ ^[0-9]+$ ]] && (( NODE_COUNT >= 2 )) \
  || fail "NODE_COUNT must be an integer >= 2 (got '$NODE_COUNT')"
(( NODE_COUNT <= 200 )) || fail "NODE_COUNT too large (max 200)"
[[ -d ../nginx && -f ../nginx/nginx.dockerfile ]] || fail "run from the repo's test-harness/ (need ../nginx)"

# A stale scale cluster must not silently mix with a new generation of certs.
if [[ -f "$SDIR/docker-compose.yml" ]]; then
  echo "==> existing scale cluster found - tearing it down first"
  ./scale-test.sh down || true
fi
mkdir -p "$SDIR"

# --- 1. certificates (own CA; independent of the 4-node harness) -----------------
echo "==> generating CA + certs for idp and node-1..node-$NODE_COUNT"
cd "$SDIR" || exit 1
mkdir -p certs/ca-bundle-dir run/tok config
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
  -subj "/CN=HEPCDN Scale Test CA" \
  -addext "basicConstraints=critical,CA:true" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -keyout certs/ca.key -out certs/ca.pem 2>/dev/null || fail "CA generation failed"
for n in idp $(seq 1 "$NODE_COUNT" | sed 's/^/node-/'); do
  mkdir -p "certs/$n"
  openssl req -newkey rsa:2048 -nodes -keyout "certs/$n/key.pem" \
    -subj "/CN=$n" -out "certs/$n/csr.pem" 2>/dev/null || fail "key generation failed for $n"
  printf "subjectAltName=DNS:%s,DNS:localhost\n" "$n" > "certs/$n/san.cnf"
  openssl x509 -req -in "certs/$n/csr.pem" -CA certs/ca.pem -CAkey certs/ca.key \
    -CAcreateserial -days 825 -sha256 -extfile "certs/$n/san.cnf" \
    -out "certs/$n/cert.pem" 2>/dev/null || fail "cert signing failed for $n"
  rm -f "certs/$n/csr.pem" "certs/$n/san.cnf"
done
cp certs/ca.pem certs/ca-bundle.pem
cp certs/ca.pem certs/ca-bundle-dir/
openssl rehash certs/ca-bundle-dir >/dev/null
cd ..

# --- 2. per-node configs + generated compose file ---------------------------------
echo "==> writing per-node configs and $SDIR/docker-compose.yml"
PUBKEY_FILE=$(mktemp)
openssl pkey -in "$SDIR/certs/idp/key.pem" -pubout -out "$PUBKEY_FILE"

# BASE_TAG fallback: parse the ARG default from nginx/nginx.dockerfile so the
# generated file always matches this checkout (CI may still export BASE_TAG to
# override, same convention as docker-compose.yml).
BASE_DEFAULT=$(sed -n 's/^ARG BASE_TAG="\([^"]*\)".*/\1/p' ../nginx/nginx.dockerfile | head -1)
[[ -n "$BASE_DEFAULT" ]] || fail "could not parse BASE_TAG default from ../nginx/nginx.dockerfile"

cd "$SDIR" || exit 1   # configs and docker-compose.yml are written relative to this dir
NODE_COUNT="$NODE_COUNT" BASE_DEFAULT="$BASE_DEFAULT" PUBKEY_FILE="$PUBKEY_FILE" \
MEM_LIMIT_MIB="$MEM_LIMIT_MIB" WORKER_OVERRIDE="$([[ -n "${WORKER_PROCESSES:-}" ]] && echo 1)" \
python3 - <<'EOF'
import json, os, random

n = int(os.environ["NODE_COUNT"])
base_default = os.environ["BASE_DEFAULT"]
mem_limit = int(os.environ["MEM_LIMIT_MIB"])
worker_override = os.environ.get("WORKER_OVERRIDE") == "1"
pubkey = open(os.environ["PUBKEY_FILE"]).read()
names = [f"node-{i}" for i in range(1, n + 1)]

# Seed topology: ring (i-1, i+1) + hub (node-1) for every node. Connected for
# any N >= 2, O(1) seeds per node (gossip is epidemic; seeding every pair is
# not what a real bootstrapped cluster does, so the test does not fake it).
for i, name in enumerate(names):
    idx = i + 1
    seed_idx = {(idx % n) + 1, ((idx - 2) % n) + 1, 1} - {idx}
    seeds = ",".join(f"https://{names[j - 1]}:8080/" for j in sorted(seed_idx))
    config = {
        "seed_peers": seeds,
        "openidc_iss": "https://idp:8443/",
        "openidc_pubkey": pubkey,
        "openidc_client_id": "hepcdn",
        "openidc_client_secret": "hepcdn-secret",
        "public_client_id": "hepcdn-public",
        "gossip_delay": 5,
        "gossip_fraction": 0.5,
        "health_check_id": (random.randint(0, 2**31 - 1)) + idx,
    }
    with open(f"config/{name}.json", "w") as f:
        json.dump(config, f, indent=2)

# --- compose file (plain YAML, built by hand so anchors read like the
# --- handwritten docker-compose.yml a developer would write)
node_env = ("  PORT: \"8080\"\n"
            "  USE_SSL: \"true\"\n"
            "  SSL_HOST_CERT: /etc/grid-security/hostcert.pem\n"
            "  SSL_HOST_KEY: /etc/grid-security/hostkey.pem\n"
            "  SSL_CERT_DIR: /etc/grid-security/certificates\n")
lines = [
    "# GENERATED by scale-test.sh - do not edit, do not commit.",
    "# N-node HEPCDN cluster with hub+ring gossip seeds; all validation runs",
    "# in-cluster (no host ports). Teardown: ../scale-test.sh down",
    "name: hepcdn-scale",
    "",
    "x-node-env: &node-env\n" + node_env,
    "x-node: &node",
    "  image: hepcdn-test-nginx-webdav",
    "  build:",
    "    context: ../../nginx",
    "    dockerfile: nginx.dockerfile",
    "    args:",
    f"      BASE_TAG: ${{BASE_TAG:-{base_default}}}",
    "  depends_on:",
    "    - idp",
    "  restart: unless-stopped",
    "  environment: *node-env",
    f"  mem_limit: {mem_limit}m",
    "",
    "services:",
    "  idp:",
    "    image: hepcdn-test-idp",
    "    build:",
    "      context: ../mock-idp",
    "    container_name: hepcdn-scale-idp",
    "    environment:",
    "      ISSUER: https://idp:8443/",
    "      CLIENTS: hepcdn:hepcdn-secret",
    "    volumes:",
    "      - ./certs/idp:/certs:ro",
    "      - ./certs/ca-bundle.pem:/ca-bundle.pem:ro",
    "      - ../hepcdn_http.py:/hepcdn_http.py:ro",
    "      - ./run/tok:/tok",
    "    restart: unless-stopped",
]
for name in names:
    lines += [
        f"  {name}:",
        "    <<: *node",
        f"    container_name: hepcdn-scale-{name}",
        "    environment:",
        "      <<: *node-env",
        f"      SERVER_NAME: {name}",
        f"      SERVER_ADDRESS: https://{name}:8080/",
        "    volumes:",
        f"      - ./config/{name}.json:/etc/nginx/lua/config.json:ro",
    ]
    if worker_override:
        lines.append("      - ./default.main:/etc/nginx/conf.d/default.main:ro")
    lines += [
        f"      - ./certs/{name}/cert.pem:/etc/grid-security/hostcert.pem:ro",
        f"      - ./certs/{name}/key.pem:/etc/grid-security/hostkey.pem:ro",
        "      - ./certs/ca-bundle.pem:/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem:ro",
        "      - ./certs/ca-bundle-dir:/etc/grid-security/certificates:ro",
        f"      - {name}-storage:/var/www/webdav",
    ]
lines += ["", "volumes:"] + [f"  {name}-storage:" for name in names]
with open("docker-compose.yml", "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"    {n} nodes, hub+ring seeds, compose written")
EOF
cd ..
rm -f "$PUBKEY_FILE"
[[ -f "$SDIR/docker-compose.yml" ]] || fail "compose file was not generated"

# --- 3. build images, then bring the cluster up --------------------------------
# Images are built directly (not via `compose up --build`): thin-node builds
# take seconds once the base exists, and this sidesteps compose's bake path,
# which on compose/buildkit versions with entitlement gating fails when the
# build context sits inside a git repo (fs.read of the repo root is denied).
# Base resolution mirrors ci.yml/cd.yml: use CI's exported BASE_TAG when
# present, else the ARG default of nginx.dockerfile; pull the published base,
# fall back to compiling it locally (only slow for base-changing PRs).
BASE_RESOLVED="${BASE_TAG:-$BASE_DEFAULT}"
BASE_IMAGE="ghcr.io/hepcdn/nginx-webdav-base:${BASE_RESOLVED}"
if ! $RUNTIME image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
  echo "==> base image $BASE_IMAGE not local, pulling"
  if ! $RUNTIME pull "$BASE_IMAGE" >/dev/null 2>&1; then
    echo "==> base not published, building it from openresty-base.dockerfile (slow: compiles OpenResty)"
    $RUNTIME build -f ../nginx/openresty-base.dockerfile -t "$BASE_IMAGE" ../nginx \
      || fail "base image build failed"
  fi
fi
echo "==> building node image (hepcdn-test-nginx-webdav on $BASE_IMAGE)"
$RUNTIME build --build-arg "BASE_TAG=$BASE_RESOLVED" \
  -f ../nginx/nginx.dockerfile -t hepcdn-test-nginx-webdav ../nginx \
  || fail "node image build failed"
$RUNTIME build -t hepcdn-test-idp -f mock-idp/Dockerfile mock-idp \
  || fail "IdP image build failed"

# Optional worker-count override: nginx.conf includes conf.d/* into the MAIN
# context, and nginx/conf.d/default.main is where the image sets
# `worker_processes auto`. Mount a patched copy (only that line changes) to
# pin the worker count - isolates gossip races that need several workers
# handling concurrent inbound POSTs; unset = image default (auto).
if [[ -n "${WORKER_PROCESSES:-}" ]]; then
  echo "==> overriding worker_processes to $WORKER_PROCESSES"
  sed -E "s/^worker_processes .+/worker_processes ${WORKER_PROCESSES};/" \
    ../nginx/conf.d/default.main > "$SDIR/default.main" \
    || fail "could not patch nginx/conf.d/default.main"
  grep -q "^worker_processes ${WORKER_PROCESSES};" "$SDIR/default.main" \
    || fail "default.main patch did not set worker_processes"
fi

echo "==> $RUNTIME compose up -d ($NODE_COUNT nodes)"
( cd "$SDIR" && $RUNTIME compose -p "$PROJECT" up -d ) || {
  ( cd "$SDIR" && $RUNTIME compose -p "$PROJECT" logs --tail=40 ) || true
  fail "compose up failed"
}

# --- 4. in-cluster HTTP helpers -------------------------------------------------------
# Same pattern as verify.sh/tpc-copy-test.sh: exec the CLI inside the scale IdP
# container; tokens live in files under scale/run/tok, never in argv.
NAMES=$(seq 1 "$NODE_COUNT" | sed 's/^/node-/' | paste -sd,)
runpy1() {
  local errf rc
  errf=$(mktemp)
  $RUNTIME exec hepcdn-scale-idp env IN_CLUSTER=1 HEPCDN_NODE_NAMES="$NAMES" \
    python3 /hepcdn_http.py "$@" 2>"$errf"
  rc=$?
  cat "$errf" >&2
  rm -f "$errf"
  return $rc
}
runpy() {
  local out rc=1
  for _ in 1 2 3; do
    out=$(runpy1 "$@") && { printf '%s\n' "$out"; return 0; }
    sleep 1
  done
  printf '%s\n' "$out"
  return $rc
}

echo "==> waiting for the IdP (timeout ${READY_TIMEOUT}s)"
deadline=$(( $(now) + READY_TIMEOUT ))
while :; do
  runpy1 mint hepcdn "storage.read:/ hepcdn.access" >/dev/null 2>&1 && break
  if (( $(now) >= deadline )); then
    ( cd "$SDIR" && $RUNTIME compose -p "$PROJECT" logs idp --tail=50 ) || true
    fail "scale IdP not ready within ${READY_TIMEOUT}s"
  fi
  sleep 2
done
runpy1 mint rw "openid offline_access storage.read:/ storage.create:/" >/dev/null \
  || fail "could not mint rw token"
echo "  IdP ready (hepcdn.access + rw tokens minted)"

echo "==> waiting for $NODE_COUNT/$NODE_COUNT nodes healthy (timeout ${READY_TIMEOUT}s)"
deadline=$(( $(now) + READY_TIMEOUT ))
while :; do
  ok=0
  for i in $(seq 1 "$NODE_COUNT"); do
    runpy1 health "$i" >/dev/null 2>&1 && ok=$((ok+1))
  done
  [[ $ok -eq "$NODE_COUNT" ]] && break
  if (( $(now) >= deadline )); then
    ( cd "$SDIR" && $RUNTIME compose -p "$PROJECT" logs --tail=40 ) || true
    fail "only $ok/$NODE_COUNT nodes healthy after ${READY_TIMEOUT}s"
  fi
  echo "    $ok/$NODE_COUNT healthy..."
  sleep 5
done
echo "  all $NODE_COUNT nodes healthy"

# --- 5. gossip convergence --------------------------------------------------------------
echo "==> gossip convergence: every node must see $NODE_COUNT/$NODE_COUNT alive (timeout ${CONVERGE_TIMEOUT}s)"
deadline=$(( $(now) + CONVERGE_TIMEOUT ))
attempt=0
while :; do
  attempt=$((attempt+1))
  ok=0
  for i in $(seq 1 "$NODE_COUNT"); do
    n=$(runpy1 gossip-count "$i" hepcdn 2>/dev/null | tail -1 || echo 0)
    [[ "$n" == "$NODE_COUNT" ]] && ok=$((ok+1))
  done
  echo "    attempt $attempt: $ok/$NODE_COUNT nodes have the full peer view"
  [[ $ok -eq "$NODE_COUNT" ]] && break
  if (( $(now) >= deadline )); then
    echo "  peer view reported by node-1:"
    runpy gossip-view 1 hepcdn | head -40
    fail "gossip did not converge to $NODE_COUNT/$NODE_COUNT within ${CONVERGE_TIMEOUT}s"
  fi
  sleep 5
done
echo "  converged: $NODE_COUNT/$NODE_COUNT peers on every node"

# --- 6. cross-cluster data path -----------------------------------------------------------
FNAME="scale-hello-$$-$RANDOM.txt"
BODY="Hello from a $NODE_COUNT-node HEPCDN cluster!"
put=$(runpy put 1 "/webdav/$FNAME" rw "$BODY" | head -1)
[[ "$put" == "201" ]] || fail "PUT to node-1 returned $put"
echo "  PUT  node-1 /webdav/$FNAME -> 201 created"

copy=$(runpy copy "$NODE_COUNT" "/webdav/$FNAME" rw "https://node-1:8080/webdav/$FNAME" rw | head -1)
[[ "$copy" == "202" ]] || fail "TPC COPY node-1 -> node-$NODE_COUNT returned $copy"
echo "  COPY node-1 -> node-$NODE_COUNT (TPC) -> 202 accepted"

# TPC is accepted-then-transferred: poll the destination until the bytes land.
deadline=$(( $(now) + 60 ))
got=""
while :; do
  got=$(runpy1 get "$NODE_COUNT" "/webdav/$FNAME" rw 2>/dev/null) && [[ "$got" == "$BODY" ]] && break
  if (( $(now) >= deadline )); then
    fail "GET from node-$NODE_COUNT did not return the copied bytes (last: '$got')"
  fi
  sleep 2
done
echo "  GET  node-$NODE_COUNT /webdav/$FNAME -> bytes verified"

# --- 7. memory report -------------------------------------------------------------------
echo "==> memory report (node containers)"
mapfile -t CNAMES < <(seq 1 "$NODE_COUNT" | sed 's/^/hepcdn-scale-node-/')
stats=$($RUNTIME stats --no-stream --format '{{.Name}} {{.MemUsage}}' "${CNAMES[@]}" 2>/dev/null)
[[ -n "$stats" ]] || fail "could not collect container stats"
nstats=$(printf '%s\n' "$stats" | wc -l)
[[ "$nstats" -eq "$NODE_COUNT" ]] \
  || fail "expected stats for $NODE_COUNT node containers, got $nstats (some containers gone?)"
total=$(printf '%s\n' "$stats" | awk '
  { split($2, u, "/"); v=u[1]; gsub(/[A-Za-z]/,"",v)
    if ($2 ~ /GiB/) v*=1024; s+=v }
  END { printf "%d", s+0.5 }')
printf '%s\n' "$stats" | sed 's/^/    /'
avg=$(( total / NODE_COUNT ))
echo "  total ${total} MiB across $NODE_COUNT nodes (avg ${avg} MiB/node), budget ${MEM_BUDGET_MIB} MiB"
(( total <= MEM_BUDGET_MIB )) \
  || fail "total node memory ${total} MiB exceeds MEM_BUDGET_MIB=${MEM_BUDGET_MIB} (per-node limit was ${MEM_LIMIT_MIB}m)"

echo
echo "SCALE TEST PASSED: $NODE_COUNT/$NODE_COUNT nodes formed, converged, served a TPC copy; ${total} MiB total"
echo "tear down with:    CONTAINER_RUNTIME=$RUNTIME ./scale-test.sh down"
