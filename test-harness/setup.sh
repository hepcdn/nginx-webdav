#!/usr/bin/env bash
# One-shot setup for the HEPCDN test cluster (this file lives in
# test-harness/; servers are built from the repo's nginx/ by compose):
#   1. generate the test CA + self-signed certs (idp + all services in
#      topology.sh: 2 sites x (2 leaves + access + xfer) + 2 site + 2
#      regional redirectors)
#   2. write per-service config.json (data plane: full-mesh gossip seeds;
#      redirectors: empty seeds + static redirect_peers upstreams)
#   3. start the stack: <runtime> compose up -d --build
#   4. warn if the published host ports are not reachable (the hard check
#      lives in verify.sh)
#
# Usage: ./setup.sh [--force]   (--force regenerates certs)
#
# Runtime: docker by default. Set CONTAINER_RUNTIME=podman to run podman
# (and "podman compose"), or CONTAINER_RUNTIME=nerdctl to run nerdctl
# (and "nerdctl compose") against containerd — e.g. nerdctl hosted in
# Rancher Desktop (RD's nerdctl wrapper is in ~/.rd/bin).
set -euo pipefail
cd "$(dirname "$0")"

FORCE="${1:-}"

# Container runtime: docker by default; CONTAINER_RUNTIME=podman|nerdctl
# switches every compose call below to its equivalent. One runtime per
# cluster (fixed container names): tear it down before switching.
RUNTIME="${CONTAINER_RUNTIME:-docker}"
case "$RUNTIME" in
  docker|podman|nerdctl) ;;
  *) echo "FAIL: CONTAINER_RUNTIME must be 'docker', 'podman' or 'nerdctl' (got '$RUNTIME')" >&2; exit 1 ;;
esac
command -v "$RUNTIME" >/dev/null || { echo "FAIL: $RUNTIME not found in PATH" >&2; exit 1; }
if [[ "$RUNTIME" == "nerdctl" ]]; then
  # nerdctl talks to containerd directly (there is no dockerd): confirm
  # the containerd side is up before spending minutes on a build.
  # `nerdctl ps` always queries the daemon, so it fails cleanly for
  # every broken case: Rancher Desktop's wrapper exits 1 with a message
  # when the VM is down, and plain nerdctl exits 1 when containerd is.
  # On Rancher Desktop that also means its nerdctl (~/.rd/bin) is in
  # PATH.
  if ! nerdctl ps >/dev/null 2>&1; then
    { echo "FAIL: nerdctl cannot reach a containerd daemon."
      echo "  Rancher Desktop: start it (Settings > Container engine:"
      echo "  'containerd'), and make sure ~/.rd/bin is in your PATH."
      echo "  Otherwise: point nerdctl at a running containerd"
      echo "  (NERDCTL_HOST / NERDCTL_NAMESPACE; 'default' is the"
      echo "  nerdctl and Rancher Desktop default namespace)."
    } >&2
    exit 1
  fi
  echo "==> nerdctl: containerd reachable"
fi

source "$(dirname "$0")/topology.sh"   # cluster shape (single source of truth)
source "$(dirname "$0")/lib.sh"        # shared host-port check helpers (also used by verify.sh)

# --- 1. certificates ----------------------------------------------------------
regen_certs=false
if [[ -f certs/ca.pem && "$FORCE" != "--force" ]]; then
  echo "==> certs/ already present (pass --force to regenerate)"
else
  echo "==> Generating test CA and self-signed certs"
  regen_certs=true
  rm -rf certs
  mkdir -p certs/idp certs/ca-bundle-dir
  for n in "${ALL_SERVICES[@]}"; do mkdir -p "certs/$n"; done

  # CA extensions: modern OpenSSL (e.g. Python 3.13's ssl) rejects CAs without
  # keyUsage keyCertSign, so make this a properly-formed X.509v3 CA.
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
    -subj "/CN=HEPCDN Test CA" \
    -addext "basicConstraints=critical,CA:true" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -keyout certs/ca.key -out certs/ca.pem 2>/dev/null

  for n in idp "${ALL_SERVICES[@]}"; do
    openssl req -newkey rsa:2048 -nodes -keyout "certs/$n/key.pem" \
      -subj "/CN=$n" -out "certs/$n/csr.pem" 2>/dev/null
    printf "subjectAltName=DNS:%s,DNS:localhost\n" "$n" > "certs/$n/san.cnf"
    openssl x509 -req -in "certs/$n/csr.pem" -CA certs/ca.pem -CAkey certs/ca.key \
      -CAcreateserial -days 825 -sha256 \
      -extfile "certs/$n/san.cnf" -out "certs/$n/cert.pem" 2>/dev/null
    rm -f "certs/$n/csr.pem" "certs/$n/san.cnf"
  done

  cp certs/ca.pem certs/ca-bundle.pem
  cp certs/ca.pem certs/ca-bundle-dir/
  openssl rehash certs/ca-bundle-dir >/dev/null
fi

# --- 2. per-service config ----------------------------------------------------
PUBKEY_FILE=$(mktemp)
openssl pkey -in certs/idp/key.pem -pubout -out "$PUBKEY_FILE"

mkdir -p config
addr() { printf 'https://%s:8080/' "$1"; }   # cluster-internal base URL

# Data plane: full-mesh gossip seeds (the other 7 servers). Leaves answer
# /redirect from the gossip peer set (unset redirect_peers), exactly as the
# 4-node harness did.
for name in "${DATA_PLANE[@]}"; do
  seeds=""
  for other in "${DATA_PLANE[@]}"; do
    if [[ "$other" != "$name" ]]; then seeds+="$(addr "$other"),"; fi
  done
  seeds="${seeds%,}"
  HCID=$(( (RANDOM << 15) ^ RANDOM ))
  python3 - "$name" "$seeds" "$HCID" "$PUBKEY_FILE" <<'EOF'
import json, sys

name, seeds, hcid, pubfile = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
config = {
    "seed_peers": seeds,
    "openidc_iss": "https://idp:8443/",
    "openidc_pubkey": open(pubfile).read(),
    "openidc_client_id": "hepcdn",
    "openidc_client_secret": "hepcdn-secret",
    "public_client_id": "hepcdn-public",
    "gossip_delay": 5,
    "gossip_fraction": 0.5,
    "health_check_id": hcid,
}
with open(f"config/{name}.json", "w") as f:
    json.dump(config, f, indent=2)
print(f"    config/{name}.json (health_check_id={hcid})")
EOF
done

# Redirectors: control plane only. No gossip seeds (they must never join the
# data-plane peer lists); their /redirect upstream set is static, and each
# entry carries the endpoint to probe (`redirect_peers` in config.lua):
#   site redirector      -> its site's 4 servers at /webdav/
#   regional redirector  -> the region's 2 site redirectors at /redirect/
gen_redirector_config() {
  local name="$1" endpoint="$2"; shift 2
  local upstreams=""
  for u in "$@"; do upstreams+="$(addr "$u")${endpoint}/,"; done   # addr ends with /
  upstreams="${upstreams%,}"
  local hcid=$(( (RANDOM << 15) ^ RANDOM ))
  python3 - "$name" "$upstreams" "$hcid" "$PUBKEY_FILE" <<'EOF'
import json, sys

name, upstreams, hcid, pubfile = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
config = {
    # no seed_peers: a redirector is not part of the data plane
    "seed_peers": "",
    "redirect_peers": upstreams,
    "openidc_iss": "https://idp:8443/",
    "openidc_pubkey": open(pubfile).read(),
    "openidc_client_id": "hepcdn",
    "openidc_client_secret": "hepcdn-secret",
    "public_client_id": "hepcdn-public",
    "health_check_id": hcid,
}
with open(f"config/{name}.json", "w") as f:
    json.dump(config, f, indent=2)
print(f"    config/{name}.json (health_check_id={hcid}, redirect_peers={upstreams})")
EOF
}
gen_redirector_config redirector-site-eu webdav  node-eu-leaf-1 node-eu-leaf-2 node-eu-access node-eu-xfer
gen_redirector_config redirector-site-us webdav  node-us-leaf-1 node-us-leaf-2 node-us-access node-us-xfer
gen_redirector_config redirector-reg-eu  redirect redirector-site-eu redirector-site-us
gen_redirector_config redirector-reg-us  redirect redirector-site-eu redirector-site-us
rm -f "$PUBKEY_FILE"

# --- 3. bring the stack up -------------------------------------------------------
# Create the token dir in user space before the first compose up: otherwise
# the container runtime creates the missing bind source (./run/tok) as root
# and the user cannot remove it later (teardown.sh).
mkdir -p run/tok
if $regen_certs; then
  # new CA means every container must reload certs/trust: full restart
  # (without -v, so storage volumes survive)
  $RUNTIME compose down
fi
echo "==> $RUNTIME compose up -d --build"
$RUNTIME compose up -d --build
echo
$RUNTIME compose ps

# WARN only: host port publishing has multi-minute ECONNREFUSED windows on
# some runtimes (see README), so a runner networking hiccup must not turn
# setup red here - the hard check lives in verify.sh.
if check_host_ports; then
  echo "  all published ports reachable from the host"
else
  echo "WARN: host port forwarding not available (published ports unreachable from the host)." >&2
  echo "      In-cluster traffic is unaffected; verify.sh treats this as fatal." >&2
  port_forwarding_hint
fi
