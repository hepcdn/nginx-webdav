#!/usr/bin/env bash
# One-shot setup for the HEPCDN test cluster (this file lives in
# test-harness/; nodes are built from the repo's nginx/ by compose):
#   1. generate the test CA + self-signed certs (idp, node-eu-1..node-us-2)
#   2. write per-node config.json (seed peers, issuer, IdP pubkey, client creds)
#   3. start the stack: <runtime> compose up -d --build
#   4. verify the published ports (20443, 20081-20084) are reachable
#      from the host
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

# --- host port forwarding check ------------------------------------------------
# The published ports (20443 IdP, 20081-20084 nodes) must accept a TLS
# handshake from the host against the test CA. In-cluster health does not
# prove this: host-side port forwarding (the docker daemon, the podman
# machine, or Rancher Desktop's VM agent) is a separate layer that can be
# wedged while everything inside the compose network works. Returns 0 once
# all five ports respond, 1 if any is still down after <timeout> seconds.
probe_host_ports() {
  local timeout="${1:-90}" fails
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
        echo "  then re-run ./setup.sh or ./verify.sh (or let rd-recover.sh do"
        echo "  it: unset HARNESS_NO_RD_RESTART)."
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
  if probe_host_ports 90; then
    echo "  all five published ports reachable from the host"
    return 0
  fi
  if can_auto_restart_rd; then
    echo "    host forwarding wedged - restarting Rancher Desktop"
    echo "    (known RD hostagent bug; escape: HARNESS_NO_RD_RESTART=1)"
    if bash rd-recover.sh restart && probe_host_ports 120; then
      echo "  all five published ports reachable from the host (after RD restart)"
      return 0
    fi
  fi
  echo "FAIL: host port forwarding not available (published ports unreachable from the host)" >&2
  port_forwarding_hint
  return 1
}

# --- 1. certificates ----------------------------------------------------------
regen_certs=false
if [[ -f certs/ca.pem && "$FORCE" != "--force" ]]; then
  echo "==> certs/ already present (pass --force to regenerate)"
else
  echo "==> Generating test CA and self-signed certs"
  regen_certs=true
  rm -rf certs
  mkdir -p certs/idp certs/node-eu-1 certs/node-eu-2 certs/node-us-1 certs/node-us-2 certs/ca-bundle-dir

  # CA extensions: modern OpenSSL (e.g. Python 3.13's ssl) rejects CAs without
  # keyUsage keyCertSign, so make this a properly-formed X.509v3 CA.
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
    -subj "/CN=HEPCDN Test CA" \
    -addext "basicConstraints=critical,CA:true" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -keyout certs/ca.key -out certs/ca.pem 2>/dev/null

  for n in idp node-eu-1 node-eu-2 node-us-1 node-us-2; do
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

# --- 2. per-node config ---------------------------------------------------------
PUBKEY_FILE=$(mktemp)
openssl pkey -in certs/idp/key.pem -pubout -out "$PUBKEY_FILE"

mkdir -p config
# CLI node index (1..4) -> cluster name; matches docker-compose.yml service names.
declare -a NODES=(_ node-eu-1 node-eu-2 node-us-1 node-us-2)
for i in 1 2 3 4; do
  seeds=""
  for j in 1 2 3 4; do
    if [[ $i -ne $j ]]; then seeds+="https://${NODES[$j]}:8080/,"; fi
  done
  seeds="${seeds%,}"
  HCID=$(( (RANDOM << 15) ^ RANDOM ))
  python3 - "${NODES[$i]}" "$seeds" "$HCID" "$PUBKEY_FILE" <<'EOF'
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

echo "==> checking host port forwarding (idp 20443, node-eu-1..node-us-2 20081-20084)"
check_host_ports || exit 1
