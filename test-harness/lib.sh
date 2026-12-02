#!/usr/bin/env bash
# Shared host-port-check helpers for setup.sh and verify.sh (sourced, not
# executed). Expects $RUNTIME to be set by the caller ('docker', 'podman'
# or 'nerdctl') and topology.sh to be sourced (ALL_SERVICES, SERVICE_PORTS).
#
# The published ports (IdP 20443 + every service port in topology.sh,
# loopback-bound) must accept a TLS handshake from the host against the test
# CA. In-cluster health does not prove this: host-side port forwarding (the
# docker daemon, the podman machine, or Rancher Desktop's VM agent) is a
# separate layer that can be wedged while everything inside the compose
# network works.
#
# Knobs:
#   HARNESS_HOST_PORT_TIMEOUT  probe timeout in seconds (default 90)
#   HARNESS_RD_RESTART=1       opt IN to restarting Rancher Desktop via
#                              rd-recover.sh when the probe fails on an RD
#                              host. The restart kills every workload in
#                              the VM, so it is OFF by default.

probe_host_ports() {
  local timeout="${1:-${HARNESS_HOST_PORT_TIMEOUT:-90}}" fails
  local deadline=$(( $(date +%s) + timeout ))
  # Publish list (name:port) from topology.sh + the IdP's fixed port.
  local pairs=("idp:20443")
  local n
  for n in "${ALL_SERVICES[@]}"; do pairs+=("$n:${SERVICE_PORTS[$n]}"); done
  while :; do
    # A crash of the probe helper (e.g. missing certs/ca-bundle.pem) must NOT
    # read as "all ports good" - fail loudly instead of returning empty.
    if ! fails=$(PAIRS="${pairs[*]}" python3 - <<'PYEOF'
import os, socket, ssl
ctx = ssl.create_default_context(cafile="certs/ca-bundle.pem")
bad = []
for pair in os.environ["PAIRS"].split():
    name, port = pair.rsplit(":", 1)
    try:
        with socket.create_connection(("localhost", int(port)), timeout=3) as s:
            ctx.wrap_socket(s, server_hostname="localhost").close()
    except Exception:
        bad.append(pair)
print(" ".join(bad))
PYEOF
    ); then
      echo "    port probe helper failed (is certs/ca-bundle.pem present? run setup.sh)" >&2
      return 1
    fi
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
        echo "  then re-run. rd-recover.sh can do it for you, but only on"
        echo "  explicit opt-in (HARNESS_RD_RESTART=1): the recovery also takes"
        echo "  down every other workload in the RD VM."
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
# PATH) AND the user explicitly opted into the restart (HARNESS_RD_RESTART=1).
# The recovery kills the RD VM, so it must never happen silently.
can_auto_restart_rd() {
  [[ "$RUNTIME" == "nerdctl" ]] || return 1
  if [[ "${HARNESS_RD_RESTART:-0}" != "1" ]]; then
    echo "    Rancher Desktop restart NOT attempted (it would take down other" >&2
    echo "    workloads in the VM). Opt in: HARNESS_RD_RESTART=1" >&2
    return 1
  fi
  command -v rdctl >/dev/null 2>&1
}

# Probe the published ports; on failure on an opted-in RD host, restart
# Rancher Desktop once (known hostagent fork-loop wedge) and probe again.
check_host_ports() {
  if probe_host_ports; then
    return 0
  fi
  if can_auto_restart_rd; then
    echo "    host forwarding wedged - restarting Rancher Desktop (opted in: HARNESS_RD_RESTART=1)"
    if bash rd-recover.sh restart && probe_host_ports 120; then
      return 0
    fi
  fi
  return 1
}
