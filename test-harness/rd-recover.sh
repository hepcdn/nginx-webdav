#!/usr/bin/env bash
# Restart Rancher Desktop to recover host->VM port forwarding.
#
# Why this exists: with nerdctl hosted in Rancher Desktop, the host-side
# forwarding of published ports is maintained by lima's hostagent. On some
# macOS versions the hostagent's forwarding coprocesses fall into a
# fork/atfork-handler infinite loop (pinned at 100% CPU); published ports
# then stop being reachable from the host while everything inside the
# compose network keeps working. Stale hostagent processes can even
# survive an app quit (reparented to launchd) and keep the old VM
# half-alive, so a recovery must kill them explicitly. A full app restart
# plus orphan cleanup restores forwarding (verified).
#
# Usage: rd-recover.sh restart
#   1. bounded `rdctl shutdown` (the client hangs forever while the
#      hostagent is wedged, so it is abandoned after 45s)
#   2. quit the RD app (osascript; SIGKILL the app binary if it lingers)
#   3. kill orphaned limactl processes (hostagents/coprocesses)
#   4. relaunch the app and wait for the VM + containerd (`nerdctl ps`)
# Containers with a restart policy come back on their own.
# Exit 0 when containerd is reachable again; 1 on timeout/failure.
set -uo pipefail
cd "$(dirname "$0")" || exit 1

RD_APP_BIN='Rancher Desktop.app/Contents/MacOS/Rancher Desktop'
RD_LIMACTL='Rancher Desktop.app/Contents/Resources/resources/darwin/lima/bin/limactl'
step() { echo "    rd-recover: $*"; }

if [[ "${1:-}" != "restart" ]]; then
  echo "usage: rd-recover.sh restart" >&2
  exit 2
fi
command -v rdctl >/dev/null 2>&1 || { step "rdctl not in PATH; cannot restart Rancher Desktop from here"; exit 1; }
command -v open >/dev/null 2>&1 || { step "this script expects macOS (open)"; exit 1; }

# 1. soft shutdown (bounded: the client waits forever on a wedged agent)
step "rdctl shutdown (bounded 45s)"
rdctl shutdown >/dev/null 2>&1 &
SPID=$!
for _ in $(seq 1 9); do
  kill -0 "$SPID" 2>/dev/null || break
  sleep 5
done
if kill -0 "$SPID" 2>/dev/null; then
  step "rdctl shutdown still waiting at 45s (wedged) - abandoning it"
  kill "$SPID" 2>/dev/null
  wait "$SPID" 2>/dev/null
fi

# 2. quit the app, escalate to SIGKILL if it lingers
step "quitting Rancher Desktop"
osascript -e 'quit app "Rancher Desktop"' >/dev/null 2>&1 || true
for _ in $(seq 1 10); do
  pgrep -f "$RD_APP_BIN" >/dev/null || break
  sleep 3
done
if pgrep -f "$RD_APP_BIN" >/dev/null; then
  step "app still up after 30s - sending SIGKILL"
  pkill -9 -f "$RD_APP_BIN" 2>/dev/null
fi

# 3. orphaned limactl processes survive the app quit; they keep the old
#    VM half-alive and poison the next start
step "killing orphaned limactl processes"
pkill -9 -f "$RD_LIMACTL" 2>/dev/null
sleep 2
if pgrep -f "$RD_LIMACTL" >/dev/null; then
  step "WARN: limactl processes still present - the relaunch may be confused"
fi

# 4. relaunch and wait for the VM + containerd
step "relaunching Rancher Desktop"
open -a "Rancher Desktop"
deadline=$(( $(date +%s) + 180 ))
while :; do
  if nerdctl ps >/dev/null 2>&1; then
    step "containerd reachable - recovery complete"
    exit 0
  fi
  if (( $(date +%s) >= deadline )); then
    step "FAIL: containerd not reachable 180s after relaunch"
    exit 1
  fi
  sleep 5
done
