#!/usr/bin/env bash
# Tear down the HEPCDN test cluster and all generated state:
#   1. compose down -v        (containers, network, node storage volumes)
#   2. remove the test images (hepcdn-test-nginx-webdav, hepcdn-test-idp —
#                              the tags docker-compose.yml builds/pins)
#   3. remove generated files (certs/ incl. the test CA key, config/, run/
#                              incl. minted tokens)
#
# Idempotent: safe to run when the stack is not up or state was already
# removed. After running, ./setup.sh regenerates everything from scratch.
#
# Usage: ./teardown.sh              (full teardown, incl. images)
#        ./teardown.sh --keep-images   (skip image removal; the rebuild
#                                       compiles OpenResty, ~2 min)
#
# Runtime: docker by default. Set CONTAINER_RUNTIME=podman or =nerdctl to
# tear down a cluster that that runtime started (it must match the runtime
# that started the stack — fixed container names, no shared
# containers/volumes; see README).
set -euo pipefail
cd "$(dirname "$0")"

KEEP_IMAGES="${1:-}"
case "$KEEP_IMAGES" in
  ""|--keep-images) ;;
  *) echo "FAIL: unknown argument: $KEEP_IMAGES (usage: ./teardown.sh [--keep-images])" >&2; exit 1 ;;
esac

RUNTIME="${CONTAINER_RUNTIME:-docker}"
case "$RUNTIME" in
  docker|podman|nerdctl) ;;
  *) echo "FAIL: CONTAINER_RUNTIME must be 'docker', 'podman' or 'nerdctl' (got '$RUNTIME')" >&2; exit 1 ;;
esac
command -v "$RUNTIME" >/dev/null || { echo "FAIL: $RUNTIME not found in PATH" >&2; exit 1; }

echo "==> $RUNTIME compose down -v --remove-orphans"
$RUNTIME compose down -v --remove-orphans

if [[ "$KEEP_IMAGES" == "--keep-images" ]]; then
  echo "==> keeping images (--keep-images)"
else
  for img in hepcdn-test-nginx-webdav hepcdn-test-idp; do
    if $RUNTIME image inspect "$img" >/dev/null 2>&1; then
      echo "==> removing image $img"
      $RUNTIME rmi "$img"
    else
      echo "    image $img not present"
    fi
  done
fi

for d in certs config run; do
  if [[ -e "$d" ]]; then
    echo "==> removing $d/"
    if ! rm -rf "$d"; then
      echo "FAIL: could not fully remove $d/. If it contains root-owned" >&2
      echo "      files (run/tok created by the container runtime as root on" >&2
      echo "      a pre-fix checkout), remove them with: sudo rm -rf $d" >&2
      exit 1
    fi
  else
    echo "    $d/ not present"
  fi
done

# Sanity: nothing from this stack may be left running under this runtime.
# (If it was started by the OTHER runtime, it is invisible here and this
# check passes while the other runtime's containers keep running.)
leftover=$($RUNTIME ps --format '{{.Names}}' 2>/dev/null | grep -E '^(hepcdn-idp|hepcdn-node-(eu|us)-[12])$' || true)
if [[ -n "$leftover" ]]; then
  echo "FAIL: containers still running under $RUNTIME (started by another runtime?)" >&2
  printf '%s\n' "$leftover" >&2
  exit 1
fi

if [[ "$KEEP_IMAGES" == "--keep-images" ]]; then
  echo
  echo "TEARDOWN COMPLETE ($RUNTIME): stack down (containers/network/volumes), generated state removed, images kept"
else
  echo
  echo "TEARDOWN COMPLETE ($RUNTIME): stack down (containers/network/volumes), images and generated state removed"
fi
