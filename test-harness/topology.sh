#!/usr/bin/env bash
# shellcheck disable=SC2034  # sourced library: lists/ports are used by the sourcing scripts
# Topology of the HEPCDN test cluster (sourced, not executed). Single source
# of truth for setup.sh, verify.sh, tpc-copy-test.sh and lib.sh; the services
# in docker-compose.yml MUST match these lists (verify.sh step 1 checks it
# against `compose config --services`).
#
# 2 sites x (2 leaves + 1 access + 1 xfer), one site redirector per site,
# one regional redirector per region, one shared mock IdP.
#
#   plane      services (cluster names)
#   ---------  ---------------------------------------------------------------
#   data       node-{eu,us}-leaf-{1,2}, node-{eu,us}-access, node-{eu,us}-xfer
#   site ctrl  redirector-site-{eu,us}
#   reg  ctrl  redirector-reg-{eu,us}
#
# xfer and access are data-plane POOLS (xrootd site terminology): they run the
# identical leaf software and hold data - the pool a server belongs to is an
# operator placement decision, not a different program. Redirectors are pure
# control plane: no storage volume, no data-plane gossip membership; they
# answer GET /redirect/<path> by HEAD-querying their static upstream set
# (config.json key `redirect_peers`): a site redirector queries its own
# site's servers, a regional redirector queries its region's two site
# redirectors. Selection is therefore strictly hierarchical: region -> site
# -> holder, and the first redirector that has the answer returns it.
#
# Host ports stay >20000 (host-service conflicts) and bind 127.0.0.1 only in
# docker-compose.yml (the mock IdP's /mint signs any scope unauthenticated).

# Data plane: every server stores bytes and gossips with the other seven.
DATA_PLANE=(
  node-eu-leaf-1 node-eu-leaf-2 node-eu-access node-eu-xfer
  node-us-leaf-1 node-us-leaf-2 node-us-access node-us-xfer
)
# Site (near) redirectors: per-site, query only their site's servers.
SITE_REDIRECTORS=(redirector-site-eu redirector-site-us)
# Regional (far) redirectors: per-region, query only the two site redirectors.
REGIONAL_REDIRECTORS=(redirector-reg-eu redirector-reg-us)
# Non-IdP services in stable order (cert/config dir names == service names).
ALL_SERVICES=("${DATA_PLANE[@]}" "${SITE_REDIRECTORS[@]}" "${REGIONAL_REDIRECTORS[@]}")

# Published host ports: name:port. Leaves keep the historical slots so
# existing muscle memory (20081/20082 = the two EU leaves) survives.
# IdP stays at 20443 (defined in docker-compose.yml / hepcdn_http.py).
declare -A SERVICE_PORTS=(
  [node-eu-leaf-1]=20081 [node-eu-leaf-2]=20082
  [node-us-leaf-1]=20083 [node-us-leaf-2]=20084
  [node-eu-access]=20085  [node-eu-xfer]=20086
  [node-us-access]=20087  [node-us-xfer]=20088
  [redirector-site-eu]=20091 [redirector-site-us]=20092
  [redirector-reg-eu]=20093  [redirector-reg-us]=20094
)

# Site of a data-plane service (eu|us).
site_of() {
  case "$1" in
    node-eu-*) echo eu ;;
    node-us-*) echo us ;;
    *) echo "topology.sh: site_of: not a data-plane service: $1" >&2; return 1 ;;
  esac
}
