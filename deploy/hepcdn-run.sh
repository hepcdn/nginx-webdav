#!/usr/bin/env bash
# hepcdn-run.sh — keep a containerized nginx-webdav origin running and current.
#
# Supervisor for a HEPCDN origin that follows the project's GitHub releases:
# each check resolves the latest published release tag, and when it is newer
# than what is running, pulls the matching image and cleanly restarts the
# container (SIGTERM with a grace period, then SIGKILL). Engines: podman,
# docker, apptainer (auto-detected).
#
# Subcommands:
#   run      supervise forever (check every HEPCDN_INTERVAL seconds)
#   check    reconcile exactly once and exit 0 (for a systemd timer / cron)
#   status   show running state and the recorded version
#   restart  force a pull + restart of the current latest release
#   stop     stop and remove the container / instance
#   install  (root) install this script + a systemd service on this host
#
# Quickstart on a host (systemd-managed, auto-updating):
#   curl -fsSL https://hepcdn.github.io/nginx-webdav/run.sh \
#     | sudo bash -s -- install --server-name $(hostname -f)
#
# Configuration (environment, or /etc/sysconfig/hepcdn-run after `install`):
#   SERVER_NAME            name the origin reports / uses for SSL (hostname)
#   HEPCDN_PORT            port to publish/bind            (default 8080)
#   HEPCDN_DATA_DIR        WebDAV storage tree             (/var/lib/hepcdn)
#   HEPCDN_CONTAINER       container/instance name         (hepcdn)
#   HEPCDN_ENGINE          auto|podman|docker|apptainer    (auto)
#   HEPCDN_IMAGE           image reference   (ghcr.io/hepcdn/nginx-webdav)
#   HEPCDN_TAG             pin to a release tag (e.g. v0.5.2) instead of
#                          following releases/latest
#   HEPCDN_INTERVAL        seconds between checks (run mode, default 3600)
#   HEPCDN_STATE_DIR       version/state location (/var/lib/hepcdn-run)
#   HEPCDN_STOP_TIMEOUT    grace seconds before SIGKILL    (default 30)
#   HEPCDN_EXTRA_ARGS      extra engine `run` arguments (shell-split)
#   USE_SSL SSL_HOST_CERT SSL_HOST_KEY SSL_CERT_DIR DEBUG LUA_CODE_CACHE
#   SERVER_ADDRESS         passed through to the container entrypoint when set
set -u

IMAGE_DEFAULT="ghcr.io/hepcdn/nginx-webdav"
REPO="hepcdn/nginx-webdav"

IMAGE="${HEPCDN_IMAGE:-$IMAGE_DEFAULT}"
CONTAINER="${HEPCDN_CONTAINER:-hepcdn}"
ENGINE="${HEPCDN_ENGINE:-auto}"
PORT="${HEPCDN_PORT:-8080}"
DATA_DIR="${HEPCDN_DATA_DIR:-/var/lib/hepcdn}"
STATE_DIR="${HEPCDN_STATE_DIR:-/var/lib/hepcdn-run}"
INTERVAL="${HEPCDN_INTERVAL:-3600}"
STOP_TIMEOUT="${HEPCDN_STOP_TIMEOUT:-30}"
PIN_TAG="${HEPCDN_TAG:-}"
EXTRA_ARGS="${HEPCDN_EXTRA_ARGS:-}"

log() { echo "hepcdn-run: $*"; }
die() { echo "hepcdn-run: $*" >&2; exit 1; }

STATE_FILE="$STATE_DIR/current-tag"
SIF_DIR="$STATE_DIR/sifs"
PID_FILE="$STATE_DIR/apptainer.pid"

mkdir -p "$STATE_DIR"

# --- engine ------------------------------------------------------------------
detect_engine() {
  [ "$ENGINE" != "auto" ] && { command -v "$ENGINE" >/dev/null || die "engine '$ENGINE' not found"; return; }
  for e in podman docker apptainer; do
    command -v "$e" >/dev/null 2>&1 && { ENGINE="$e"; return; }
  done
  die "no container engine found (podman, docker, or apptainer)"
}

# --- release resolution --------------------------------------------------------
# GitHub's releases/latest 302-redirects to the newest non-prerelease tag;
# parsing the Location header avoids API rate limits on a polling fleet.
remote_latest_tag() {
  local url
  url=$(curl -fsSI -o /dev/null -w '%{redirect_url}' \
        "https://github.com/$REPO/releases/latest" 2>/dev/null) || return 1
  url="${url%/}"
  [[ "$url" == */releases/tag/* ]] || return 1
  echo "${url##*/}"
}

image_ref_for() { # $1 = tag like v0.5.2 -> image tag strips the leading v
  echo "${IMAGE}:${1#v}"
}

# sort -V based comparison: returns 0 when $1 is strictly newer than $2
tag_is_newer() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | tail -1)" = "$1" ] && [ "$1" != "$2" ]
}

current_tag() { cat "$STATE_FILE" 2>/dev/null || true; }

# --- state probing --------------------------------------------------------------
is_running() {
  case "$ENGINE" in
    podman|docker) "$ENGINE" ps --format '{{.Names}}' 2>/dev/null | grep -qx "$CONTAINER" ;;
    apptainer)
      local pid
      pid=$(cat "$PID_FILE" 2>/dev/null) || return 1
      # apptainer renames its process title ("Apptainer runtime parent: <sif>")
      [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null &&
        grep -qia 'apptainer' "/proc/$pid/cmdline" 2>/dev/null
      ;;
  esac
}

stop_running() {
  case "$ENGINE" in
    podman|docker)
      if "$ENGINE" ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$CONTAINER"; then
        log "stopping $ENGINE container '$CONTAINER' (grace ${STOP_TIMEOUT}s)"
        "$ENGINE" stop -t "$STOP_TIMEOUT" "$CONTAINER" >/dev/null 2>&1 || true
        "$ENGINE" rm -f "$CONTAINER" >/dev/null 2>&1 || true
      fi ;;
    apptainer)
      local pid
      pid=$(cat "$PID_FILE" 2>/dev/null || true)
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        log "stopping apptainer container (pid $pid, grace ${STOP_TIMEOUT}s)"
        kill -TERM "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
        local waited=0
        while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt "$STOP_TIMEOUT" ]; do
          sleep 1; waited=$((waited+1))
        done
        kill -KILL "-$pid" 2>/dev/null || true
      fi
      rm -f "$PID_FILE"
      cleanup_port_listeners
      # legacy: a stray instance from older versions
      apptainer instance list 2>/dev/null | awk '{print $1}' | grep -qx "$CONTAINER" &&
        apptainer instance stop "$CONTAINER" >/dev/null 2>&1 || true
      ;;
  esac
}

# If a previous client was SIGKILLed (OOM), the container's nginx can survive
# it in the host netns and squat the port. Reap ONLY listeners that (a) belong
# to this uid and (b) are nginx - never touch another tenant's process.
cleanup_port_listeners() {
  command -v ss >/dev/null || return 0
  local pid
  for pid in $(ss -tlnpH "sport = :$PORT" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u); do
    [ "$(stat -c %u "/proc/$pid" 2>/dev/null)" = "$(id -u)" ] || continue
    grep -qa nginx "/proc/$pid/cmdline" 2>/dev/null || continue
    log "reaping orphan nginx (pid $pid) holding port $PORT"
    kill -TERM "$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
  done
}

# --- launch ----------------------------------------------------------------------
# Container env: SERVER_NAME/PORT plus any pass-through variables that are set.
run_new() { # $1 = tag
  local tag="$1" ref envs=() pv
  ref=$(image_ref_for "$tag")
  envs=(-e "SERVER_NAME=${SERVER_NAME:-$(hostname -f 2>/dev/null || hostname)}" -e "PORT=$PORT")
  for pv in USE_SSL SSL_HOST_CERT SSL_HOST_KEY SSL_CERT_DIR SERVER_ADDRESS DEBUG LUA_CODE_CACHE; do
    [ -n "${!pv:-}" ] && envs+=(-e "$pv=${!pv}")
  done
  mkdir -p "$DATA_DIR"

  case "$ENGINE" in
    podman|docker)
      log "pulling $ref"
      "$ENGINE" pull "$ref" || die "pull failed: $ref"
      local grid=()
      [ -d /etc/grid-security ] && grid=(-v /etc/grid-security:/etc/grid-security:ro)
      # SELinux relabel suffix: podman on an enforcing host wants :Z; docker and
      # disabled-SELinux hosts reject or ignore it. Try labeled first (safe),
      # fall back once to unlabeled (portability over preference).
      local suffix=":Z"
      # shellcheck disable=SC2086  # EXTRA_ARGS is intentionally word-split
      "$ENGINE" run -d --rm \
        --name "$CONTAINER" \
        -p "$PORT:$PORT" \
        -v "$DATA_DIR:/var/www/webdav$suffix" \
        "${grid[@]}" \
        "${envs[@]}" \
        $EXTRA_ARGS \
        "$ref" >/dev/null \
      || {
        suffix=""
        log "labeled mount refused; retrying without SELinux label"
        "$ENGINE" rm -f "$CONTAINER" >/dev/null 2>&1 || true
        # shellcheck disable=SC2086
        "$ENGINE" run -d --rm \
          --name "$CONTAINER" \
          -p "$PORT:$PORT" \
          -v "$DATA_DIR:/var/www/webdav$suffix" \
          "${grid[@]}" \
          "${envs[@]}" \
          $EXTRA_ARGS \
          "$ref" >/dev/null || die "run failed: $ref"
      }
      ;;
    apptainer)
      local sif="$SIF_DIR/hepcdn-${tag}.sif"
      mkdir -p "$SIF_DIR"
      cleanup_port_listeners
      if [ ! -f "$sif" ]; then
        log "pulling $ref -> $sif"
        apptainer pull -F "$sif" "docker://$ref" || die "apptainer pull failed: $ref"
        # keep only the two newest SIFs
        ls -1t "$SIF_DIR"/hepcdn-*.sif 2>/dev/null | tail -n +3 | xargs -r rm -f
      fi
      local binds=(-B "$DATA_DIR:/var/www/webdav" --writable-tmpfs)
      [ -d /etc/grid-security ] && binds+=(-B /etc/grid-security:/etc/grid-security:ro)
      local aenv=(APPTAINERENV_SERVER_NAME="${SERVER_NAME:-$(hostname)}" APPTAINERENV_PORT="$PORT")
      for pv in USE_SSL SSL_HOST_CERT SSL_HOST_KEY SSL_CERT_DIR SERVER_ADDRESS DEBUG LUA_CODE_CACHE; do
        [ -n "${!pv:-}" ] && aenv+=("APPTAINERENV_$pv=${!pv}")
      done
      # apptainer instances share the host network namespace: PORT binds directly.
      # APPTAINERENV_* vars must be in apptainer's OWN environment (env prefix),
      # from where they are forwarded into the container.
      #
      # We supervise a detached `apptainer run` (session leader, PID = PGID)
      # instead of `apptainer instance start`: the run client works identically
      # under systemd and cron, survives this script exiting, and kills the
      # whole container via its process group. (instance start proved flaky on
      # rootless Debian/scope hosts: supervisor starts, app never runs.)
      local logfile="$STATE_DIR/apptainer.log"
      setsid sh -c 'echo $$ > "$1"; shift; exec "$@"' _ "$PID_FILE" \
        env "${aenv[@]}" apptainer run "${binds[@]}" "$sif" \
        </dev/null >"$logfile" 2>&1 &
      sleep 1
      is_running || die "apptainer run failed to start ($sif) - see $logfile"
      ;;
  esac
  echo "$tag" > "$STATE_FILE"
  log "now running $ref"
}

health_check() {
  command -v curl >/dev/null || return 0
  local _
  for _ in 1 2 3 4 5 6; do
    curl -fsS -m 3 "localhost:$PORT/webdav_health" >/dev/null 2>&1 && {
      log "health: OK (localhost:$PORT/webdav_health)"
      return 0
    }
    sleep 2
  done
  log "health: NOT reachable at localhost:$PORT/webdav_health after 12s (check logs; next check will retry)"
}

# --- reconcile ---------------------------------------------------------------------
reconcile() {
  local want have
  if [ -n "$PIN_TAG" ]; then
    want="$PIN_TAG"
  else
    want=$(remote_latest_tag) || { log "could not resolve releases/latest (network?) - keeping current version"; return 0; }
  fi
  have=$(current_tag)

  if [ -n "$have" ] && [ "$have" != "$want" ] && ! tag_is_newer "$want" "$have"; then
    log "WARNING: latest release $want is OLDER than running $have - not downgrading (unset HEPCDN_TAG to follow releases)"
    return 0
  fi

  if [ "$have" = "$want" ] && is_running; then
    return 0   # current and healthy enough to still be running
  fi

  if [ "$have" = "$want" ]; then
    log "$want running is gone (crashed or removed) - restarting it"
  else
    log "update: ${have:-nothing} -> $want"
  fi
  stop_running
  run_new "$want"
  sleep 2
  health_check
}

# --- subcommands ---------------------------------------------------------------------
cmd_status() {
  detect_engine
  printf 'engine:     %s\nname:       %s\nrunning:    %s\nrecorded:   %s\nlatest:     %s\nport:       %s\ndata:       %s\n' \
    "$ENGINE" "$CONTAINER" "$(is_running && echo yes || echo no)" \
    "${PIN_TAG:-$(current_tag)}" "$(remote_latest_tag 2>/dev/null || echo '?')" \
    "$PORT" "$DATA_DIR"
}

cmd_run() {
  detect_engine
  log "supervising $IMAGE (engine=$ENGINE, interval=${INTERVAL}s, port=$PORT)"
  while :; do
    reconcile
    sleep "$INTERVAL"
  done
}

cmd_install() {
  # shellcheck disable=SC2068  # passthrough args
  parse_install_args "$@"
  [ "$(id -u)" -eq 0 ] || die "install must run as root (sudo)"
  command -v systemctl >/dev/null || die "systemd not found; run 'hepcdn-run.sh run' under your own supervisor instead"

  install -D -m 0755 "$0" /usr/local/bin/hepcdn-run.sh
  if [ ! -f /etc/sysconfig/hepcdn-run ]; then
    cat > /etc/sysconfig/hepcdn-run <<EOF
# hepcdn-run.sh configuration (sourced by hepcdn-run.service)
SERVER_NAME=$SERVER_NAME
HEPCDN_PORT=$PORT
HEPCDN_DATA_DIR=$DATA_DIR
#HEPCDN_ENGINE=podman
#HEPCDN_TAG=            # pin to a release tag instead of following latest
#USE_SSL=true
#SSL_HOST_CERT=/etc/grid-security/hostcert.pem
#SSL_HOST_KEY=/etc/grid-security/hostkey.pem
EOF
    log "wrote /etc/sysconfig/hepcdn-run (edit, then: systemctl restart hepcdn-run)"
  else
    log "keeping existing /etc/sysconfig/hepcdn-run"
  fi

  cat > /etc/systemd/system/hepcdn-run.service <<'EOF'
[Unit]
Description=HEPCDN nginx-webdav auto-updating container supervisor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/sysconfig/hepcdn-run
ExecStart=/usr/local/bin/hepcdn-run.sh run
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now hepcdn-run.service
  log "installed. journalctl -u hepcdn-run -f to watch; systemctl restart hepcdn-run to apply config."
}

SERVER_NAME="${SERVER_NAME:-}"
parse_install_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --server-name) SERVER_NAME="$2"; shift 2 ;;
      --port)        PORT="$2"; shift 2 ;;
      --data-dir)    DATA_DIR="$2"; shift 2 ;;
      *) die "unknown install option: $1" ;;
    esac
  done
  [ -n "$SERVER_NAME" ] || SERVER_NAME=$(hostname -f 2>/dev/null || hostname)
}

main() {
  local cmd="${1:-run}"; shift || true
  [ "$cmd" = "install" ] && { cmd_install "$@"; exit 0; }
  detect_engine
  case "$cmd" in
    run)     cmd_run ;;
    check)   reconcile ;;
    status)  cmd_status ;;
    restart) detect_engine; stop_running; PIN_TAG="${PIN_TAG:-$(remote_latest_tag || cat "$STATE_FILE")}"; run_new "$PIN_TAG" ;;
    stop)    stop_running; log "stopped" ;;
    *)       die "unknown subcommand: $cmd (run|check|status|restart|stop|install)" ;;
  esac
}

main "$@"
