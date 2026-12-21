#!/bin/bash

# Set defaults
SERVER_NAME=${SERVER_NAME:-localhost}
PORT=${PORT:-8080}
USE_SSL=${USE_SSL:-false}
SSL_HOST_CERT=${SSL_HOST_CERT:-/etc/grid-security/hostcert.pem}
SSL_HOST_KEY=${SSL_HOST_KEY:-/etc/grid-security/hostkey.pem}
SSL_CERT_DIR=${SSL_CERT_DIR:-/etc/grid-security/certificates}
IPV4ONLY=${IPV4ONLY:-false}
DEBUG=${DEBUG:-false}
LUA_CODE_CACHE=${LUA_CODE_CACHE:-on}

if [ "$USE_SSL" == "true" ]; then
  # If $SERVER_ADDRESS is not set, autogenerate it with a guess
  if [ -z "$SERVER_ADDRESS" ]; then
    export SERVER_ADDRESS="https://${SERVER_NAME}:$PORT/"
  fi
  cat <<EOF > /etc/nginx/conf.d/site.conf
server {
    listen              $PORT ssl;
    listen              [::]:$PORT ssl;
    server_name         $SERVER_NAME;
    ssl_certificate     $SSL_HOST_CERT;
    ssl_certificate_key $SSL_HOST_KEY;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    # Kernel TLS: the kernel encrypts outgoing records. OpenSSL falls back
    # to userspace TLS if the host has no "tls" kernel module loaded
    # (a container cannot load it; run "modprobe tls" on the host).
    ssl_conf_command    Options KTLS;

    include /etc/nginx/conf.d/include/locations.conf;
}
EOF
else
  # If $SERVER_ADDRESS is not set, autogenerate it with a guess
  if [ -z "$SERVER_ADDRESS" ]; then
    export SERVER_ADDRESS="http://${SERVER_NAME}:$PORT/"
  fi
  cat <<EOF > /etc/nginx/conf.d/site.conf
server {
    listen              $PORT;
    listen              [::]:$PORT;
    server_name         $SERVER_NAME;

    include /etc/nginx/conf.d/include/locations.conf;
}
EOF
fi

if [ "$DEBUG" == "true" ]; then
  # site.conf is included from the http block, so http-level directives go
  # directly in it. A bare "server" block would default to listening on
  # port 80 (or 8000 as non-root) and never apply lua_code_cache to the
  # real server.
  cat <<EOF >> /etc/nginx/conf.d/site.conf
error_log stderr info;
EOF
  echo "Debug mode enabled"
else
  cat <<EOF >> /etc/nginx/conf.d/site.conf
error_log stderr warn;
EOF
fi

# Verbose logging (DEBUG) and disabling the Lua bytecode cache are separate
# knobs: lua_code_cache off rebuilds the Lua VM per request, which resets
# every module-level cache and breaks features that keep per-worker state
# (e.g. the frozen per-user file-ownership map). Sites must never run with
# the cache off; it exists only for live Lua editing during development.
if [ "$LUA_CODE_CACHE" == "off" ]; then
  cat <<EOF >> /etc/nginx/conf.d/site.conf
lua_code_cache off;
EOF
  echo "WARNING: Lua code cache disabled (LUA_CODE_CACHE=off): modules are re-required per request and per-worker Lua state is reset. Development only."
fi

export SSL_CERT_DIR=$SSL_CERT_DIR

# Start a dns server (just for respecting /etc/hosts)
# use a non-standard port in case we are not running as root
# if we are ipv4 only, filter AAAA records
if [ "$IPV4ONLY" == "true" ]; then
  dnsmasq -kd -p 5353 --filter-AAAA &
else
  dnsmasq -kd -p 5353 &
fi

# Run target executable (probably nginx)
exec "$@"
