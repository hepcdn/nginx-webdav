#!/usr/bin/env python3
"""Authenticated HTTP helper for verify.sh / tpc-copy-test.sh (host or in-cluster).

Two modes:
  host (default): talks to https://localhost:20443 (IdP) and
    https://localhost:<published-port> per service (SERVICE_PORTS below,
    mirroring topology.sh / docker-compose.yml) — the docker-published ports.
  IN_CLUSTER=1:   runs inside a container on the compose network (via
    `docker exec hepcdn-idp`, or `podman exec hepcdn-idp` with
    CONTAINER_RUNTIME=podman) and talks to https://idp:8443 and
    https://<service-name>:8080 directly, bypassing the host's docker-proxy.
    The host's docker port publishing intermittently refuses connections
    (ECONNREFUSED windows of minutes), while the container network is
    stable, so verify.sh prefers this mode.

Services are addressed by CLUSTER NAME (node-eu-leaf-1, redirector-site-eu,
...), matching topology.sh and the compose service names.

Redirect tests run in-cluster only: the Location URLs redirectors hand out
are cluster names (https://node-eu-leaf-1:8080/...) which resolve on the
compose network but not on the host.

Tokens are written to files (./run/tok on the host, /tok in-cluster —
the same bind-mounted directory) and read back from memory: they never
appear in any process argv, because `curl -H 'Authorization: Bearer ' ***`
gets the bearer value rewritten to '***' by the terminal's credential
redaction layer in this environment (401 'invalid jwt string').
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

IN_CLUSTER = os.environ.get("IN_CLUSTER") == "1"
CA = "/ca-bundle.pem" if IN_CLUSTER else "certs/ca-bundle.pem"
TOKDIR = "/tok" if IN_CLUSTER else "run/tok"

# Published host ports — MUST mirror topology.sh SERVICE_PORTS (verify.sh
# step 1 checks the compose side against topology.sh).
SERVICE_PORTS = {
    "node-eu-leaf-1": 20081, "node-eu-leaf-2": 20082,
    "node-us-leaf-1": 20083, "node-us-leaf-2": 20084,
    "node-eu-access": 20085, "node-eu-xfer": 20086,
    "node-us-access": 20087, "node-us-xfer": 20088,
    "redirector-site-eu": 20091, "redirector-site-us": 20092,
    "redirector-reg-eu": 20093, "redirector-reg-us": 20094,
}


def ctx():
    return ssl.create_default_context(cafile=CA)


def idp_host():
    return "idp:8443" if IN_CLUSTER else "localhost:20443"


def node_host(name):
    if IN_CLUSTER:
        return f"{name}:8080"
    try:
        return f"localhost:{SERVICE_PORTS[name]}"
    except KeyError:
        sys.exit(f"unknown service: {name}")


def _tok(name):
    return open(os.path.join(TOKDIR, name)).read().strip()


def _urlopen(r, timeout, attempts=5):
    """urlopen with retries for transient connection errors."""
    last = None
    for attempt in range(attempts):
        try:
            return urllib.request.urlopen(r, context=ctx(), timeout=timeout)
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError as e:
            last = e
            time.sleep(0.5)
    if last is not None:
        raise last
    raise RuntimeError("no attempt made")


def mint(tokname, scope, sub="user123"):
    os.makedirs(TOKDIR, exist_ok=True)
    req = urllib.request.Request(
        f"https://{idp_host()}/mint",
        data=urllib.parse.urlencode({"scope": scope, "sub": sub}).encode(),
        method="POST")
    with _urlopen(req, 10) as r:
        tok = r.read().decode().strip()
    with open(os.path.join(TOKDIR, tokname), "w") as f:
        f.write(tok)
    print(len(tok))
    return tok


def req(method, host, path, tok=None, headers=None, body=None, timeout=30,
        attempts=5):
    st, hdrs, out = req_full(method, host, path, tok, headers, body, timeout,
                             attempts)
    return st, out


def req_full(method, host, path, tok=None, headers=None, body=None,
             timeout=30, attempts=5):
    h = dict(headers or {})
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else body.encode()
    r = urllib.request.Request(
        f"https://{host}{path}", data=data, headers=h, method=method)
    try:
        with _urlopen(r, timeout, attempts) as resp:
            return resp.status, dict(resp.headers), resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode(errors="replace")


def get_follow(name, path, tokname, max_hops=10):
    """GET with MANUAL redirect following, keeping the bearer header across
    hops. Prints the redirect chain as '#'-prefixed lines, then '---', then
    the body — so callers can assert the hop count AND the bytes."""
    tok = _tok(tokname)
    url = f"https://{node_host(name)}{path}"
    chain = [url]
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ctx()))
    for _ in range(max_hops + 1):
        r = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}"})
        try:
            with opener.open(r, timeout=30) as resp:
                print(f"#HOPS {len(chain) - 1}")
                print("#CHAIN " + " -> ".join(chain))
                print(f"#FINAL {resp.status}")
                print("---")
                print(resp.read().decode(errors="replace"), end="")
                return 0
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location")
            if e.code in (301, 302, 303, 307, 308) and loc:
                url = urllib.parse.urljoin(url, loc)
                chain.append(url)
                continue
            print(f"#FINAL {e.code}", file=sys.stderr)
            print(f"http {e.code}: {e.read().decode(errors='replace')[:200]}", file=sys.stderr)
            return 1
    print(f"gave up after {max_hops} redirects: {' -> '.join(chain)}", file=sys.stderr)
    return 1


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # surface 3xx to the caller as HTTPError


def main():
    cmd = sys.argv[1]
    if cmd == "mint":
        mint(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4
             else "user123")
    elif cmd == "health":
        st, body = req("GET", node_host(sys.argv[2]), "/webdav_health",
                       timeout=5, attempts=3)
        print(body.strip() if st == 200 else f"http {st}: {body[:120]}")
        sys.exit(0 if st == 200 else 1)
    elif cmd == "gossip-count":
        st, body = req("GET", node_host(sys.argv[2]), "/gossip",
                       _tok(sys.argv[3]), timeout=4, attempts=3)
        if st != 200:
            print(0)
            print(f"http {st}: {body[:120]}", file=sys.stderr)
            sys.exit(1)
        d = json.loads(body)
        print(sum(1 for p in d if p["data"]["status"] == "alive"))
    elif cmd in ("gossip-view", "gossip-peers"):
        st, body = req("GET", node_host(sys.argv[2]), "/gossip",
                       _tok(sys.argv[3]))
        if st != 200:
            print(f"http {st}: {body[:200]}", file=sys.stderr)
            sys.exit(1)
        d = json.loads(body)
        if cmd == "gossip-view":
            print(json.dumps(d, indent=2))
        else:
            for p in d:
                print(p["name"])
    elif cmd == "put":
        n, path, tokname, body = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
        st, out = req("PUT", node_host(n), path, _tok(tokname),
                      {"Content-Type": "text/plain"}, body)
        print(st)
        if out:
            print(out[:200], file=sys.stderr)
    elif cmd == "get":
        n, path, tokname = sys.argv[2], sys.argv[3], sys.argv[4]
        st, out = req("GET", node_host(n), path, _tok(tokname))
        if st != 200:
            print(f"http {st}: {out[:200]}", file=sys.stderr)
            sys.exit(1)
        print(out, end="")
    elif cmd == "get-follow":
        # get-follow <service> <path> <tokname>: manual redirect following
        sys.exit(get_follow(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif cmd == "copy":
        # argv: copy dst_service dst_path tokname src_url xfer_tokname
        n, path = sys.argv[2], sys.argv[3]
        st, out = req("COPY", node_host(n), path, _tok(sys.argv[4]),
                      {"Source": sys.argv[5],
                       "TransferHeaderAuthorization": f"Bearer {_tok(sys.argv[6])}"})
        print(st)
        if out:
            print(out[:200], file=sys.stderr)
    else:
        sys.exit(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()
