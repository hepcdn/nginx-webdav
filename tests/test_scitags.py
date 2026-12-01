"""SciTags firefly emitter tests (docs/design/scitags-fireflies.md).

Runs dedicated containers with scitags enabled plus in-harness UDP
"collector" and a registry JSON fixture served over HTTP; the live SciTags
registry/collector are never test dependencies (design Q2/D6).
"""

import json
import os
import random
import re
import socket
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

REGISTRY_DOC = {
    "experiments": {"cms": 3, "atlas": 2},
    "activities": {
        "cms": {"download": 1, "upload": 2, "transfer": 4},
        "atlas": {"download": 1, "upload": 2},
    },
}

REQUIRED_KEYS = {"version", "flow-lifecycle", "flow-id", "context"}
LIFECYCLE_STATE = {"start", "ongoing", "end"}
TPC_BODY = b"TPC source payload " * 200  # 3800 bytes


def _free_port():
    # Availability probe only (e.g. for conftest's fixed 8090 IdP port).
    # Anything we bind ourselves must bind port 0 and read the number back:
    # probe-then-bind races with sibling agent sessions' docker containers
    # on this shared host.
    s = socket.socket()
    try:
        s.bind(("", 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _port_is_free(port: int) -> bool:
    # Mirror conftest's HTTPServer (allow_reuse_address=True): a TIME_WAIT
    # socket from a just-exited sibling must not read as "busy".
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


if not _port_is_free(8090):
    # conftest's MockIdP hard-codes 8090; a sibling session holds it.
    pytest.skip("port 8090 busy (sibling test session)",
                allow_module_level=True)


def _make_httpd():
    """HTTPServer on a kernel-assigned port (port 0 — no bind race)."""
    return HTTPServer(("", 0), FixtureHandler)


def _remove_container(name: str) -> None:
    subprocess.run(["podman", "rm", "-f", name], capture_output=True)


class UDPCollector:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # kernel-assigned port: no race with other projects on this host
        self.sock.bind(("", 0))
        self.port = self.sock.getsockname()[1]
        self.datagrams = []
        self.lock = threading.Lock()
        self._stop = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        self.sock.settimeout(0.5)
        while not self._stop:
            try:
                data, _ = self.sock.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.datagrams.append(data)

    def drain(self):
        with self.lock:
            out, self.datagrams = list(self.datagrams), []
        return out

    def close(self):
        self._stop = True
        self.sock.close()


class FixtureHandler(BaseHTTPRequestHandler):
    registry_body = json.dumps(REGISTRY_DOC).encode()

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/registry"):
            body, ctype = self.registry_body, "application/json"
        else:
            body, ctype = TPC_BODY, "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def parse_firefly(raw: bytes):
    text = raw.decode()
    m = re.search(r"\{.*\}", text, re.DOTALL)
    assert m, f"no JSON payload in firefly: {text[:200]}"
    assert text.startswith("<134>1 "), "missing RFC5424 syslog prefix"
    return json.loads(m.group(0))


def assert_schema(ff):
    assert REQUIRED_KEYS.issubset(ff.keys()), ff
    assert ff["version"] == 1
    lc = ff["flow-lifecycle"]
    assert lc["state"] in LIFECYCLE_STATE
    assert re.match(r"\d{4}-\d\d-\d\dT", lc["start-time"])
    assert re.match(r"\d{4}-\d\d-\d\dT", lc["current-time"])
    fid = ff["flow-id"]
    assert fid["afi"] in ("ipv4", "ipv6")
    assert fid["protocol"] in ("tcp", "udp")
    for p in ("src-port", "dst-port"):
        assert isinstance(fid[p], int) and 1 <= fid[p] <= 65535
    assert fid["src-ip"] and fid["dst-ip"]
    ctx = ff["context"]
    assert isinstance(ctx["experiment-id"], int)
    assert isinstance(ctx["activity-id"], int)
    assert ctx["application"].startswith("hepcdn-nginx/")
    if lc["state"] == "end":
        assert lc.get("end-time"), "end firefly without end-time"


class FireflyWatcher:
    """Accumulates and parses collector datagrams across polls."""

    def __init__(self, collector: UDPCollector):
        self.collector = collector
        self.fireflies = []

    def poll(self, timeout=20.0, until=None):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for d in self.collector.drain():
                ff = parse_firefly(d)
                assert_schema(ff)  # every emitted datagram is schema-valid
                self.fireflies.append(ff)
            if until is None or until(self.fireflies):
                return self.fireflies
            time.sleep(0.25)
        return self.fireflies

    def select(self, state=None, activity=None, experiment=None):
        out = self.fireflies
        if state:
            out = [f for f in out if f["flow-lifecycle"]["state"] == state]
        if activity is not None:
            out = [f for f in out if f["context"]["activity-id"] == activity]
        if experiment is not None:
            out = [f for f in out if f["context"]["experiment-id"] == experiment]
        return out


def _base_config(oidc_mock_idp, reg_port, collector_port, overrides=None):
    scitags = {
        "enabled": True,
        "collectors": [f"host.docker.internal:{collector_port}"],
        "send_to_destination": False,
        "prepend_syslog": True,
        "ongoing_interval": 3600,
        "registry_url": f"http://host.docker.internal:{reg_port}/registry",
        "registry_refresh": 12,
        "nameserver": "127.0.0.1:5353",
        "nginx_conf_paths": ["/etc/nginx/nginx.conf", "/etc/nginx/conf.d"],
        "experiment_map": [
            {"path_prefix": "atlas", "experiment": "atlas"},
            {"iss": oidc_mock_idp.iss, "experiment": "cms"},
        ],
        "activity_map": {"GET": "download", "HEAD": "download",
                         "PUT": "upload", "COPY": "transfer"},
    }
    if overrides:
        scitags.update(overrides)
    return {
        "openidc_iss": oidc_mock_idp.iss,
        "openidc_pubkey": oidc_mock_idp.public_key_pem,
        "openidc_client_id": "nginx1",
        "openidc_client_secret": "nginx1_secret",
        "receive_buffer_size": 4096,
        "health_check_id": random.randint(0, 1024 * 1024 * 1024),
        "performance_marker_timeout": 2,
        "scitags": scitags,
    }


def _run_container(config, config_path, container_name):
    with open(config_path, "w") as f:
        json.dump(config, f)
    cmd = [
        "podman", "run", "-d",
        "-p", "127.0.0.1::8080",  # random host port, loopback only
        "-v", f"./{config_path}:/etc/nginx/lua/config.json:ro",
        "--tmpfs", "/var/www/webdav:rw,size=100M,mode=1777",
        "--add-host", "host.docker.internal:host-gateway",
        "--name", container_name,
        "-e", "DEBUG=true",
        "nginx-webdav",
    ]
    container_id = subprocess.check_output(
        cmd, stderr=subprocess.PIPE).decode().strip()
    out = subprocess.check_output(
        ["podman", "port", container_id, "8080/tcp"]).decode()
    port = int(out.splitlines()[0].rsplit(":", 1)[1])
    for _ in range(50):
        try:
            r = httpx.get(f"http://localhost:{port}/webdav_health", timeout=2)
            if str(config["health_check_id"]) in r.text:
                return container_id, port
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    subprocess.call(["podman", "logs", container_id])
    raise RuntimeError(f"{container_name} did not start")


@pytest.fixture(scope="module")
def scitags_env(build_container, oidc_mock_idp):
    httpd = _make_httpd()
    reg_port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    collector = UDPCollector()
    collector_port = collector.port

    config_path = "nginx/lua/config-scitags.json"
    config = _base_config(oidc_mock_idp, reg_port, collector_port)
    container_id, port = _run_container(config, config_path,
                                        "nginx-scitags-test-container")
    env = {
        "container_id": container_id,
        "collector": collector,
        "watcher": FireflyWatcher(collector),
        "reg_port": reg_port,
        "url": f"http://localhost:{port}/webdav",
        "config": config,
        "config_path": config_path,
        "iss": oidc_mock_idp.iss,
    }
    try:
        yield env
    finally:
        _remove_container("nginx-scitags-test-container")
        try:
            os.remove(config_path)
        except FileNotFoundError:
            pass
        collector.close()
        httpd.shutdown()


def _swap_scitags(env, overrides):
    """Rewrite the bind-mounted config.json with an updated scitags block and
    reload nginx so workers reload the module (config.lua self-loads)."""
    merged = dict(env["config"]["scitags"])
    merged.update(overrides)
    cfg = dict(env["config"])
    cfg["scitags"] = merged
    with open(env["config_path"], "w") as f:
        json.dump(cfg, f)
    subprocess.check_call(["podman", "exec", env["container_id"],
                           "nginx", "-s", "reload"])
    # DEBUG mode has lua_code_cache off: config reloads per request
    time.sleep(1.0)


# ---------------------------------------------------------------------------
def test_upload_and_download_fireflied(scitags_env, wlcg_create_header,
                                       wlcg_read_header):
    """PUT/GET produce schema-valid start+end fireflies with the right
    scitag and usage counters (design test cases 1 and 6)."""
    env = scitags_env
    url, watcher = env["url"], env["watcher"]
    payload = b"firefly upload payload" * 500  # 10000 bytes

    # Registry warm-up happens asynchronously in the init_worker timer:
    # retry until the emitter produces.
    def upload_pair(items):
        return (watcher.select("start", activity=2)
                and watcher.select("end", activity=2))

    def container_logs_tail(n=3000):
        import subprocess as _sp
        logs = _sp.check_output(["podman", "logs", env["container_id"]],
                                stderr=_sp.STDOUT).decode()
        return logs[-n:]

    # Registry/collector bootstrap happens asynchronously in the init_worker
    # timer (fast-retrying). Requests before it completes are deliberately
    # not fireflied (fail-closed), so re-PUT until the emitter produces.
    got = None
    name = None
    for attempt in range(8):
        name = f"firefly-{uuid.uuid4().hex}.dat"
        r = httpx.put(f"{url}/{name}", content=payload,
                      headers=wlcg_create_header, timeout=30)
        assert r.status_code in (201, 204), r.text
        watcher.poll(timeout=6, until=upload_pair)
        if upload_pair(watcher.fireflies):
            got = True
            break
        time.sleep(1)
    assert got, ("no upload fireflies after 8 attempts; container log tail:\n"
                 + container_logs_tail())

    end = watcher.select("end", activity=2)[-1]
    assert end["context"]["experiment-id"] == 3
    assert end["usage"]["received"] == len(payload), end["usage"]

    r = httpx.get(f"{url}/{name}", headers=wlcg_read_header, timeout=30)
    assert r.status_code == 200

    def dl_end(items):
        return watcher.select("end", activity=1)

    watcher.poll(timeout=15, until=dl_end)
    ends = dl_end(watcher.fireflies)
    assert ends, "no download end firefly"
    assert ends[-1]["usage"]["sent"] == len(payload), ends[-1]["usage"]
    # D9: downloads originate at this server — the firefly's dst is the
    # ephemeral client port, src is the server-side end of the flow.
    assert ends[-1]["flow-id"]["dst-port"] != ends[-1]["flow-id"]["src-port"]


def test_path_prefix_experiment_map(scitags_env, wlcg_create_header):
    env = scitags_env
    name = f"atlas/probe-{uuid.uuid4().hex}.dat"
    r = httpx.put(f"{env['url']}/{name}", content=b"y" * 123,
                  headers=wlcg_create_header, timeout=30)
    assert r.status_code in (201, 204)
    env["watcher"].poll(timeout=15, until=lambda items:
                        watcher_atlas(items))
    assert watcher_atlas(env["watcher"].fireflies), \
        "atlas path-prefix mapping produced no fireflies"


def watcher_atlas(items):
    return [f for f in items if f["context"]["experiment-id"] == 2]


def test_tpc_firefly(scitags_env, wlcg_create_header):
    """TPC (the most common use-case, D10): tuple from getfd() + FFI
    getsockname/getpeername, activity=transfer(4), received counted."""
    env = scitags_env
    source = f"http://host.docker.internal:{env['reg_port']}/payload"
    r = httpx.request(
        "COPY", f"{env['url']}/tpc-pulled-{uuid.uuid4().hex}.bin",
        headers={**wlcg_create_header, "Source": source,
                 "RequireChecksumVerification": "false"},
        timeout=60,
    )
    assert "success" in r.text, r.text

    env["watcher"].poll(timeout=20, until=lambda items:
                        env["watcher"].select("end", activity=4))
    ends = env["watcher"].select("end", activity=4)
    assert ends, ("no transfer(4) end firefly; seen "
                  f"{[f['context'] for f in env['watcher'].fireflies]}")
    # data flows source -> us: the flow src-port is the SOURCE server port
    # (our fixture's registry HTTP port), dst is our ephemeral outbound port
    assert ends[-1]["flow-id"]["src-port"] == env["reg_port"], ends[-1]["flow-id"]
    assert ends[-1]["usage"]["received"] == len(TPC_BODY), ends[-1]["usage"]


def test_keepalive_refcount_no_leak(scitags_env, wlcg_create_header,
                                    wlcg_read_header):
    """D2: each flow episode closes cleanly (every start has a matching end
    with the identical tuple); sequential keepalive requests never leave a
    dangling count."""
    env = scitags_env
    name = f"keepalive-{uuid.uuid4().hex}.dat"
    r = httpx.put(f"{env['url']}/{name}", content=b"a" * 50,
                  headers=wlcg_create_header, timeout=30)
    assert r.status_code in (201, 204)

    def tup(f):
        fid = f["flow-id"]
        return (fid["protocol"], fid["src-ip"], fid["src-port"],
                fid["dst-ip"], fid["dst-port"])

    with httpx.Client(headers=wlcg_read_header, timeout=30) as client:
        base = len(env["watcher"].fireflies)
        for _ in range(3):
            assert client.get(f"{env['url']}/{name}").status_code == 200

    def three_pairs(items):
        ends = [f for f in items[base:] if f["flow-lifecycle"]["state"] == "end"
                and f["context"]["activity-id"] == 1]
        return len(ends) >= 3

    env["watcher"].poll(timeout=20, until=three_pairs)
    recent = env["watcher"].fireflies[base:]
    starts = {(f["flow-id"]["protocol"], f["flow-id"]["src-ip"],
               f["flow-id"]["src-port"], f["flow-id"]["dst-ip"],
               f["flow-id"]["dst-port"])
              for f in recent if f["flow-lifecycle"]["state"] == "start"}
    ends = {(f["flow-id"]["protocol"], f["flow-id"]["src-ip"],
             f["flow-id"]["src-port"], f["flow-id"]["dst-ip"],
             f["flow-id"]["dst-port"])
            for f in recent if f["flow-lifecycle"]["state"] == "end"}
    assert starts, "no download starts on keepalive connection"
    assert starts.issubset(ends), \
        f"start without matching end (refcount leak): {starts - ends}"


def test_registry_unknown_experiment_fails_closed(scitags_env,
                                                  wlcg_create_header):
    """D3: a scitag name missing from the registry emits NOTHING, logs once,
    and the transfer still succeeds."""
    env = scitags_env
    _swap_scitags(env, {
        "experiment_map": [{"iss": env["iss"], "experiment": "ghostexp"}],
    })
    try:
        name = f"ghost-{uuid.uuid4().hex}.dat"
        r = httpx.put(f"{env['url']}/{name}", content=b"z" * 42,
                      headers=wlcg_create_header, timeout=30)
        assert r.status_code in (201, 204), "telemetry must not fail data plane"
        time.sleep(1.5)
        mine = env["collector"].drain()
        assert mine == [], f"fireflies despite unknown experiment: {mine[:1]}"
        logs = subprocess.check_output(
            ["podman", "logs", env["container_id"], "--since", "120s"],
            stderr=subprocess.STDOUT).decode()
        assert "not in registry" in logs, logs[-1500:]
    finally:
        _swap_scitags(env, {"experiment_map": [
            {"path_prefix": "atlas", "experiment": "atlas"},
            {"iss": env["iss"], "experiment": "cms"},
        ]})


def test_resolver_guard_disables(scitags_env, wlcg_create_header):
    """D4/test-8: with no discoverable `resolver` directive the feature
    self-disables (error log) and transfers are unaffected."""
    env = scitags_env
    _swap_scitags(env, {"nginx_conf_paths": ["/tmp/no-such-conf-dir"]})
    try:
        name = f"resguard-{uuid.uuid4().hex}.dat"
        r = httpx.put(f"{env['url']}/{name}", content=b"q" * 10,
                      headers=wlcg_create_header, timeout=30)
        assert r.status_code in (201, 204), "transfer must be unaffected"
        time.sleep(1.5)
        assert env["collector"].drain() == [], \
            "fireflies emitted despite resolver guard"
        logs = subprocess.check_output(
            ["podman", "logs", env["container_id"], "--since", "120s"],
            stderr=subprocess.STDOUT).decode()
        assert "disabling scitags" in logs, logs[-1500:]
    finally:
        _swap_scitags(env, {"nginx_conf_paths": ["/etc/nginx/nginx.conf",
                                                 "/etc/nginx/conf.d"]})


def test_disabled_means_silent(build_container, oidc_mock_idp):
    """enabled=false (the shipped default): zero fireflies, transfers OK."""
    httpd = _make_httpd()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    collector = UDPCollector()
    config_path = "nginx/lua/config-scitags-off.json"
    config = _base_config(oidc_mock_idp, httpd.server_address[1],
                          collector.port, {"enabled": False})
    container_id, port = _run_container(config, config_path,
                                        "nginx-scitags-off-container")
    try:
        token = oidc_mock_idp.make_wlcg_token("storage.read:/")
        r = httpx.put(f"http://localhost:{port}/webdav/silent.bin",
                      content=b"s" * 10,
                      headers={"Authorization": f"Bearer {token}"}, timeout=30)
        assert r.status_code in (201, 204)
        time.sleep(1.5)
        assert collector.drain() == []
    finally:
        _remove_container("nginx-scitags-off-container")
        try:
            os.remove(config_path)
        except FileNotFoundError:
            pass
        collector.close()
        httpd.shutdown()
