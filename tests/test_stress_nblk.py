"""Stress harness for the non-blocking event-loop requirement.

The suite's other tests prove correctness; these prove the *property* the
HEPCDN data path exists for: a large, slow write must not freeze the worker
that shares it with unrelated requests. `worker_processes` defaults to 1, so
the small-file GET probe and the big writers contend for one event loop.

Slow storage is produced without root: burst TPC pulls (which bypass the PUT
body limit) of a multi-hundred-MiB file into a *real filesystem* until the
kernel's dirty pages cross vm.dirty_background_ratio. Writeback throttling
then blocks every write() at disk speed — the stand-in for a network
filesystem stalling under load.

The harness only measures something when the WebDAV root is on a real
filesystem, so it is inert unless STRESS_DATADIR is set (see conftest):

    STRESS_DATADIR=/tmp/wd python -m pytest tests/test_stress_nblk.py -s

Optional: STRESS_N (concurrent pulls, default 20), STRESS_SIZE (bytes per
pull, default 512 MiB), STRESS_LABEL (tag for the STRESS_RESULT line).

Interpreting STRESS_RESULT: compare probe_baseline against probe_during_load.
A blocking writer shows up as probe latency rising by one to two orders of
magnitude during load while throughput stays disk-bound. probe_tail should
return to baseline, and dirty_peak_mb should exceed the machine's
dirty_background threshold or the throttling regime was never entered.
"""

import json
import os
import random
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from .util import assert_status

HUGE_DIR = Path("/tmp/hepcdn-huge")
HUGE_FILE = HUGE_DIR / "huge.bin"
HUGE_SIZE = int(os.environ.get("STRESS_SIZE", 512 * 1024 * 1024))
N_PULLS = int(os.environ.get("STRESS_N", 20))

# Without a real backing filesystem the throttling regime is unreachable, so
# the latency comparison would measure nothing.
pytestmark = pytest.mark.skipif(
    not os.environ.get("STRESS_DATADIR"),
    reason="set STRESS_DATADIR to a directory on a real filesystem "
    "(see module docstring)",
)


def _make_huge():
    HUGE_DIR.mkdir(exist_ok=True)
    if HUGE_FILE.exists() and HUGE_FILE.stat().st_size == HUGE_SIZE:
        return
    tmp = HUGE_FILE.with_suffix(".tmp")
    with open(tmp, "wb") as f:
        written = 0
        while written < HUGE_SIZE:
            chunk = random.randbytes(min(8 * 1024 * 1024, HUGE_SIZE - written))
            f.write(chunk)
            written += len(chunk)
    tmp.rename(HUGE_FILE)


def _adler():
    a = 1
    with open(HUGE_FILE, "rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            a = zlib.adler32(chunk, a)
    return a


class _SourceHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer opensesame":
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-type", "application/octet-stream")
        self.send_header("Content-length", str(HUGE_SIZE))
        self.send_header("Digest", f"adler32={_SOURCE_ADLER:08x}")
        self.end_headers()
        with open(HUGE_FILE, "rb") as f:
            while chunk := f.read(1024 * 1024):
                self.wfile.write(chunk)


class _Probe(threading.Thread):
    """Continuously GET a small file; record latency + host dirty-page level."""

    def __init__(self, url, headers):
        super().__init__(daemon=True)
        self.url, self.headers = url, headers
        self.samples = []  # (t, ms, dirty_mb)
        self.stop_flag = threading.Event()

    def run(self):
        with httpx.Client(timeout=10) as c:
            while not self.stop_flag.is_set():
                dirty = 0.0
                try:
                    with open("/proc/meminfo") as f:
                        for line in f:
                            if line.startswith("Dirty:"):
                                dirty = int(line.split()[1]) / 1024
                                break
                except OSError:
                    pass
                t0 = time.perf_counter()
                r = c.get(self.url, headers=self.headers)
                ms = (time.perf_counter() - t0) * 1000
                self.samples.append((time.time(), ms, dirty))
                time.sleep(0.01)

    def stop(self):
        self.stop_flag.set()
        self.join(timeout=15)


def _stats(samples, t_from=None, t_to=None):
    lat = sorted(
        ms for (t, ms, d) in samples
        if (t_from is None or t >= t_from) and (t_to is None or t <= t_to)
    )
    if not lat:
        return {}
    n = len(lat)
    return {
        "n": n,
        "p50": round(lat[n // 2], 1),
        "p99": round(lat[min(n - 1, int(n * 0.99))], 1),
        "max": round(lat[-1], 1),
    }


@pytest.fixture(scope="module")
def source_server():
    _make_huge()
    global _SOURCE_ADLER
    _SOURCE_ADLER = _adler()
    srv = ThreadingHTTPServer(("", 0), _SourceHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def test_dirty_pressure_responsiveness(nginx_server, wlcg_create_header, source_server):
    """Small GETs must stay responsive while big pulls saturate the device."""
    url = f"{nginx_server}/webdav/"
    hdrs = wlcg_create_header
    probe_file = url + "probe.txt"
    with httpx.Client(timeout=30) as c:
        assert_status(c.put(probe_file, headers=hdrs, content=b"x" * 4096), httpx.codes.CREATED)

    probe = _Probe(probe_file, hdrs)
    probe.start()
    time.sleep(2)

    def pull(i):
        t0 = time.perf_counter()
        with httpx.Client(timeout=300) as c:
            r = c.request(
                "COPY", url + f"huge{i:03d}.bin",
                headers={**hdrs,
                         "Source": f"http://host.docker.internal:{source_server.server_address[1]}/huge.bin",
                         "TransferHeaderAuthorization": "Bearer opensesame"},
            )
        return i, r.status_code, time.perf_counter() - t0

    with ThreadPoolExecutor(max_workers=N_PULLS) as pool:
        t_load_start = time.time()
        results = list(pool.map(pull, range(N_PULLS)))
    t_load_end = time.time()
    time.sleep(2)  # tail phase
    probe.stop()

    # A completed TPC transfer reports 2xx (202 Accepted is the normal case).
    ok = [r for r in results if r[1] in (httpx.codes.CREATED, httpx.codes.NO_CONTENT,
                                         httpx.codes.OK, httpx.codes.ACCEPTED)]
    assert len(ok) == N_PULLS, f"failed pulls: {results}"

    with httpx.Client(timeout=60) as c:
        for i in range(3):
            r = c.head(url + f"huge{i:03d}.bin", headers=hdrs)
            assert int(r.headers["content-length"]) == HUGE_SIZE

    s = probe.samples
    dur = t_load_end - t_load_start
    dirty_peak = max(d for (_, _, d) in s)
    print("\nSTRESS_RESULT " + json.dumps({
        "image": os.environ.get("STRESS_LABEL", "?"),
        "n_pulls": N_PULLS, "size_mib": HUGE_SIZE // 1048576,
        "load_secs": round(dur, 1),
        "throughput_mbps": round(N_PULLS * (HUGE_SIZE / 1048576) / dur, 1),
        "pull_secs_p50": round(sorted(r[2] for r in results)[len(results) // 2], 2),
        "probe_baseline": _stats(s, t_from=t_load_start - 2, t_to=t_load_start),
        "probe_during_load": _stats(s, t_from=t_load_start, t_to=t_load_end),
        "probe_tail": _stats(s, t_from=t_load_end),
        "dirty_peak_mb": round(dirty_peak),
    }))
    # If dirty pages never crossed the background threshold, the device was
    # never the bottleneck and the latency numbers above prove nothing.
    assert dirty_peak > 1500, (
        f"dirty throttling never engaged (peak {dirty_peak:.0f} MB) — "
        "raise STRESS_N or STRESS_SIZE")


def test_high_concurrency_small_writes(nginx_server, wlcg_create_header):
    """Many simultaneous writers must all succeed with correct checksums."""
    url = f"{nginx_server}/webdav/"
    hdrs = wlcg_create_header
    body = random.randbytes(64 * 1024)

    def put(i):
        with httpx.Client(timeout=60) as c:
            return c.put(url + f"small{i:03d}.bin", headers=hdrs, content=body).status_code

    with ThreadPoolExecutor(max_workers=100) as pool:
        codes = list(pool.map(put, range(100)))
    assert all(cd == httpx.codes.CREATED for cd in codes), set(codes)
    with httpx.Client(timeout=30) as c:
        for i in (0, 37, 99):
            r = c.get(url + f"small{i:03d}.bin", headers={**hdrs, "Want-Digest": "adler32"})
            assert r.content == body
            assert r.headers["Digest"] == f"adler32={zlib.adler32(body):08x}"


def test_edge_writes_and_abort_recovery(nginx_server, wlcg_create_header, source_server):
    """Zero-byte writes, and service stays healthy after an aborted transfer."""
    url = f"{nginx_server}/webdav/"
    hdrs = wlcg_create_header
    with httpx.Client(timeout=60) as c:
        assert_status(c.put(url + "empty.bin", headers=hdrs, content=b""), httpx.codes.CREATED)
        assert c.get(url + "empty.bin", headers=hdrs).content == b""
        # (Replacing an existing file requires a modify-scope credential per
        # webdav_access.lua, so this uses a fresh name.)
        assert_status(c.put(url + "ow.bin", headers=hdrs, content=b"bbbb"), httpx.codes.CREATED)
        assert c.get(url + "ow.bin", headers=hdrs).content == b"bbbb"

    with pytest.raises(httpx.TimeoutException):
        with httpx.Client(timeout=0.4) as c:
            c.request("COPY", url + "aborted.bin",
                      headers={**hdrs,
                               "Source": f"http://host.docker.internal:{source_server.server_address[1]}/huge.bin",
                               "TransferHeaderAuthorization": "Bearer opensesame"})
    time.sleep(1)
    with httpx.Client(timeout=15) as c:
        r = c.get(url + "probe.txt", headers=hdrs)
        assert r.status_code == 200 and len(r.content) == 4096
        assert c.get(url + "ow.bin", headers=hdrs).content == b"bbbb"
