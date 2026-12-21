"""GET path with `aio threads`: reads larger than output_buffers (2 MiB) and
ranged reads across buffer boundaries must return the exact bytes."""
import hashlib
import os
import subprocess

import httpx

from .util import assert_status

SIZE = 5 * 1024 * 1024 + 123  # > 1 MiB (AGENTS.md) and spans 3 output buffers


def test_build_has_threads(setup_server):
    out = subprocess.run(
        ["podman", "exec", setup_server.container_id, "nginx", "-V"],
        capture_output=True,
        text=True,
    )
    # nginx -V prints the configure arguments to stderr
    assert "--with-threads" in out.stderr, out.stderr


def test_large_get_with_aio_threads(
    nginx_server: str,
    setup_server,
    wlcg_read_header: dict[str, str],
):
    payload = os.urandom(SIZE)
    # Write the file directly in the container so the test only exercises
    # the read path.
    subprocess.run(
        [
            "podman", "exec", "-i", setup_server.container_id,
            "dd", "of=/var/www/webdav/aio_read.bin", "bs=1M",
        ],
        input=payload,
        stderr=subprocess.DEVNULL,
        check=True,
    )

    response = httpx.get(
        f"{nginx_server}/aio_read.bin", headers=wlcg_read_header, timeout=60
    )
    assert_status(response, httpx.codes.OK)
    assert len(response.content) == SIZE
    assert hashlib.sha256(response.content).digest() == hashlib.sha256(payload).digest()

    # A range that starts inside the first 2 MiB buffer and ends in the third
    start, end = 2 * 1024 * 1024 - 10, 4 * 1024 * 1024 + 10
    headers = dict(wlcg_read_header, Range=f"bytes={start}-{end}")
    response = httpx.get(f"{nginx_server}/aio_read.bin", headers=headers, timeout=60)
    assert_status(response, httpx.codes.PARTIAL_CONTENT)
    assert response.content == payload[start : end + 1]
