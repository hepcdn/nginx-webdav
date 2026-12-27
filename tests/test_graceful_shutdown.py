"""Graceful shutdown: the image stops with SIGQUIT and drains transfers.

A plain `podman stop` must let an in-flight upload finish (and be
checksummed) instead of cutting it off and leaving a truncated file at its
final path. WORKER_SHUTDOWN_TIMEOUT must emit `worker_shutdown_timeout`.
"""
import hashlib
import json
import os
import socket
import subprocess
import threading
import time

import httpx

from .util import assert_status


def _free_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _inspect(container: str, fmt: str) -> str:
    return subprocess.check_output(
        ["podman", "inspect", "--format", fmt, container], text=True
    ).strip()


def test_stop_drains_inflight_upload(
    build_container: None,
    oidc_mock_idp,
    wlcg_create_header: dict[str, str],
    tmp_path,
):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    os.chmod(data_dir, 0o1777)
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "openidc_iss": oidc_mock_idp.iss,
                "openidc_pubkey": oidc_mock_idp.public_key_pem,
                "openidc_client_id": "nginx1",
                "openidc_client_secret": "nginx1_secret",
                "public_client_id": "test_public_client_id",
            }
        )
    )

    port = _free_port()
    name = "nginx-unit-test-graceful"
    run = subprocess.run(
        [
            "podman", "run", "-d",
            "-p", f"{port}:8080",
            "-v", f"{config_path}:/etc/nginx/lua/config.json:ro",
            "-v", f"{data_dir}:/var/www/webdav:rw",
            "-e", "WORKER_SHUTDOWN_TIMEOUT=60s",
            "--name", name,
            "nginx-webdav",
        ],
        capture_output=True,
        text=True,
    )
    assert run.returncode == 0, run.stderr
    container_id = run.stdout.strip()
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.time() + 30
        healthy = False
        while time.time() < deadline:
            try:
                if httpx.get(f"{base}/webdav_health").status_code == 200:
                    healthy = True
                    break
            except httpx.TransportError:
                pass
            time.sleep(0.5)
        assert healthy, "server never became healthy"

        assert _inspect(container_id, "{{.Config.StopSignal}}") in (
            "SIGQUIT",
            "3",
        )
        main_conf = subprocess.check_output(
            ["podman", "exec", container_id, "cat", "/etc/nginx/conf.d/site.main"],
            text=True,
        )
        assert "worker_shutdown_timeout 60s;" in main_conf, main_conf

        # > 1 MiB on purpose (see AGENTS.md): send the first half, stop the
        # container while the upload is in flight, then send the rest.
        half = 1024 * 1024 + 17
        payload = os.urandom(2 * half)
        stop_started = threading.Event()
        stop_result: dict[str, float] = {}

        def stop_container():
            t0 = time.time()
            stop_started.set()
            # Default-ish stop timeout would SIGKILL a slow drain; give it
            # room so the test fails on a hang rather than on a kill.
            subprocess.run(
                ["podman", "stop", "-t", "60", container_id],
                capture_output=True,
            )
            stop_result["elapsed"] = time.time() - t0

        stopper = threading.Thread(target=stop_container)

        def body():
            yield payload[:half]
            # httpx asks for the next chunk only after the first one has
            # been written, so the server is now mid-request.
            time.sleep(1)
            stopper.start()
            stop_started.wait()
            time.sleep(2)
            yield payload[half:]

        response = httpx.put(
            f"{base}/webdav/drain.bin",
            headers=wlcg_create_header,
            content=body(),
            timeout=60,
        )
        assert_status(response, httpx.codes.CREATED)

        stopper.join(timeout=90)
        assert not stopper.is_alive(), "podman stop did not return"
        # A SIGKILL after the stop timeout would show as exit code 137.
        assert _inspect(container_id, "{{.State.Running}}") == "false"
        assert _inspect(container_id, "{{.State.ExitCode}}") == "0"
        assert stop_result["elapsed"] < 55

        stored = (data_dir / "drain.bin").read_bytes()
        assert len(stored) == len(payload)
        assert hashlib.sha256(stored).digest() == hashlib.sha256(payload).digest()
    finally:
        subprocess.run(["podman", "rm", "-f", container_id], capture_output=True)


def test_shutdown_timeout_unset_by_default(setup_server):
    # Unset means nginx's default (wait for transfers indefinitely).
    main_conf = subprocess.check_output(
        [
            "podman", "exec", setup_server.container_id,
            "cat", "/etc/nginx/conf.d/site.main",
        ],
        text=True,
    )
    assert "worker_shutdown_timeout" not in main_conf, main_conf
