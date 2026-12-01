"""Regression tests for the bulk-fixes branch.

Each test targets one of the issues fixed on this branch:

- #82  sink_to_file must not crash when a disk write fails
- #85  xattr helpers: setxattr error reporting, ENODATA, second xattr location
- #86  DEBUG=true must not add a stray server block on port 80
- #92  DELETE must refuse directories, including the storage root
- #89  /redirect must answer 404 (not 500) and must not match /redirectfoo
- #100 the image must not ship libuv-devel
"""
import subprocess

import httpx

from .util import assert_status


def _podman_exec(container_id: str, *cmd: str) -> str:
    """Run a command in the test container and return its stdout."""
    return subprocess.check_output(
        ["podman", "exec", "-i", container_id, *cmd], text=True
    )


def test_put_disk_full_is_clean_error(
    nginx_server: str,
    setup_server,
    wlcg_create_header: dict[str, str],
):
    # The storage tmpfs is 100M. Fill it so that a large PUT fails mid-write
    # (issue #82).
    fill = "/var/www/webdav/.fill.bin"
    target = "/var/www/webdav/diskfull.bin"
    _podman_exec(
        setup_server.container_id,
        "dd", "if=/dev/zero", f"of={fill}", "bs=1M", "count=95", "status=none",
    )
    try:
        body = (b"x" * (1024 * 1024) for _ in range(30))
        try:
            response = httpx.put(
                f"{nginx_server}/diskfull.bin",
                headers=wlcg_create_header,
                content=body,
                timeout=httpx.Timeout(60.0),
            )
            # If the client gets a response, it must be a proper error, not
            # an nginx error page or a partial success
            assert response.status_code == 500, response.text
            assert "failed to write" in response.text
        except httpx.HTTPError as e:
            # The client can be reset while the server stops reading the
            # body; the server-side state below is the real assertion
            print(f"client-side error during disk-full PUT: {e!r}")

        # The partial file must have been cleaned up by the error path.
        # Pre-fix the handler crashed on file:close() of nil (the write
        # result overwrote the file handle) and left the partial file in
        # place, visible in directory listings
        listing = _podman_exec(setup_server.container_id, "ls", "/var/www/webdav")
        assert "diskfull.bin" not in listing.split(), (
            "partial file left behind after disk-full PUT"
        )
    finally:
        _podman_exec(setup_server.container_id, "rm", "-f", fill)
        _podman_exec(setup_server.container_id, "rm", "-f", target)


def test_cksumutil_xattr_helpers(setup_server):
    # Unit-check the xattr helpers directly in the test container (issue
    # #85). Pre-fix code reports a missing xattr as an error, never reports
    # setxattr failures, and never reads the second xattr location.
    script = r"""
package.path = "/etc/nginx/lua/?.lua;" .. package.path
package.loaded["config"] = {data = {}}
local c = require("cksumutil")
local path = "/tmp/.xattr_unit_test.txt"
local f = assert(io.open(path, "w"))
f:write("hello xattr")
f:close()
local ok, err = pcall(function()
    -- a missing xattr is not an error
    local e1, v1 = c.getxattr(path, "user.nginx-webdav.adler32")
    assert(e1 == nil and v1 == nil,
        "missing xattr reported as error: " .. tostring(e1))
    -- a setxattr failure must be reported
    local e2 = c.setxattr("/nonexistent/.xattr_unit_target", "user.x", "y")
    assert(type(e2) == "string" and e2:find("Error"),
        "setxattr failure not reported: " .. tostring(e2))
    -- check_adler32 must find a value stored only in the second location
    assert(c.setxattr(path, "user.nginx-webdav.adler32", "cafebabe") == nil)
    local e3, v3 = c.check_adler32(path)
    assert(e3 == nil and v3 == "cafebabe",
        "second xattr location not checked: " .. tostring(e3) .. " " .. tostring(v3))
end)
os.remove(path)
assert(ok, "xattr helper unit test failed: " .. tostring(err))
print("XATTR_OK")
"""
    out = _podman_exec(setup_server.container_id, "luajit", "-e", script)
    assert "XATTR_OK" in out


def test_debug_mode_no_stray_server(setup_server):
    # The test server runs with DEBUG=true (issue #86): the generated
    # site.conf must contain exactly one server block, and there must be no
    # listener on port 80 inside the container.
    conf = _podman_exec(
        setup_server.container_id, "cat", "/etc/nginx/conf.d/site.conf"
    )
    assert conf.count("server {") == 1, conf
    assert "error_log stderr info;" in conf, conf
    # DEBUG is verbose logging only. Disabling the Lua bytecode cache is a
    # separate, explicit knob (LUA_CODE_CACHE=off): the cache must stay on
    # under DEBUG so per-worker Lua state survives across requests.
    assert "lua_code_cache off;" not in conf, conf

    base = setup_server.hosturl.rsplit("/webdav", 1)[0]
    response = httpx.get(f"{base}/webdav_health")
    assert_status(response, httpx.codes.OK)
    assert "OK -1" not in response.text

    tcp = _podman_exec(
        setup_server.container_id, "cat", "/proc/net/tcp", "/proc/net/tcp6"
    )
    listening = set()
    for line in tcp.splitlines():
        parts = line.split()
        # /proc/net/tcp rows: sl local_address rem_address st ...
        if len(parts) >= 4 and parts[3] == "0A":  # 0A = LISTEN
            listening.add(int(parts[1].rsplit(":", 1)[1], 16))
    assert 80 not in listening, f"unexpected listener on port 80: {sorted(listening)}"


def test_lua_code_cache_off_knob():
    # LUA_CODE_CACHE=off is the explicit opt-in for `lua_code_cache off`
    # (live Lua editing). It must emit the directive on its own — DEBUG
    # alone does not (asserted by test_debug_mode_no_stray_server on the
    # main fixture) — and the server must still answer health while the
    # cache is off: modules re-require per request and config self-loads.
    import socket
    import time

    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    name = "nginx-unit-test-codecache"
    run = subprocess.run(
        [
            "podman", "run", "-d",
            "-p", f"{port}:8080",
            "--tmpfs", "/var/www/webdav:rw,size=10M,mode=1777",
            "-e", "LUA_CODE_CACHE=off",
            "--name", name,
            "nginx-webdav",
        ],
        capture_output=True,
        text=True,
    )
    assert run.returncode == 0, run.stderr
    container_id = run.stdout.strip()
    try:
        conf = ""
        response = None
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                response = httpx.get(f"http://127.0.0.1:{port}/webdav_health")
                if response.status_code == 200:
                    conf = _podman_exec(
                        container_id, "cat", "/etc/nginx/conf.d/site.conf"
                    )
                    break
            except httpx.TransportError:
                pass
            time.sleep(0.5)
        assert response is not None and response.status_code == 200, (
            "server never became healthy with LUA_CODE_CACHE=off"
        )
        assert "lua_code_cache off;" in conf, conf
        # DEBUG is unset here: the knob must be independent of the log level
        assert "error_log stderr warn;" in conf, conf
    finally:
        subprocess.run(
            ["podman", "rm", "-f", container_id], capture_output=True
        )


def test_delete_directory_refused(
    nginx_server: str,
    setup_server,
    wlcg_modify_header: dict[str, str],
):
    # Recursive collection deletion is not implemented, so DELETE on a
    # directory must be refused rather than silently removing it (issue #92)
    _podman_exec(
        setup_server.container_id, "mkdir", "-p", "/var/www/webdav/test_del_dir"
    )
    response = httpx.delete(
        f"{nginx_server}/test_del_dir/", headers=wlcg_modify_header
    )
    assert_status(response, httpx.codes.FORBIDDEN)
    assert "cannot delete a directory" in response.text
    listing = _podman_exec(setup_server.container_id, "ls", "/var/www/webdav")
    assert "test_del_dir" in listing.split()

    # The storage root is protected as well
    response = httpx.delete(f"{nginx_server}/", headers=wlcg_modify_header)
    assert_status(response, httpx.codes.FORBIDDEN)

    # Plain files can still be deleted
    path = f"{nginx_server}/test_del_file.txt"
    response = httpx.put(
        path, headers=wlcg_modify_header, content="delete me"
    )
    assert_status(response, httpx.codes.CREATED)
    response = httpx.delete(path, headers=wlcg_modify_header)
    assert_status(response, httpx.codes.NO_CONTENT)
    _podman_exec(
        setup_server.container_id, "rmdir", "/var/www/webdav/test_del_dir"
    )


def test_redirect_missing_file_is_404(nginx_server: str, wlcg_read_header):
    # A file that is neither local nor on any peer is a 404, not a 500
    # (issue #89). Pre-fix, a server without a cluster token answered
    # "No bearer token found" with 500
    base = nginx_server.rsplit("/webdav", 1)[0]
    response = httpx.get(
        f"{base}/redirect/definitely_missing_file.txt",
        headers=wlcg_read_header,
        follow_redirects=False,
    )
    assert_status(response, httpx.codes.NOT_FOUND)


def test_redirect_does_not_match_sibling_prefix(
    nginx_server: str,
    setup_server,
    wlcg_read_header,
):
    # /redirectfoo must not be treated as /redirect + "foo" (issue #89):
    # pre-fix it would stat a sibling of the storage root and redirect to it
    _podman_exec(setup_server.container_id, "mkdir", "-p", "/var/www/webdavfoo")
    _podman_exec(
        setup_server.container_id,
        "sh", "-c", "echo sneaky > /var/www/webdavfoo/sneaky.txt",
    )
    try:
        base = nginx_server.rsplit("/webdav", 1)[0]
        response = httpx.get(
            f"{base}/redirectfoo/sneaky.txt",
            headers=wlcg_read_header,
            follow_redirects=False,
        )
        assert_status(response, httpx.codes.NOT_FOUND)

        # A genuine redirect still works for a local file
        _podman_exec(
            setup_server.container_id,
            "sh", "-c", "echo hi > /var/www/webdav/redirectme.txt",
        )
        response = httpx.get(
            f"{base}/redirect/redirectme.txt",
            headers=wlcg_read_header,
            follow_redirects=False,
        )
        assert_status(response, httpx.codes.TEMPORARY_REDIRECT)
        assert response.headers["location"] == "/webdav/redirectme.txt"
    finally:
        _podman_exec(setup_server.container_id, "rm", "-rf", "/var/www/webdavfoo")
        _podman_exec(
            setup_server.container_id, "rm", "-f", "/var/www/webdav/redirectme.txt"
        )


def test_image_has_no_libuv_devel(build_container: None):
    # The runtime image does not need libuv headers (issue #100)
    result = subprocess.run(
        ["podman", "run", "--rm", "nginx-webdav", "rpm", "-q", "libuv-devel"],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0, (
        f"libuv-devel should not be installed: {result.stdout}"
    )
    # The libuv runtime library is still available
    result = subprocess.run(
        ["podman", "run", "--rm", "nginx-webdav", "rpm", "-q", "libuv"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"libuv should still be installed: {result.stderr}"
