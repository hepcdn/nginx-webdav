"""Tests for per-user file ownership (operator mapfile: sub -> identity).

Design: docs/design/per-user-file-ownership.md

The POSIX identities HEPCDN may assume are exactly the rows of the
operator-maintained mapfile (keyed by the IdP-assigned `sub`) plus the one
default user declared in config.json — token contents never select an
identity. Reads fail open for any token the configured issuer signed (as
the mapped user, or the default user when the sub is not listed); writes
fail closed: only an explicitly mapped sub may change state, and the
shared default identity never does. uid 0 is never a target. The resolved
numeric set is enforced at the syscall gate in as_user.c (the C harness
run by test_c_module_unit_tests covers the gate itself).
"""

import socket
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Iterable
from urllib.parse import urlparse

import httpx
import pytest

from .conftest import (
    MockIdP,
    ServerInstance,
    USERMAP_BASE,
    _podman_write_text,
    _start_usermapped_server,
)

WRITE_SCOPE = "openid offline_access storage.read:/ storage.create:/ storage.modify:/"

TESTUSER = (10001, 10001)
TESTUSER2 = (10002, 10002)
# Primary gid (20003) differs from the uid (10003): used to prove that the
# mapped user's group is set independently of the uid (numeric mapfile row).
TESTUSER3 = (10003, 20003)


def _uid_gid(container_id: str, relpath: str) -> tuple[int, int]:
    out = subprocess.check_output(
        [
            "podman",
            "exec",
            container_id,
            "stat",
            "-c",
            "%u %g",
            f"/var/www/webdav/{relpath}",
        ]
    ).decode().strip()
    uid, gid = out.split()
    return int(uid), int(gid)


def _exists(container_id: str, relpath: str) -> bool:
    return (
        subprocess.run(
            ["podman", "exec", container_id, "test", "-e", f"/var/www/webdav/{relpath}"]
        ).returncode
        == 0
    )


def _mkdir(container_id: str, relpath: str, uid: int, gid: int, mode: str):
    subprocess.check_call(
        [
            "podman",
            "exec",
            container_id,
            "bash",
            "-c",
            f"mkdir -p /var/www/webdav/{relpath} && "
            f"chown {uid}:{gid} /var/www/webdav/{relpath} && "
            f"chmod {mode} /var/www/webdav/{relpath}",
        ],
        stdout=subprocess.DEVNULL,
    )


def _headers(
    idp: MockIdP,
    sub: str,
    name: str | None = None,
    preferred_username: str | None = None,
) -> dict[str, str]:
    """Bearer token whose POSIX identity is decided by `sub` and nothing else.

    Tests pass deliberately misleading name/preferred_username claims: no
    claim other than `sub` may influence the identity anymore.
    """
    return {
        "Authorization": "Bearer "
        + idp.make_wlcg_token(
            WRITE_SCOPE,
            sub=sub,
            client_id="user123",
            name=name,
            preferred_username=preferred_username,
        )
    }


# ---------------------------------------------------------------------------
# Mapped subs: full read/write as their named identity
# ---------------------------------------------------------------------------


def test_put_file_owned_by_mapped_user(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # sub-alice is a mapfile row -> testuser, no matter what other claims
    # the token carries.
    headers = _headers(
        oidc_mock_idp, "sub-alice", name="testuser2", preferred_username="ghostname"
    )
    headers["Want-Digest"] = "adler32"
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_file.txt",
        headers=headers,
        content=b"ownership test data",
    )
    assert r.status_code == 201, r.text
    # The adler32 digest must still be computed on the new write path
    assert r.headers.get("Digest", "").startswith("adler32="), dict(r.headers)
    assert _uid_gid(usermapped_server.container_id, "um_file.txt") == TESTUSER


def test_put_creates_directories_as_user(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    r = httpx.put(
        f"{usermapped_server.hosturl}/umdir/sub/file.txt",
        headers=_headers(oidc_mock_idp, "sub-alice"),
        content=b"nested",
    )
    assert r.status_code == 201, r.text
    assert _uid_gid(usermapped_server.container_id, "umdir") == TESTUSER
    assert _uid_gid(usermapped_server.container_id, "umdir/sub") == TESTUSER
    assert _uid_gid(usermapped_server.container_id, "umdir/sub/file.txt") == TESTUSER


def test_created_directories_use_mapped_group(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # Numeric mapfile row: uid 10003, gid 20003 (testuser3's account,
    # resolved without NSS). Every created directory (and the file) must be
    # owned by the mapped user AND by the mapped group. This proves the
    # egid switch is independent of the euid switch (a bug that set the gid
    # to the uid, or left it as the worker's gid 0, would fail here).
    r = httpx.put(
        f"{usermapped_server.hosturl}/umgrp/a/b/file.txt",
        headers=_headers(oidc_mock_idp, "sub-mixed"),
        content=b"grp",
    )
    assert r.status_code == 201, r.text
    assert _uid_gid(usermapped_server.container_id, "umgrp") == TESTUSER3
    assert _uid_gid(usermapped_server.container_id, "umgrp/a") == TESTUSER3
    assert _uid_gid(usermapped_server.container_id, "umgrp/a/b") == TESTUSER3
    assert _uid_gid(usermapped_server.container_id, "umgrp/a/b/file.txt") == TESTUSER3


def test_delete_foreign_file_rejected(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # bob owns a 0700 directory and writes a file into it
    _mkdir(usermapped_server.container_id, "umpriv2", *TESTUSER2, "700")
    r = httpx.put(
        f"{usermapped_server.hosturl}/umpriv2/secret.txt",
        headers=_headers(oidc_mock_idp, "sub-bob"),
        content=b"secret",
    )
    assert r.status_code == 201, r.text
    assert _uid_gid(usermapped_server.container_id, "umpriv2/secret.txt") == TESTUSER2

    # alice (a *mapped* user, not some stray token) cannot delete it: no
    # write permission on the directory — DAC is enforced per identity.
    r = httpx.delete(
        f"{usermapped_server.hosturl}/umpriv2/secret.txt",
        headers=_headers(oidc_mock_idp, "sub-alice"),
    )
    assert r.status_code == 403, r.text
    assert _exists(usermapped_server.container_id, "umpriv2/secret.txt")

    # bob can delete his own file
    r = httpx.delete(
        f"{usermapped_server.hosturl}/umpriv2/secret.txt",
        headers=_headers(oidc_mock_idp, "sub-bob"),
    )
    assert r.status_code == 204, r.text
    assert not _exists(usermapped_server.container_id, "umpriv2/secret.txt")


def test_tpc_copy_owned_by_mapped_user(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP, tpc_source: str
):
    # TPC COPY goes through the same owner-aware sink as PUT: both the
    # destination directory it creates and the file must be owned by the
    # mapped user.
    headers = _headers(oidc_mock_idp, "sub-alice")
    headers["Source"] = f"{tpc_source}/hello.txt"
    headers["TransferHeaderAuthorization"] = "Bearer opensesame"
    r = httpx.request(
        "COPY", f"{usermapped_server.hosturl}/tpcdst/tpc_um.txt", headers=headers
    )
    assert r.status_code == 202, r.text
    assert r.text.splitlines()[-1] == "success: Created", r.text
    assert _uid_gid(usermapped_server.container_id, "tpcdst") == TESTUSER
    assert _uid_gid(usermapped_server.container_id, "tpcdst/tpc_um.txt") == TESTUSER


def test_checksum_xattr_written_as_owner(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # The adler32 checksum xattr is persisted after the write; verify it is
    # present on the file and carries exactly the digest reported to the
    # client. (That it is written with the mapped user's credentials rather
    # than the root worker's is pinned down by the as_user.c unit tests:
    # the setxattr there is denied for files the mapped user cannot write.)
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_xattr.txt",
        headers={**_headers(oidc_mock_idp, "sub-alice"), "Want-Digest": "adler32"},
        content=b"ownership test data",
    )
    assert r.status_code == 201, r.text
    digest = r.headers["Digest"].removeprefix("adler32=")
    out = subprocess.check_output(
        [
            "podman",
            "exec",
            usermapped_server.container_id,
            "/usr/local/openresty/luajit/bin/luajit",
            "-e",
            "\n".join(
                [
                    "local ffi = require 'ffi'",
                    "ffi.cdef[[int getxattr(const char*,const char*,void*,size_t);]]",
                    "local b = ffi.new('char[64]')",
                    "local n = ffi.C.getxattr('/var/www/webdav/um_xattr.txt',",
                    "    'user.nginx-webdav.adler32', b, 63)",
                    "if n < 0 then os.exit(1) end",
                    "print(ffi.string(b, n))",
                ]
            ),
        ]
    ).decode().strip()
    assert out == digest, f"xattr {out!r} != digest {digest!r}"


# ---------------------------------------------------------------------------
# Unmapped subs: reads fail open (as the default user), writes fail closed
# ---------------------------------------------------------------------------


def test_claims_cannot_select_identity(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # Regression for the removed claim mode: a token that *names* a real
    # local account in name/preferred_username but whose sub is not a
    # mapfile row must never act as that account.
    headers = _headers(
        oidc_mock_idp, "sub-not-in-map", name="testuser", preferred_username="testuser"
    )
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_claim.txt", headers=headers, content=b"ghost"
    )
    assert r.status_code == 403, r.text
    assert not _exists(usermapped_server.container_id, "um_claim.txt")


def test_unmapped_sub_write_denied(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_ghost.txt",
        headers=_headers(oidc_mock_idp, "sub-stranger"),
        content=b"not listed",
    )
    assert r.status_code == 403, r.text
    assert not _exists(usermapped_server.container_id, "um_ghost.txt")


def test_unmapped_sub_can_read(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # Fail-open reads: any token the issuer signed may read — as the
    # default user. (The read path's byte serving is still the root nginx
    # core in phase 1; the metadata side of fail-open is covered by
    # test_default_user_read_skips_checksum_write.)
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_read.txt",
        headers=_headers(oidc_mock_idp, "sub-alice"),
        content=b"readable by all for now",
    )
    assert r.status_code == 201, r.text
    r = httpx.get(
        f"{usermapped_server.hosturl}/um_read.txt",
        headers=_headers(oidc_mock_idp, "sub-stranger", name="root"),
    )
    assert r.status_code == 200, r.text
    assert r.content == b"readable by all for now"


def test_root_row_dropped_and_default_never_writes(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # The fixture mapfile contains a uid-0 row: uid 0 is never a target, so
    # the row is dropped at load and its sub lands on the read-only default
    # user — writing must be refused, and nothing may land owned by root.
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_root.txt",
        headers=_headers(oidc_mock_idp, "sub-root"),
        content=b"root",
    )
    assert r.status_code == 403, r.text
    assert not _exists(usermapped_server.container_id, "um_root.txt")


def test_unresolvable_row_falls_to_default(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # sub-ghost names a nonexistent account: the row is skipped with a
    # warning at load (an LDAP blip must not brick the server) and its
    # tokens behave like any unmapped sub — read yes, write no.
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_gsrc.txt",
        headers=_headers(oidc_mock_idp, "sub-alice"),
        content=b"data",
    )
    assert r.status_code == 201, r.text
    r = httpx.get(
        f"{usermapped_server.hosturl}/um_gsrc.txt",
        headers=_headers(oidc_mock_idp, "sub-ghost"),
    )
    assert r.status_code == 200, r.text
    r = httpx.put(
        f"{usermapped_server.hosturl}/um_ghostwrite.txt",
        headers=_headers(oidc_mock_idp, "sub-ghost"),
        content=b"x",
    )
    assert r.status_code == 403, r.text
    assert not _exists(usermapped_server.container_id, "um_ghostwrite.txt")


def test_tpc_copy_unmapped_denied(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP, tpc_source: str
):
    # TPC COPY is a write: fail-closed applies to it too.
    headers = _headers(oidc_mock_idp, "sub-stranger")
    headers["Source"] = f"{tpc_source}/hello.txt"
    r = httpx.request(
        "COPY", f"{usermapped_server.hosturl}/tpcdst/tpc_ghost.txt", headers=headers
    )
    assert r.status_code == 403, r.text
    assert not _exists(usermapped_server.container_id, "tpcdst/tpc_ghost.txt")


def test_default_user_read_skips_checksum_write(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # A pre-existing file (no checksum xattr) read by a fail-open
    # (default-user) token: the digest is computed on the fly and returned,
    # but the checksum-xattr backfill — a write — is skipped rather than
    # attempted under the read-only identity.
    subprocess.check_call(
        [
            "podman",
            "exec",
            usermapped_server.container_id,
            "bash",
            "-c",
            "echo legacy-data > /var/www/webdav/um_legacy.txt && "
            "chmod 644 /var/www/webdav/um_legacy.txt",
        ],
        stdout=subprocess.DEVNULL,
    )
    r = httpx.get(
        f"{usermapped_server.hosturl}/um_legacy.txt",
        headers={**_headers(oidc_mock_idp, "sub-stranger"), "Want-Digest": "adler32"},
    )
    assert r.status_code == 200, r.text
    assert r.headers.get("Digest", "").startswith("adler32="), dict(r.headers)
    rc = subprocess.run(
        [
            "podman",
            "exec",
            usermapped_server.container_id,
            "getfattr",
            "-n",
            "user.nginx-webdav.adler32",
            "/var/www/webdav/um_legacy.txt",
        ],
        capture_output=True,
    )
    assert rc.returncode != 0 or b"adler32" not in rc.stdout, (
        "a read by the default user persisted a checksum xattr "
        "(writes must fail closed)"
    )


def test_put_into_foreign_directory_rejected(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # A 0700 directory owned by testuser2: testuser must not be able to
    # create files inside it
    _mkdir(usermapped_server.container_id, "umpriv", *TESTUSER2, "700")
    r = httpx.put(
        f"{usermapped_server.hosturl}/umpriv/f.txt",
        headers=_headers(oidc_mock_idp, "sub-alice"),
        content=b"forbidden",
    )
    assert r.status_code == 403, r.text
    assert not _exists(usermapped_server.container_id, "umpriv/f.txt")


def test_put_to_broken_symlink_not_found(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # ENOENT on the write path maps to 404 (was: always 500 before this
    # feature): a symlinked directory component that points at a missing
    # path makes the (mapped user's) open() fail with ENOENT rather than
    # a permission error.
    subprocess.check_call(
        [
            "podman",
            "exec",
            usermapped_server.container_id,
            "bash",
            "-c",
            "ln -s /does/not/exist /var/www/webdav/umbroken",
        ],
        stdout=subprocess.DEVNULL,
    )
    r = httpx.put(
        f"{usermapped_server.hosturl}/umbroken/f.txt",
        headers=_headers(oidc_mock_idp, "sub-alice"),
        content=b"broken",
    )
    assert r.status_code == 404, f"{r.status_code}: {r.text}"
    assert not _exists(usermapped_server.container_id, "umbroken/f.txt")


def test_feature_disabled_stays_root(setup_server: ServerInstance, oidc_mock_idp: MockIdP):
    # The shared session server has no user_mapping (and no mapfile):
    # behavior is the legacy one byte-for-byte — file I/O as the worker's
    # own identity. (testuser does not even exist in that container, which
    # also proves nothing is consulted.)
    r = httpx.put(
        f"{setup_server.hosturl}/legacy_file.txt",
        headers=_headers(oidc_mock_idp, "sub-alice", name="testuser"),
        content=b"legacy",
    )
    assert r.status_code == 201, r.text
    assert _uid_gid(setup_server.container_id, "legacy_file.txt") == (0, 0)


# ---------------------------------------------------------------------------
# Mapfile lifecycle: health visibility, hot reload, degraded modes
# ---------------------------------------------------------------------------


def test_health_reports_mapping(usermapped_server: ServerInstance):
    body = httpx.get(f"http://localhost:{usermapped_server.port}/webdav_health").text
    # 3 effective rows (alice, bob, mixed): the root and ghost rows are
    # dropped at load; ages are reported, not booleans.
    assert "mapping: ok 3 entries" in body, body
    assert "default_uid 65534" in body, body


def test_mapfile_hot_reload(usermapped_server: ServerInstance, oidc_mock_idp: MockIdP):
    # Adding a row to the mapfile takes effect without a restart (mapfile
    # changes are rare by policy, so a timer — not fsnotify — is the sync
    # point).
    headers = _headers(oidc_mock_idp, "sub-carol")
    r = httpx.put(
        f"{usermapped_server.hosturl}/hr_carol.txt", headers=headers, content=b"carol"
    )
    assert r.status_code == 403, "sub-carol must start unmapped"
    updated = USERMAP_BASE.replace(
        '{ "sub": "sub-ghost", "user": "nosuchaccount" }',
        '{ "sub": "sub-ghost", "user": "nosuchaccount" },\n'
        '    { "sub": "sub-carol", "user": "testuser2" }',
    )
    try:
        _podman_write_text(
            usermapped_server.container_id, "/etc/nginx/usermap.json", updated
        )
        deadline = time.monotonic() + 15
        ok = False
        while time.monotonic() < deadline:
            time.sleep(0.5)
            r = httpx.put(
                f"{usermapped_server.hosturl}/hr_carol.txt",
                headers=headers,
                content=b"carol",
            )
            if r.status_code == 201:
                ok = True
                break
        assert ok, "adding a mapfile row never took effect"
        assert _uid_gid(usermapped_server.container_id, "hr_carol.txt") == TESTUSER2
    finally:
        _podman_write_text(
            usermapped_server.container_id, "/etc/nginx/usermap.json", USERMAP_BASE
        )


def test_corrupt_mapfile_keeps_last_known_good(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # A typo'd mapfile must not black out the facility: the last known good
    # table keeps serving (mapped writes keep working) and health says so,
    # with the age of the frozen table.
    try:
        _podman_write_text(
            usermapped_server.container_id, "/etc/nginx/usermap.json", "{{{ not json"
        )
        # reload_interval is 2s; give the timer a few ticks
        deadline = time.monotonic() + 15
        degraded = False
        while time.monotonic() < deadline:
            time.sleep(0.5)
            body = httpx.get(
                f"http://localhost:{usermapped_server.port}/webdav_health"
            ).text
            if "mapping: last_ok" in body:
                degraded = True
                break
        assert degraded, "health never reported the broken reload"
        # Mapped writes still work from the frozen table...
        r = httpx.put(
            f"{usermapped_server.hosturl}/lkg_alice.txt",
            headers=_headers(oidc_mock_idp, "sub-alice"),
            content=b"last known good",
        )
        assert r.status_code == 201, r.text
        assert _uid_gid(usermapped_server.container_id, "lkg_alice.txt") == TESTUSER
        # ...and fail-open reads serve too.
        r = httpx.get(
            f"{usermapped_server.hosturl}/lkg_alice.txt",
            headers=_headers(oidc_mock_idp, "sub-stranger"),
        )
        assert r.status_code == 200, r.text
    finally:
        _podman_write_text(
            usermapped_server.container_id, "/etc/nginx/usermap.json", USERMAP_BASE
        )
        # wait for recovery so later tests see a clean table
        deadline = time.monotonic() + 15
        recovered = False
        while time.monotonic() < deadline:
            time.sleep(0.5)
            body = httpx.get(
                f"http://localhost:{usermapped_server.port}/webdav_health"
            ).text
            if "mapping: ok" in body:
                recovered = True
                break
        assert recovered, "mapfile never recovered after restore"


def test_startup_fails_closed_on_broken_mapfile(
    build_container: None, oidc_mock_idp: MockIdP
):
    # With the feature enabled, an unparsable mapfile must make the server
    # refuse to serve identities: either the worker dies at init (the
    # container never comes up — the fixture helper raises) or, if the
    # nginx master survives the init error, every request that needs an
    # identity must fail closed (500, loudly flagged on health). Serving
    # with a partial identity set is the one outcome that must never
    # happen.
    gen = _start_usermapped_server(
        oidc_mock_idp,
        container_name="nginx-usermap-broken",
        user_mapping={"default_uid": 65534, "default_gid": 65534},
        mapfile_text="{{{ this is not JSON",
        cfg_name="config-usermap-broken.json",
        mapfile_name="usermap-broken.json",
        accounts=[("testuser", 10001, 10001)],
        start_port=8495,
        # the healthy-state marker can never appear here; don't wait on it
    )
    try:
        inst = next(gen)
    except RuntimeError:
        return  # never served: hard fail-closed, exactly as intended
    try:
        body = httpx.get(f"http://localhost:{inst.port}/webdav_health").text
        assert "mapping: NOT LOADED" in body, body
        r = httpx.put(
            f"{inst.hosturl}/broken.txt",
            headers=_headers(oidc_mock_idp, "sub-alice"),
            content=b"x",
        )
        assert r.status_code == 500, f"{r.status_code}: {r.text}"
        assert not _exists(inst.container_id, "broken.txt")
    finally:
        gen.close()


# ---------------------------------------------------------------------------
# Failure-path ownership discipline
# ---------------------------------------------------------------------------


def _put_abort_mid_body(url: str, headers: dict[str, str], sent: int, declared: int):
    """Open a raw connection, send a PUT declaring `declared` bytes, send
    only `sent` bytes, then close the connection (the server sees a client
    abort mid-transfer)."""
    parts = urlparse(url)
    host, port = parts.hostname, parts.port or 80
    body = b"x" * sent
    req = (
        f"PUT {parts.path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Content-Length: {declared}\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        + "\r\n"
    )
    sock = socket.create_connection((host, port))
    sock.sendall(req.encode() + body)
    sock.close()


def _wait_for_log(container_id: str, marker: str, timeout: float = 10.0) -> bool:
    """Poll the container log until `marker` appears (nginx logs to
    stderr; the log driver can lag)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["podman", "logs", container_id],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if marker.encode() in r.stdout:
            return True
        time.sleep(0.2)
    return False


def test_failed_upload_cleanup_runs_as_owner(
    usermapped_server: ServerInstance, oidc_mock_idp: MockIdP
):
    # A file the mapped user may OVERWRITE but not UNLINK: root-owned,
    # mode 0666, in the store root (mode 1777 = sticky, dir owned by
    # root, so testuser cannot unlink a root-owned file there). A failed
    # overwriting PUT must NOT make root delete the file: the cleanup runs
    # as the mapped user and is denied by the filesystem.
    relpath = "umcleanup_target.txt"
    subprocess.check_call(
        [
            "podman",
            "exec",
            usermapped_server.container_id,
            "bash",
            "-c",
            f"echo precious > /var/www/webdav/{relpath} && "
            f"chmod 0666 /var/www/webdav/{relpath}",
        ],
        stdout=subprocess.DEVNULL,
    )
    headers = _headers(oidc_mock_idp, "sub-alice")
    _put_abort_mid_body(
        f"{usermapped_server.hosturl}/{relpath}", headers, sent=8192, declared=65536
    )
    # Synchronize on the cleanup attempt reaching the error log: with the
    # mapped user's credentials the unlink is denied (errno 13) and logged.
    assert _wait_for_log(
        usermapped_server.container_id,
        f"failed to cleanup /var/www/webdav/{relpath}",
    ), "the cleanup attempt (as the mapped user) was never logged"
    # The root-owned file must still be there: a root-level os.remove
    # would have deleted it regardless of the mapped user's permissions.
    assert _exists(usermapped_server.container_id, relpath), (
        "a failed upload deleted a file the mapped user cannot unlink"
    )


class _TpcSourceHandler(BaseHTTPRequestHandler):
    """Minimal RFC 3230 source for TPC pull tests (local host port 8083)."""

    def do_GET(self):
        if self.path != "/hello.txt":
            self.send_response(404)
            self.end_headers()
            return
        data = b"Hello, world!"
        self.send_response(200)
        self.send_header("Content-type", "application/octet-stream")
        self.send_header("Content-length", str(len(data)))
        self.send_header("Digest", "adler32=205e048a")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def tpc_source() -> Iterable[str]:
    httpd = HTTPServer(("", 8083), _TpcSourceHandler)
    thread = Thread(target=httpd.serve_forever)
    thread.start()
    yield "http://host.docker.internal:8083"
    httpd.shutdown()
    thread.join()


def test_c_module_unit_tests(usermapped_server: ServerInstance):
    # Re-run the as_user.c unit tests (shipped in the image) in the running
    # runtime: the root mode proves the effective-uid/gid switch, the
    # allow-set gate (identities outside the operator's set — and uid 0 —
    # are refused before seteuid), path containment and the errno
    # convention; the nonroot mode proves the fail-closed guard for workers
    # without CAP_SETUID/CAP_SETGID.
    for mode in ("root", "nonroot"):
        r = subprocess.run(
            [
                "podman",
                "exec",
                usermapped_server.container_id,
                "/usr/local/bin/test_as_user",
                mode,
            ],
            capture_output=True,
        )
        assert r.returncode == 0, f"{mode} mode failed:\n{r.stdout.decode()}"
        assert b"0 failures" in r.stdout
