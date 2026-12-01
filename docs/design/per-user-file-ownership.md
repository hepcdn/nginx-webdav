# Design: Per-User File Ownership (Token → Unix Account)

## Problem statement

All nginx workers run as root (`user root;` in `conf.d/default.conf`), so every
file the gateway creates is owned `root:root`, and the root worker can read
**any** file in the store regardless of POSIX permissions — access control is
currently JWT-scope only. HPC sites need file operations to happen as the unix
user identified by the authenticated token (or an account mapped from it), so
that:

- files are owned by the stage-out user (POSIX perms, group-writable dirs,
  quotas, later access via the normal HPC path all keep working);
- filesystem permissions become real per-user enforcement (403 from the disk,
  not just from the token's scope).

## Codebase constraints (verified against the current image)

- Workers run as root in the current deployment (real uid 0). The intended
  future deployment is a non-root worker with `CAP_SETUID`/`CAP_SETGID` in
  its effective set — the switch sequence works identically in both cases
  (verified; see "Non-root workers with capabilities" below). Only
  `seteuid`/`setegid` are used; `setuid` is never used.
- The upload/TPC sink (`fileutil.sink_to_file`) alternates between
  **yielding** socket reads (`http.get_client_body_reader`) and file writes in
  the worker coroutine — the central scheduling constraint (below).
- `ngx.pipe` in this OpenResty 1.31.8.1 build has **no** uid/gid/groups
  options (verified: `pipe.lua` only accepts `merge_stderr`, `buffer_size`,
  `environ`, timeouts), so "spawn a child as user X" cannot be delegated to
  the pipe module.
- `luaposix` 39 is already installed and provides `getpwnam` (verified:
  returns `{pw_name, pw_uid, pw_gid, ...}` or `nil`). `setuid`/`setgid` are
  *not* exported, but LuaJIT `ffi.C` exposes libc directly (the repo already
  uses raw FFI in `cksumutil.lua`).
- After `bearer_jwt_verify` in `webdav_access.lua`, the full claims of a
  **verified** token are available: `sub`, `name` (WLCG common JWT profile:
  username or email), `scope`. Only verified tokens are ever mapped — never
  client-supplied headers.

## Kernel-level requirement (verified empirically)

Linux checks DAC at `open()` time; `read()`/`write()` on an already-open fd
are **not** re-checked against credentials. Verified in the image: a process
switching to user B cannot open a `0600` file owned by user A (EACCES), but a
process that holds an fd opened as user A can keep reading/writing it after
switching back to root. So only the *open/metadata* syscalls
(`open`, `mkdir`, `unlink`, `rename`) need the user's identity — the worker
can stream the whole upload as root over a fd it opened as the mapped user.
This keeps adler32 computation (worker-side, over the bytes it pipes) and the
raw-socket response handling completely unchanged.

## Why a naive in-worker `seteuid()` is NOT safe — and why this design is

Nginx multiplexes many concurrent requests per worker **process** as
coroutines. If a Lua coroutine switches credentials and then **yields**
(socket read, flush, timer), another coroutine (a different user's request,
gossip, TPC, a timer) runs the same process with the switched credentials:
wrong ownership, spurious permission failures, cross-user interleaving.
This kills any design where the switch window spans a yield — e.g. switching
from Lua before the sink loop, or a helper that inherits the worker's event
loop.

Two safe shapes exist:

1. **A separate process** does the switched syscalls (fork + exec helper, or
   fork + `SCM_RIGHTS` fd passing back to the root worker). Correct, but pays
   ~1–3 ms fork/exec per open, and adds a second program to audit, deploy and
   keep in sync.
2. **An in-worker C module** whose every function is one straight-line C
   sequence: `validate → setegid → seteuid → one syscall → seteuid(0) →
   setegid(0) → return`. No allocation, no sleep, no event-loop re-entry —
   so a LuaJIT coroutine **cannot yield in the middle of the call**. The
   coroutine scheduler is preempted only at yield points, and there are none
   inside a C FFI frame; the switch window is therefore atomic with respect
   to every other request in the worker. Only *effective* credentials are
   switched (and always restored), so the worker's real uid/gid stay 0 for
   its whole lifetime: there is no state to get stuck in, even if a bug
   skipped a restore, the worker can never *become* the mapped user.

This design uses (2): a ~150-line auditable C file with four exported
functions, no state, no threads, no libc facilities beyond `open`/`mkdir`/
`unlink`/`rename`/`seteuid`/`setegid`.

### Why not pure FFI (no compiled module)?

Mechanically, pure FFI works: `ffi.C.setegid`/`ffi.C.seteuid`/`ffi.C.open`
are the same libc calls the C module makes, and a Lua-level sequence
(verified in the image) produces correctly owned files. The C module is
not about *being able to call C* — FFI does that — it is about which side
of the language boundary the switch window lives on:

- In the C module the whole sequence is **one C frame**: a LuaJIT
  coroutine cannot yield inside a C frame, so the window is atomic with
  respect to every other request *by construction*.
- In a Lua FFI sequence the window is five separate `ffi.C` calls with
  instruction boundaries between them. Verified in this build (OpenResty
  1.31.8.1): the scheduler does **not** preempt — a 3 s no-yield FFI loop
  pinned the worker and a concurrent request only ran after the loop
  finished (the looping coroutine observed none of its side effects). So
  a carefully written FFI sequence is safe *today*.
- But that is luck, not an invariant. Anything placed between the switch
  and the restore — a yielding `ngx.*`/`lua-resty` call, a `pcall`
  boundary, or any Lua error (string handling, an FFI misuse) unwinding
  past the restore line — leaks the switched identity for the rest of the
  worker's lifetime. In the C module the restore is inside the same C
  frame, unreachable from Lua errors, so state can never leak. Likewise,
  if a future OpenResty gains signal-based preemption of running Lua
  code, the FFI window silently becomes unsafe; the C window is immune.
- The fail-closed identity/capability guard, the path-containment check
  and the negated-errno convention also live in one machine-checkable
  place instead of being re-derived and code-reviewed in Lua.

The C module's cost is one `gcc -shared` line in a build that already
compiles OpenResty, zlib and luaposix — it adds no new class of artifact
to the image.

## Implementation

### 1. Identity mapping — `nginx/lua/usermap.lua` (new) + operator mapfile

Called from `webdav_access.lua` immediately after `bearer_jwt_verify`
succeeds. Opt-in: when `user_mapping` is absent or empty, `resolve()`
returns nil and all file I/O keeps running as the worker's own identity,
exactly like before.

**A token never selects a POSIX identity.** The identities HEPCDN may
ever assume are exactly:

- the rows of an operator-maintained **mapfile**, keyed by the verified
  `sub` claim (immutable, IdP-assigned), and
- the one **default identity** declared in config.json.

Anything that does not match a mapfile row (any other token the
configured issuer signed) acts as the default user. This supersedes the
original #113 design (in-config `sub → account` table, claim-based
`getpwnam` lookup, `on_missing`, `deny_uids`, `uid_range`, `fallback`);
those knobs existed to mitigate token-influenced identity selection —
removing the influence removes the need for them (see Decision log).

Config (`config.json`) — identity *policy*, changes rarely:

```json
"user_mapping": {
  "file": "/etc/nginx/lua/usermap.json",
  "default_uid": 2121,
  "default_gid": 2121,
  "reload_interval": 30
}
```

The mapfile is a **separate file** (not config.json): different change
cadence (operational data, not server config), and sites can run it
through their existing mapfile-distribution pipelines — it plays
grid-mapfile's role, with `sub` as the subject instead of DN. JSON with
whole-line `#` comment tolerance:

```json
{
  "entries": [
    { "sub": "https://iam.example.org/uid-12345", "user": "alice" },
    { "sub": "https://iam.example.org/uid-67890", "uid": 3001, "gid": 3001 }
  ]
}
```

- `user`/`group` names are resolved with NSS **at reload time only**;
  numeric `uid`/`gid` rows skip NSS entirely. The effective table is
  always numeric, so NSS never sits in the request path (sites with
  directory-service-backed NSS should use numbers).
- A row whose account does not resolve is skipped with a warning (its
  sub falls to the default user) — an LDAP blip must not brick the
  server. `uid 0` rows are always skipped (the 110ecaa rule: root is
  never an implicit identity, and here not an explicit one either).
- `default_uid`/`default_gid` are required and must not be 0: a site
  that wants "everyone is root" leaves the feature off entirely.

**Fail modes at the single door** (the token has already verified against
the configured issuer; bad signature / wrong issuer is 401/403 here and
never reaches the map):

| Token / state | Reads | Writes (PUT · DELETE · MOVE · COPY-TPC · MKCOL) |
|---|---|---|
| `sub` matches a resolved mapfile row | as the mapped user | as the mapped user |
| `sub` unmatched (or row was dropped at load) | as the default user | **403** |
| mapfile broken at runtime | last known good table keeps serving | same frozen table |

The default user is **read-only by construction**: every request that
resolves to it is denied on any write method. A shared-identity write
would defeat per-user attribution — the point of the whole feature — so
writes require a named row. (A future "public uploads" wedge would need
an explicit opt-in flag and its own design, not a silent reuse of the
default identity.)

**Event-loop discipline (role.md D5):** the request path is a pure hash
lookup against a frozen, numeric, per-worker table — zero syscalls per
request (no `stat`, no `getpwnam`, no shared dict). All file and NSS work
happens on a per-worker `ngx.timer.every` reload (`reload_interval`,
default 30 s): mapfile changes are rare *by policy*, so a timer is the
right sync point and fsnotify is the wrong complexity/cadence trade. A
reload is one `io.open` + read of a local, page-cached file per worker
per interval; folding even that into a helper thread is deferred to the
D5 thread-pool work. A failed reload keeps the **last known good** table
serving (a typo'd edit must not black out a facility) and records the
error on `/webdav_health` together with the age of the loaded table
(`mapping: ok 3 entries, default_uid 2121, age 12s` /
`mapping: last_ok …, error …` — the O4 convention: ages, not booleans).

**Startup fail-closed:** with the feature enabled, the mapfile must
exist, parse, and declare a non-root default identity, or `init_worker`
errors. The worker dies at init; if the nginx master outlives the crash
loop, every identity-dependent request still fails closed (500 "user map
is not loaded", health: `mapping: NOT LOADED`) — the one outcome the
design forbids is serving with a partial identity set. (The config block
being *absent* is not a failure: that is the feature being off, legacy
behavior byte-for-byte.)

**Requires `lua_code_cache on`** (the production default): the frozen
table lives in the worker's Lua VM. The entrypoint's `DEBUG=true` dev
mode turns the cache off and rebuilds VMs per request, so the feature
fails loudly (500 + health NOT LOADED) under it rather than silently.

**The C chokepoint:** at init and on every successful reload, the
resolved numeric set (all mapfile rows + the default) is registered with
`as_user.so` via `as_user_set_allowed`. Every switched syscall checks
the set before `seteuid`, and uid 0 is refused at registration and at
switch time. The gate is closed until registered — switched operations
require an explicit identity set, and the legacy (unmapped) path never
reaches them at all. The mapfile is the policy; the syscall gate is the
proof: even a future Lua bug cannot assume an identity the operator did
not name.

Result: `ngx.ctx.fs_owner = {uid, gid}` (nil = feature off) and
`ngx.ctx.fs_owner_writable` (true only for `map` provenance — or legacy
nil), consumed by the write paths and by checksum-xattr backfill on
reads (a read-only identity computes the digest but does not persist
it).

### 2. Privileged syscalls — `nginx/as_user.c` (new) + `nginx/lua/asuser.lua` (new)

`as_user.c` exports the switched syscalls below plus `as_user_set_allowed`,
each a single straight-line sequence as described above; all paths are
validated to stay under the configured
storage root (a `..` path segment is rejected — defense in depth on the
existing traversal fix). `as_user_set_allowed(pairs, n)` registers the
operator's identity set (flat uid,gid pairs); every switched call is
gated against it before `seteuid`, uid 0 is refused at registration and
at switch time, and the gate is closed until registration — policy in
Lua, proof at the syscall.
The C file is compiled into `as_user.so` during the image build (`gcc -O2 -Wall -Wextra -shared -fPIC`) and loaded by
`asuser.lua` via `ffi.load` (same FFI pattern as `cksumutil.lua`).
`nginx/test_as_user.c` unit-tests the module directly (effective-uid/gid
switch, allow-set gate, path containment, errno convention, fail-closed guard without
CAP_SETUID) and is compiled and run in the image build stage, so a
regression fails the build; the binary is also shipped to
`/usr/local/bin/test_as_user` and re-run by the pytest suite.

| Function | Used by |
|---|---|
| `as_user_mkdirp(uid, gid, root, path, mode)` | PUT/TPC parent dir creation (recursive; `EEXIST` tolerated for concurrent writers) |
| `as_user_open(uid, gid, root, path, flags, mode)` | PUT open-for-write (`0644`); `asuser.open_for_read` for the phase-2 read path |
| `as_user_unlink(uid, gid, root, path)` | DELETE |
| `as_user_rename(uid, gid, root, src, dst)` | reserved for MOVE |
| `as_user_setxattr(uid, gid, root, path, name, value, size, flags)` | adler32 checksum xattr persistence (write path + read-path backfill), so metadata writes are subject to the file's POSIX permissions |

`asuser.lua` wraps these: returns `(nil, errmsg, class)` on failure with
`class ∈ {forbidden, not_found, error}` mapped from `errno`
(EACCES/EPERM → `forbidden`, ENOENT → `not_found`). `write_fd`/`close_fd`
operate on the already-opened fd (no privilege change — the permissions
are fixed at open time). `as_user_write` loops until the whole buffer is
in: `write()` can return a short count on a regular file (typically just
before ENOSPC, or after an interrupting signal), and a short write that
is not retried would leave the adler32 xattr covering data that is not in
the file while the upload reports success. `as_user.so` is loaded lazily
on the first `asuser` call (every call site is on the mapped-owner path),
so a deployment without the library — feature disabled, or the README's
development workflow that mounts `./nginx/lua` into a prebuilt image —
never touches `ffi.load`.

### 3. Integration

- `fileutil.sink_to_file(file_path, reader, perfmarkers, owner)`: when
  `owner` is set, parent dirs and the file are opened via `asuser`
  (owned by the mapped user); data is then streamed by the root worker over
  the fd. The legacy root path is unchanged (including the existing
  `io.open` write-error handling, now checked properly). Third return value
  carries the error class for HTTP status mapping.
- `webdav_write_content.lua`: DELETE via `asuser.unlink` when mapped
  (EACCES → 403, ENOENT → 404, else 500); PUT sink errors map
  `forbidden` → 403, `not_found` → 404, else 500 (was: always 500).
- `webdav_tpc_content.lua` (COPY): passes `ngx.ctx.fs_owner` to the same
  sink.
- `conf.d/default.conf`: `lua_shared_dict usermap_cache 10m;`.
- `nginx.dockerfile`: builds and installs `as_user.so`.

### 4. Reads — phase split

- **Phase 1 (this change, write path only):** nginx core keeps serving
  GET/HEAD (alias + autoindex) as root. Any token with the read scope can
  still read any file — a locked-in, documented limitation (test
  `test_read_by_any_authenticated_user_phase1`).
- **Phase 2 (read path):** route GET/HEAD through `asuser.open_for_read` +
  `fstat` on the fd (metadata via `fstat` needs no privilege: the fd is
  already open); replace core `autoindex` with a listing generated as the
  mapped user (core autoindex as root is an enumeration leak — it lists
  every file in the tree to any read-scoped token). After this, read access
  is enforced by the filesystem per mapped user. Note: because root reads
  everything today, phase 2 will turn some currently-200 reads into 403 —
  that is the intent, but sites must be told.

## Group credentials

The switch sets **both** effective uid and effective gid (`setegid` before
`seteuid`), and — since the supplementary-groups review finding — drops
the worker's supplementary group list for the duration of the switched
call (`setgroups(0, NULL)`, captured on the first switch and restored on
every way out). The drop is required, not cosmetic: a root worker's group
0 is in its supplementary list, so without the drop every mapped user
could reach any group-root, group-writable path — the `chgrp 0` +
`chmod g=u` layout used by OpenShift-style storage and by this repo's own
Dockerfile. New files are owned `uid:primary_gid`; the worker's own
(unmapped) file I/O is unaffected because the list is restored after each
call. Setting the mapped user's *own* supplementary groups (FQAN →
`setgroups` via NSS) is a documented extension: it is the same
plumbing, and is only needed for group-writable dirs whose group is not
the user's primary group. Verified in the image that the drop/restore
round-trips correctly (unit test: a group-writable directory owned by the
worker's supplementary group is unreachable for the mapped user while the
switch is active, and the worker's groups are intact afterwards).

## Non-root workers with capabilities (empirically verified)

The intended future deployment runs the worker as a non-root user with the
Linux capabilities that allow changing user/groups (`CAP_SETUID`,
`CAP_SETGID`). Verified in the image (AlmaLinux 9, kernel 6.x):

- **How the worker gets the capabilities**: file capabilities on the binary
  — `setcap "cap_setuid+ep cap_setgid+ep" <nginx binary>` plus a non-root
  container user. The other mechanisms do *not* work (verified): a plain
  `execve` drops process capabilities (container `--cap-add` on the init
  process does not reach a non-root nginx), and a root master that
  `setuid()`s down to the worker uid loses them — `setuid(0→N)` **clears
  the permitted set** (the inheritable set is not merged into permitted),
  leaving the worker with zero capabilities.
- **The switch sequence is unchanged**: `setegid(G)` → `seteuid(U)` → one
  syscall → `seteuid(worker)` → `setegid(worker)` round-trips correctly
  from a non-root worker with file caps — including repeated round-trips,
  with correct file ownership. Verified end-to-end against the production
  `as_user.c` (linked, `setcap`'d, run as uid 2000): mkdirp/open/write/
  rename/unlink all OK, `stat` shows the mapped uid:gid, `..` traversal
  still rejected, and the same binary run as a non-root user *without* the
  caps fails every call with EPERM (the guard).
- **Why restore cannot wedge**: restoring to the worker's real uid/gid is
  unprivileged (target equals the real credential), so even a hypothetical
  loss of the effective cap set mid-sequence cannot block the restore. The
  kernel keeps the effective set as `effective ∩ permitted` across a
  `seteuid` between non-zero uids (observed: the caps stay effective
  across the entire round-trip).
- **Ordering**: `setegid` must precede `seteuid` and the gid restore must
  follow the uid restore — after `seteuid(U)`, further gid changes are
  subject to the mapped user's own privileges (a non-root `setgid` fails
  with EPERM — verified).
- **Behavior change to note**: with the feature disabled (no
  `user_mapping`), files are created as the *worker's own identity* — the
  worker uid under a non-root deployment, not root.

## Threat model / edge cases

- Mapping input is only ever a *verified* JWT, and only its `sub` claim:
  the token selects a **row of the operator's table** or falls to the
  default user — it can never name an identity. The removed claim-mode
  attack class (a user editing `preferred_username`/`name` to collide
  with a service account, an NSS rebinding a name server-side) is gone
  with it: the mapfile rows ∪ the default are exactly the identities the
  C gate will accept, and uid 0 is on no list. A token with no usable
  `sub` gets the default user — read-only.
- C module: the worker must have a clean identity (uid == euid, gid ==
  egid) and `CAP_SETUID`+`CAP_SETGID` in the effective set (root passes
  trivially); otherwise every call fails with EPERM (fails closed —
  verified: a non-root process without the caps gets EPERM from every
  call); path containment check inside the C code (not just Lua);
  effective-only credentials, always restored to the captured worker
  identity.
- The mapfile itself is now security-relevant operational data: write
  permission to it is equivalent to granting identity assignments, so it
  lives under the site's config management (root-owned 0644 like
  grid-mapfile traditionally is). The default user should own no data
  and hold no group memberships worth having.
- Parent directories must be writable by the mapped user — sites pre-create
  the store tree (group-owned, setgid); user-mode `mkdirp` turns EACCES
  into a 403 instead of silently creating a root-owned directory.
- Partial uploads are cleaned up with the *mapped user's* credentials
  (`asuser.unlink`) when the feature is enabled, never by a root
  `os.remove`: with the root delete, a user who may overwrite a file but
  not unlink it (write on the file, none on its directory) could start an
  overwriting PUT, disconnect mid-transfer, and make root remove a file
  the user is not allowed to delete. The user's own `unlink` fails with
  EACCES in that case, which is the correct outcome (the file remains,
  truncated).
- AlmaLinux containers run SELinux permissive by default; MLS-aware sites
  need an SELinux context for user-created files (out of scope, note it).
- Compatibility: fully opt-in. Unconfigured sites see zero behavior change
  (verified by the existing suite + `test_feature_disabled_stays_root`).

## Testing (pytest harness)

One dedicated container with `user_mapping` enabled (accounts created in
it; the mapfile bind-mounted writable in-container so tests can
hot-edit it; mock IdP tokens keyed on `sub`):

- Mapped rows: PUT → 201, `stat -c %u %g` shows the row's uid:gid (a
  numeric row with gid ≠ uid proves the egid switch and NSS-free
  numbers); nested PUTs create parent dirs owned by the user; TPC COPY
  lands dir + file owned by the user; adler32 xattr present and equal to
  the reported digest; DELETE of a foreign file → 403, own file → 204;
  PUT into a foreign 0700 dir → 403.
- Claims cannot select identity: a token whose `name` and
  `preferred_username` name a real account but whose `sub` is not a row
  → 403 on write (claim-mode regression test).
- Fail-open reads: unmapped sub GETs a mapped user's file → 200.
- Fail-closed writes: unmapped sub PUT/COPY → 403, nothing created.
- Dropped rows: a uid-0 row and an unresolvable-account row are skipped
  at load (health shows 3 entries for a 5-row mapfile); their subs read
  as the default user and cannot write.
- Read-only default identity: GET of a pre-existing file with
  `Want-Digest` returns a computed digest but persists no checksum xattr.
- Health reports the map state (`mapping: ok N entries, default_uid U,
  age As`).
- Hot reload: appending a row makes its sub writable within the reload
  interval (2 s in tests), no restart.
- Corrupt mapfile at runtime: health flips to `last_ok` with the table's
  age; mapped writes and fail-open reads keep serving from the frozen
  table; restoring the file recovers.
- Startup fail-closed: an unparsable mapfile at boot → the server never
  serves.
- A mapped user cannot make a failed overwriting PUT delete a root-owned
  file it may write but not unlink (cleanup runs as the mapped user).
- Feature disabled (shared session server) → files still root-owned, no
  health mapping line.
- `test_as_user` re-run in the runtime (root + nonroot modes), covering
  the allow-set gate: unregistered gate refuses everything, out-of-set
  identities and uid 0 are refused, registration of uid 0 is refused,
  pair-matching (uid + gid) is enforced.

## Decision log

- **2026-12-01 (user): a token is never trusted to select the POSIX
  UID/GID to switch to.** HEPCDN keeps a mapping file from `sub` claims
  to explicit posix user/group; anything unmatched is served by a default
  user. **Supersedes** (recorded, not deleted): the original #113 claim
  mode (`preferred_username` → `getpwnam`), the in-config `map` table,
  and the guard knobs `on_missing`, `deny_uids`, `uid_range`, `fallback`
  — the resolved mapfile rows ∪ default *are* the allow-set, mirrored
  into the C gate, so no separate guard is needed. The earlier proposal
  of a numeric uid allowlist config was rejected in favor of this: two
  sources of truth become one.
- **2026-12-01 (user): the map is a separate file so it can be updated
  dynamically; the host fails closed for writes and fails open for reads
  from the proper issuer.** Default user is read-only by construction
  (writes require a named row — attribution). Accepted without an opt-in
  override; a future public-upload feature gets its own design.
- **2026-12-01 (user): (A) never block the event loop; (B) mapfile
  changes are rare.** ⇒ request path is a pure hash lookup in a frozen
  numeric per-worker table (zero syscalls); reload on a per-worker timer
  (default 30 s), no fsnotify; NSS only at reload; startup strict
  (fail-closed), runtime lenient (last-known-good, visible on health
  with age per O4). Even the reload's page-cached file read moves to the
  D5 helper-thread pool as a follow-up.
- **2026-12-01: `as_user_set_allowed` chokepoint** — the resolved set is
  registered with as_user.so at init and each reload; the gate is closed
  until registered and refuses uid 0 at both registration and switch.
  C harness cases that had been switching to root were inverted to assert
  the refusal (the legacy path never enters as_user.c).

## Files touched

- `nginx/as_user.c` (new; allow-set gate + `as_user_set_allowed`)
- `nginx/test_as_user.c` (gate unit tests)
- `nginx/lua/asuser.lua` (new; `set_allowed` wrapper)
- `nginx/lua/usermap.lua` (new; mapfile loader + frozen per-worker table)
- `nginx/lua/config.lua` (`user_mapping` default)
- `nginx/lua/init_worker.lua` (strict init + per-worker reload timer)
- `nginx/lua/webdav_access.lua` (single-door mapping + fail-closed writes)
- `nginx/lua/fileutil.lua` (owner-aware `sink_to_file`; `can_write` on
  `get_metadata`)
- `nginx/lua/cksumutil.lua` (checksum-xattr backfill only for writable
  identities)
- `nginx/lua/webdav_read_header_filter.lua` (passes `fs_owner_writable`)
- `nginx/lua/webdav_write_content.lua`, `nginx/lua/webdav_tpc_content.lua`
  (pass `ngx.ctx.fs_owner`; errno → 403/404 mapping)
- `nginx/lua/test_health_content.lua` (map status line)
- `nginx/nginx.dockerfile` (build/install `as_user.so`)
- `tests/conftest.py`, `tests/test_user_ownership.py`
