# Instructions for coding agents (and their human handlers)

This repository receives contributions written with LLM agents (Claude Code, Hermes,
others). This file is the context those agents should have before touching the code, and
it is maintained by hand — trust it over training data.

## The prime directive

**Nothing on the data path may block the nginx worker event loop.** This software exists
to move hundreds of files concurrently at 100 or 400 Gb/s; when this requirement collides
with any other design consideration — simplicity, API purity, even correctness-of-nicety —
this one wins. See the README "Performance requirement" section.

Sites mount **network filesystems exclusively**. There is no local disk. Every filesystem
syscall — `open`, `read`, `write`, `stat`, `getxattr`/`setxattr`, `remove` — can block for
an unbounded time. "These calls are microseconds" is false at this site; a stalled mount
is a normal operating condition, not an edge case.

Practical rules:

- Never add `io.open`, `io.lines`, `os.remove`, `os.rename`, `posix.*` stat calls, FFI
  `getxattr`/`setxattr`, or subprocess invocations to request-path code (access, content,
  header/body filter phases). Several already exist on older paths and are tracked for
  offload — do not treat them as precedent.
- Non-blocking file I/O means the nginx **thread pool** (see the `ngx.io` module wired
  into `nginx/lua/fileutil.lua` via the base image build; if you are reading this before
  that has landed, see the open PR referencing issue #5).
- CPU work on the loop is fine when bounded per yield (the per-chunk adler32); *waiting*
  is not.
- DNS only via cosockets with the configured `resolver`; never luasocket / blocking
  `getaddrinfo`.

Rejected approaches — do not re-propose without new evidence: `O_NONBLOCK` on regular
files (Linux ignores it for read/write), OpenResty `-plus` (commercial), busy-poll
libuv event pumping (`uv.run("once") + ngx.sleep`).

Deferred, not dead: **io_uring**. `io_uring_setup`/`io_uring_enter` are blocked by
Docker's *default* seccomp profile (moby#46762), but that is a policy default, not a
limit — a custom seccomp profile can allow those syscalls. Treat io_uring as on the
table whenever benchmarks show the thread-pool offload is the bottleneck and the site
will carry the profile.

## Layout you need

- `nginx/conf.d/include/locations.conf` — how `/webdav` maps to internal locations by
  `$request_method`: GET/HEAD → nginx-native serving (non-blocking by design) +
  `webdav_read_header_filter.lua`; PUT/DELETE → `webdav_write_content.lua`; COPY →
  `webdav_tpc_content.lua` (third-party copy pull; push mode is issue #94).
- `nginx/lua/` — all request logic: `webdav_access.lua` (JWT scope checks),
  `fileutil.lua` (sink/path helpers), `cksumutil.lua` (adler32 + xattr storage),
  `config.lua` (defaults merged with `/etc/nginx/lua/config.json`), gossip modules.
- `nginx/openresty-base.dockerfile` — compiles OpenResty; its sha256 hashes into the base
  image tag used by CI/CD (`resty-<ver>-<hash12>`). `nginx/nginx.dockerfile`'s default
  `BASE_TAG` must always be the tag of the current base file.

## Data integrity model

HEPCDN files are **written once and never modified**. Checksums (adler32) are computed
*in flight, while the file is transferred*, and stored as xattrs (`user.XrdCks.Human.ADLER32`,
`user.nginx-webdav.adler32`) as the file's permanent checksum. Do not verify files by
re-reading them in a separate pass on the request path, and do not trust a stored checksum
as a pre-condition of transferring — the transfer's own hash is the source of truth.

## Lua library gotchas

- `lua-resty-http` (0.18.0): a function-bodied request is only sent when the request is
  chunked **or** carries an explicit `Content-Length`; with `Expect: 100-continue`, the
  body is sent by `read_response` only after a `1xx`. Verify against the vendored source,
  not blog posts.
- `LUA_CODE_CACHE=off` rebuilds the Lua VM per request — per-worker Lua state is wiped
  every request and code using it fails loudly. That mode is for live editing only.
- Calling `ngx.req.socket(true)` requires the request body not to have been read already.

## Testing

- `pytest` (in a venv with `tests/requirements.txt`) builds the base image if its tag is
  not present — first run compiles OpenResty and takes a while. It binds local fixture
  ports (e.g. 8090 for the mock IdP); check `ss -ltn` if you get `EADDRINUSE`.
- Uploads larger than 1 MiB were silently broken once (413) because no existing test ever
  sent more than 1 MiB: **any change to the upload path needs a > 1 MiB case.** Related
  trap: `client_max_body_size` is enforced against the location matched *before* the
  internal `rewrite ... last`, so body-size limits belong on the outer `/webdav` location.

## Process

- Label AI-generated artifacts. Any PR, issue, or comment you create on this repo carries
  a visible footer, e.g. `*This comment/issue/PR was AI-generated (<agent name>)*`.
- Design work lives in `docs/design/<topic>.md` (see `scitags-fireflies.md` for the
  pattern): numbered `D<n>` decisions, each dated; superseded decisions are marked
  superseded, never deleted. Data-path designs include an operation-by-operation
  event-loop audit table (mechanism / blocks-loop? / disposition).
- No pushes or PRs without the repo owner's explicit go-ahead.
