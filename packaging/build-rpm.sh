#!/usr/bin/env bash
# Build the nginx-webdav RPM for RHEL 9 / AlmaLinux 9 / Rocky Linux 9.
#
# The RPM bundles the patched OpenResty tree that the container base image
# (nginx/openresty-base.dockerfile) compiles — extracted straight from that
# image, so the RPM payload is byte-identical to what the container ships —
# plus the gateway's Lua application, configuration, and a systemd service
# that starts it via the same docker-entrypoint.sh the container uses.
#
# rpmbuild itself runs inside an EL9 container (almalinux:9 by default), so
# nothing beyond a working docker/podman is required on the build host.
#
# Usage:
#   packaging/build-rpm.sh --base-image REF [options]
#
# Options:
#   --base-image REF    Container image holding /usr/local/openresty
#                       (e.g. ghcr.io/hepcdn/nginx-webdav-base:resty-...)
#   --arch ARCH         x86_64 (default: host arch) or aarch64
#   --version V         RPM Version (default: latest git tag, sanitized;
#                       may not contain '-')
#   --release N         RPM Release (default: 1; '.el9' dist appended)
#   --reported V        Version the server reports about itself (default
#                       "<version>-<short sha>", mirrors the VERSION
#                       build-arg of nginx.dockerfile)
#   --out DIR           Output directory (default: <repo>/rpm-out)
#   --engine E          docker | podman | auto (default: auto)
#   --builder-image R   Image to run rpmbuild in (default: almalinux:9)
#   --skip-pull         Use the local copy of the base/builder images
#                       instead of pulling (CI builds the base locally)
set -euo pipefail

die() { echo "build-rpm: $*" >&2; exit 1; }

REPO_ROOT=$(git -c safe.directory='*' -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)

ARCH=$(uname -m)
VERSION=""
RELEASE="1"
REPORTED=""
OUT=""
ENGINE="auto"
BASE_IMAGE=""
BUILDER_IMAGE="almalinux:9"
SKIP_PULL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --base-image)    BASE_IMAGE=$2; shift 2 ;;
    --arch)          ARCH=$2; shift 2 ;;
    --version)       VERSION=$2; shift 2 ;;
    --release)       RELEASE=$2; shift 2 ;;
    --reported)      REPORTED=$2; shift 2 ;;
    --out)           OUT=$2; shift 2 ;;
    --engine)        ENGINE=$2; shift 2 ;;
    --builder-image) BUILDER_IMAGE=$2; shift 2 ;;
    --skip-pull)     SKIP_PULL=1; shift ;;
    -h|--help)       sed -n '2,30p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

case "$ARCH" in
  x86_64)  PLATFORM=linux/amd64 ;;
  aarch64) PLATFORM=linux/arm64 ;;
  *) die "unsupported --arch '$ARCH' (x86_64 or aarch64)" ;;
esac

[ -n "$BASE_IMAGE" ] || die "--base-image is required"

if [ -z "$VERSION" ]; then
  VERSION=$(git -C "$REPO_ROOT" describe --tags --match 'v[0-9]*' --abbrev=0 2>/dev/null \
            | sed -e 's/^v//' -e 's/-/~/g') || true
  [ -n "$VERSION" ] || VERSION=0.0.0
fi
case "$VERSION" in
  *[!A-Za-z0-9.+~^]*) die "invalid RPM version '$VERSION' (letters/digits/.+~^ only, no '-')" ;;
esac
SHORT_SHA=$(git -C "$REPO_ROOT" rev-parse --short HEAD)
[ -n "$REPORTED" ] || REPORTED="$VERSION-$SHORT_SHA"
OUT=${OUT:-$REPO_ROOT/rpm-out}

case "$ENGINE" in
  auto)
    if command -v podman >/dev/null 2>&1; then ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then ENGINE=docker
    else die "no podman or docker found (or use --engine)"
    fi ;;
  docker|podman) ;;
  *) die "unknown --engine '$ENGINE'" ;;
esac

pull_if_needed() {
  # Only pull when the image is not already present (CI builds the base
  # locally; local runs may have pre-seeded images).
  [ "$SKIP_PULL" -eq 1 ] && return 0
  if ! $ENGINE image inspect "$1" >/dev/null 2>&1; then
    $ENGINE pull --platform "$PLATFORM" "$1" >/dev/null
  fi
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/nginx-webdav-rpm.XXXXXX")
cleanup() { [ "${KEEP_RPM_WORK:-0}" = 1 ] || rm -rf "$WORK"; }
trap cleanup EXIT
TOP=$WORK/rpmbuild
STAGE_NAME=nginx-webdav-$VERSION
STAGE=$WORK/$STAGE_NAME
mkdir -p "$TOP"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS} "$STAGE"/app

echo "==> engine=$ENGINE arch=$ARCH version=$VERSION release=$RELEASE reported=$REPORTED"
echo "==> workdir $WORK"

# 1. Extract the OpenResty tree from the base container image. Copying from
#    inside the image (rather than `docker cp` of a created container) works
#    identically on docker and podman.
pull_if_needed "$BASE_IMAGE"
echo "==> extracting /usr/local/openresty from $BASE_IMAGE ($PLATFORM)"
$ENGINE run --rm --platform "$PLATFORM" -v "$STAGE:/mnt:Z" "$BASE_IMAGE" \
  sh -c 'cp -a /usr/local/openresty /mnt/openresty && { chown -R '"$(id -u):$(id -g)"' /mnt/openresty || true; }'

# 2. Stage the application exactly as nginx/nginx.dockerfile lays it out,
#    plus the packaging files (spec source tarball).
cp "$REPO_ROOT/nginx/nginx.conf" "$STAGE/app/nginx.conf"
cp -a "$REPO_ROOT/nginx/conf.d"  "$STAGE/app/conf.d"
cp -a "$REPO_ROOT/nginx/lua"     "$STAGE/app/lua"
cp -a "$REPO_ROOT/nginx/html"    "$STAGE/app/html"
cp "$REPO_ROOT/nginx/docker-entrypoint.sh" "$STAGE/app/docker-entrypoint.sh"
cp -a "$REPO_ROOT/packaging" "$STAGE/packaging"
tar -czf "$TOP/SOURCES/$STAGE_NAME.tar.gz" -C "$WORK" "$STAGE_NAME"
cp "$REPO_ROOT/packaging/nginx-webdav.spec" "$TOP/SPECS/"

# 3. rpmbuild inside an EL9 container (native or QEMU-emulated for arm64).
pull_if_needed "$BUILDER_IMAGE"
echo "==> rpmbuild in $BUILDER_IMAGE ($PLATFORM)"
$ENGINE run --rm --platform "$PLATFORM" -v "$WORK:/work:Z" "$BUILDER_IMAGE" \
  bash -c "set -euxo pipefail
    dnf -y -q install rpm-build systemd-rpm-macros
    rpmbuild -bb \
      --define '_topdir /work/rpmbuild' \
      --define 'pkg_version $VERSION' \
      --define 'pkg_release $RELEASE' \
      --define 'reported_version $REPORTED' \
      --define 'dist .el9' \
      /work/rpmbuild/SPECS/nginx-webdav.spec
    # Give the artifacts back to the invoking user (the container runs as
    # root; rootless engines map it to the caller already, so ignore
    # failures there).
    chown -R $(id -u):$(id -g) /work || true"

mkdir -p "$OUT"
find "$TOP/RPMS" -name '*.rpm' -exec cp -f {} "$OUT/" \;
echo "==> RPMs:"
find "$OUT" -name 'nginx-webdav-*.rpm' -exec ls -lh {} \;
