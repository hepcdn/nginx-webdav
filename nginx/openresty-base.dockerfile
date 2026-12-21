# Base image for nginx-webdav: prebuilt OpenResty (compiled from source) +
# LuaRocks + the Lua modules the gateway needs (luaposix, lua-resty-openidc,
# lua-zlib), plus the runtime libraries the gateway needs — on a clean
# AlmaLinux. The build toolchain and source trees from the compile stage do
# NOT end up in the published image.
#
# Published separately by the CI/CD workflows as:
#   ghcr.io/<owner>/nginx-webdav-base:resty-<RESTY_VERSION>-<hash>
# where <hash> is the first 12 hex chars of the sha256 of THIS file — the tag
# is a pure function of the file contents (including the version ARGs), so a
# CI run can decide "pull or build" from the tag alone, and any change to this
# file (version bump, new rock, compiler flag) mints a new tag automatically.
#
# Heavily based on https://github.com/openresty/docker-openresty/blob/master/alma/Dockerfile
FROM docker.io/almalinux:9 as build

ARG RESTY_VERSION="1.31.9.1"
ARG RESTY_LUAROCKS_VERSION="3.13.0"
# This file is built unchanged for every platform the CD workflow targets
# (linux/amd64 and linux/arm64, the latter under QEMU) and published under
# one tag as a multi-arch manifest list — no arch-specific content needed
# here (all packages and the from-source build are arch-neutral).

WORKDIR /usr/local/src

RUN yum groupinstall -y "Development Tools" \
    && yum install -y pcre-devel openssl-devel

COPY set-default-verify-dir.patch .

# Build flags beyond the defaults:
#   --with-threads   thread pools, for "aio threads" (file reads off the event
#                    loop; see /webdav_read in conf.d/include/locations.conf).
#   --with-file-aio  Linux native AIO ("aio on"). Only effective together with
#                    directio (O_DIRECT), so unused on network filesystems;
#                    kept for sites with local disks.
# kTLS needs no flag here: nginx links the system OpenSSL, which EL9 builds
# with enable-ktls (--with-openssl-opt only applies when nginx compiles its
# own OpenSSL via --with-openssl). It is switched on at runtime with
# "ssl_conf_command Options KTLS" in docker-entrypoint.sh.
RUN curl -Ol https://openresty.org/download/openresty-${RESTY_VERSION}.tar.gz \
    && tar -xzf openresty-${RESTY_VERSION}.tar.gz \
    && cd openresty-${RESTY_VERSION} \
    && patch bundle/nginx-1.31.9/src/event/ngx_event_openssl.c ../set-default-verify-dir.patch \
    && ./configure \
        --prefix=/usr/local/openresty \
        --with-pcre-jit \
        --with-http_v2_module \
        --with-http_v3_module \
        --with-threads \
        --with-file-aio \
        -j2 \
    && make -j$(nproc 2>/dev/null || echo 2) \
    && make install \
    && cd .. \
    && curl -fSL https://luarocks.github.io/luarocks/releases/luarocks-${RESTY_LUAROCKS_VERSION}.tar.gz -o luarocks-${RESTY_LUAROCKS_VERSION}.tar.gz \
    && tar xzf luarocks-${RESTY_LUAROCKS_VERSION}.tar.gz \
    && cd luarocks-${RESTY_LUAROCKS_VERSION} \
    && ./configure \
        --prefix=/usr/local/openresty/luajit \
        --with-lua=/usr/local/openresty/luajit \
        --with-lua-include=/usr/local/openresty/luajit/include/luajit-2.1 \
    && make build \
    && make install

RUN /usr/local/openresty/luajit/bin/luarocks install luaposix

RUN /usr/local/openresty/luajit/bin/luarocks install lua-resty-openidc

RUN /usr/local/openresty/luajit/bin/luarocks install lua-zlib

# Runtime stage: clean AlmaLinux + the compiled OpenResty tree, so the
# published base stays as small as the old single-file final stage
# (the compile toolchain and source trees are dropped here).
FROM docker.io/almalinux:9

RUN yum install -y pcre openssl zlib dnsmasq epel-release libuv \
    && yum clean all

COPY --from=build /usr/local/openresty /usr/local/openresty
