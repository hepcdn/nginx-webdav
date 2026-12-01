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

ARG RESTY_VERSION="1.31.8.1"
ARG RESTY_LUAROCKS_VERSION="3.13.0"
# This file is built unchanged for every platform the CD workflow targets
# (linux/amd64 and linux/arm64, the latter under QEMU) and published under
# one tag as a multi-arch manifest list — no arch-specific content needed
# here (all packages and the from-source build are arch-neutral).

WORKDIR /usr/local/src

RUN yum groupinstall -y "Development Tools" \
    && yum install -y pcre-devel openssl-devel cmake git libuv

COPY set-default-verify-dir.patch .

RUN curl -Ol https://openresty.org/download/openresty-${RESTY_VERSION}.tar.gz \
    && tar -xzf openresty-${RESTY_VERSION}.tar.gz \
    && cd openresty-${RESTY_VERSION} \
    && patch bundle/nginx-1.31.8/src/event/ngx_event_openssl.c ../set-default-verify-dir.patch \
    && ./configure \
        --prefix=/usr/local/openresty \
        --with-pcre-jit \
        --with-http_v2_module \
        --with-http_v3_module \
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

# luv (libuv bindings for Lua) with the uvbridge patch: adds
# uv.bridge_attach()/detach()/stats(), which drive luv's libuv loop from
# nginx's event loop (see uvbridge.c, copied in below, for how and why).
# Pinned to the libuv 1.42 series so it matches the system libuv installed
# in the runtime stage. luv is linked against the SYSTEM libuv, as is
# uvbridge, so there is a single libuv instance in the process. No
# libuv-devel package exists in the distro repos, so the headers come from
# the matching v1.42.0 source release.
# (Ported from PR #114, where it lived in the pre-split single-file
# nginx.dockerfile; after the base/app split it belongs in the base.)
COPY uvbridge.c /usr/local/src/uvbridge.c
COPY patches/luv-uvbridge.patch /usr/local/src/luv-uvbridge.patch
RUN git clone --depth 1 --branch 1.42.0-1 \
        https://github.com/luvit/luv /usr/local/src/luv-1.42.0-1 \
    # codeload/recursive clone miss submodules; fetch the one luv.c needs
    && git -C /usr/local/src/luv-1.42.0-1 submodule update --init --depth 1 \
            -- deps/lua-compat-5.3 \
    && curl -fSL "https://codeload.github.com/libuv/libuv/tar.gz/refs/tags/v1.42.0" \
        -o /usr/local/src/libuv-1.42.0.tgz \
    && tar xzf /usr/local/src/libuv-1.42.0.tgz -C /usr/local/src \
    && cp -r /usr/local/src/libuv-1.42.0/include/uv /usr/include/uv \
    && cp /usr/local/src/libuv-1.42.0/include/uv.h /usr/include/uv.h \
    && cd /usr/local/src/luv-1.42.0-1 \
    && patch -p1 < /usr/local/src/luv-uvbridge.patch \
    && cp /usr/local/src/uvbridge.c src/uvbridge.c \
    && cmake -H. -Bbuild \
        -DBUILD_MODULE=ON \
        -DWITH_SHARED_LIBUV=ON \
        -DWITH_LUA_ENGINE=LuaJIT \
        -DLUA_BUILD_TYPE=System \
        -DLUAJIT_INCLUDE_DIR=/usr/local/openresty/luajit/include/luajit-2.1 \
        -DLUAJIT_LIBRARIES=/usr/local/openresty/luajit/lib/libluajit-5.1.so.2 \
        -DLIBUV_LIBRARIES=/usr/lib64/libuv.so.1 \
        -DLIBUV_INCLUDE_DIR=/usr/include \
        -DNGINX_SRC=/usr/local/src/openresty-${RESTY_VERSION}/bundle/nginx-1.31.8 \
        -DNGINX_AUTO_HEADERS=/usr/local/src/openresty-${RESTY_VERSION}/build/nginx-1.31.8/objs \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    && cmake --build build -j$(nproc 2>/dev/null || echo 2) \
    && cp build/luv.so /usr/local/openresty/luajit/lib/lua/5.1/luv.so \
    && cd / \
    && rm -rf /usr/local/src/luv-1.42.0-1 \
           /usr/local/src/libuv-1.42.0 /usr/local/src/libuv-1.42.0.tgz

# Runtime stage: clean AlmaLinux + the compiled OpenResty tree, so the
# published base stays as small as the old single-file final stage
# (the compile toolchain and source trees are dropped here).
FROM docker.io/almalinux:9

RUN yum install -y pcre openssl zlib dnsmasq epel-release libuv \
    && yum clean all

COPY --from=build /usr/local/openresty /usr/local/openresty
