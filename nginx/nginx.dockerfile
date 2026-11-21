# Thin application image: copies the nginx configuration and Lua code on top
# of the prebuilt OpenResty base (openresty-base.dockerfile). The base
# contains the compiled OpenResty, LuaRocks and the Lua modules, and is
# published separately as ghcr.io/hepcdn/nginx-webdav-base — so building this
# image takes seconds when the base is already in the registry, instead of
# recompiling OpenResty from source.
#
# BASE_TAG is always passed explicitly by the CI/CD workflows (derived from
# openresty-base.dockerfile). The default below is the tag of the current
# base file, for local/dev builds after that base has been published.
ARG BASE_TAG="resty-1.31.8.1-cb221b1230c6"

# Small C helper that runs filesystem operations with a mapped user's
# effective credentials (see as_user.c). test_as_user.c exercises it
# directly (credential switch, path containment, fail-closed guard); a
# failing test fails the image build. Built in a throwaway stage because
# neither the thin app image nor the published base carries a compiler.
FROM docker.io/almalinux:9 AS as_user_build
RUN yum install -y gcc && yum clean all
WORKDIR /usr/local/src
COPY as_user.c test_as_user.c ./
RUN gcc -O2 -Wall -Wextra -shared -fPIC -o as_user.so as_user.c \
    && gcc -O2 -Wall -Wextra -pthread -o test_as_user test_as_user.c as_user.c \
    && ./test_as_user root \
    && ./test_as_user nonroot

FROM ghcr.io/hepcdn/nginx-webdav-base:${BASE_TAG}

ARG VERSION="0.0.1"
ENV VERSION=${VERSION}

ENV PATH=$PATH:/usr/local/openresty/luajit/bin:/usr/local/openresty/nginx/sbin:/usr/local/openresty/bin

# Add LuaRocks paths
# If OpenResty changes, these may need updating:
#    /usr/local/openresty/bin/resty -e 'print(package.path)'
#    /usr/local/openresty/bin/resty -e 'print(package.cpath)'
ENV LUA_PATH="/usr/local/openresty/site/lualib/?.ljbc;/usr/local/openresty/site/lualib/?/init.ljbc;/usr/local/openresty/lualib/?.ljbc;/usr/local/openresty/lualib/?/init.ljbc;/usr/local/openresty/site/lualib/?.lua;/usr/local/openresty/site/lualib/?/init.lua;/usr/local/openresty/lualib/?.lua;/usr/local/openresty/lualib/?/init.lua;./?.lua;/usr/local/openresty/luajit/share/luajit-2.1/?.lua;/usr/local/share/lua/5.1/?.lua;/usr/local/share/lua/5.1/?/init.lua;/usr/local/openresty/luajit/share/lua/5.1/?.lua;/usr/local/openresty/luajit/share/lua/5.1/?/init.lua"

ENV LUA_CPATH="/usr/local/openresty/site/lualib/?.so;/usr/local/openresty/lualib/?.so;./?.so;/usr/local/lib/lua/5.1/?.so;/usr/local/openresty/luajit/lib/lua/5.1/?.so;/usr/local/lib/lua/5.1/loadall.so;/usr/local/openresty/luajit/lib/lua/5.1/?.so"

RUN mkdir -p /var/run/openresty /var/run/openresty/client_body \
    && ln -sf /dev/stdout /usr/local/openresty/nginx/logs/access.log \
    && ln -sf /dev/stderr /usr/local/openresty/nginx/logs/error.log \
    && rm -f /usr/local/openresty/nginx/html/*

# Copy nginx configuration files
COPY nginx.conf /usr/local/openresty/nginx/conf/nginx.conf

COPY conf.d /etc/nginx/conf.d

COPY lua /etc/nginx/lua

# Per-user file ownership helper (see as_user.c); loaded via ffi.load("as_user")
# by lua/asuser.lua from the site lualib cpath.
COPY --from=as_user_build /usr/local/src/as_user.so /usr/local/openresty/site/lualib/as_user.so
# Shipped so the pytest suite can re-run the as_user.c unit tests in the
# running image (see tests/test_user_ownership.py)
COPY --from=as_user_build /usr/local/src/test_as_user /usr/local/bin/test_as_user

COPY html /usr/local/openresty/nginx/html

# Make some directories writeable by non-root users
RUN chgrp -R 0 /var/run/openresty/ && \
    chmod -R g=u /var/run/openresty && \
    chgrp -R 0 /etc/nginx/conf.d && \
    chmod -R g=u /etc/nginx/conf.d && \
    chgrp -R 0 /usr/local/openresty/nginx/logs && \
    chmod -R g=u /usr/local/openresty/nginx/logs

COPY docker-entrypoint.sh /
CMD ["nginx", "-g", "daemon off;"]
ENTRYPOINT ["/docker-entrypoint.sh"]
