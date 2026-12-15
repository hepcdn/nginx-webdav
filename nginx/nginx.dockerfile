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

COPY html /usr/local/openresty/nginx/html

# Make some directories writeable by non-root users
RUN chgrp -R 0 /var/run/openresty/ && \
    chmod -R g=u /var/run/openresty && \
    chgrp -R 0 /etc/nginx/conf.d && \
    chmod -R g=u /etc/nginx/conf.d && \
    chgrp -R 0 /usr/local/openresty/nginx/logs && \
    chmod -R g=u /usr/local/openresty/nginx/logs

COPY docker-entrypoint.sh /
# SIGQUIT is nginx's graceful shutdown: stop accepting, finish in-flight
# transfers, then exit. The default SIGTERM is a fast shutdown that cuts
# uploads mid-write and leaves truncated files at their final paths.
# Pair with a long stop timeout (podman stop -t / --stop-timeout).
STOPSIGNAL SIGQUIT
CMD ["nginx", "-g", "daemon off;"]
ENTRYPOINT ["/docker-entrypoint.sh"]
