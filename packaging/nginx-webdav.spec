# nginx-webdav RPM: the HEPCDN gateway for RHEL 9 and its clones
# (AlmaLinux 9, Rocky Linux 9, CentOS Stream 9).
#
# This is an "all-in-one" RPM mirroring the container images: it bundles the
# patched OpenResty tree (the same compiled artifact the container base image
# carries, extracted from it by packaging/build-rpm.sh) plus the gateway's
# Lua application and configuration, wired up as a systemd service that runs
# the same docker-entrypoint.sh the container ENTRYPOINT runs.
#
# Version/Release/reported-version are injected by packaging/build-rpm.sh:
#   rpmbuild --define "pkg_version X" --define "pkg_release N" \
#            --define "reported_version X-<commit>" --define "dist .el9" ...
%global debug_package %{nil}

# The bundled OpenResty tree must ship byte-identical to the container's
# (RPATHs, build-ids, all): don't strip anything.
%global __strip /bin/true

# nginx finds the bundled LuaJIT through its baked-in RPATH
# (/usr/local/openresty/luajit/lib). RPM auto-generates no requires-friendly
# deps for binaries under /usr/local, and the OpenResty helper scripts
# reference perl and the bundled luajit — neither of which the container
# runtime image has either (nginx itself needs neither). Keep the payload
# installable with just the real runtime deps.
%global __requires_exclude ^(libluajit-5\.1\.so|/usr/bin/perl$|/usr/local/openresty/luajit/bin/luajit$)

# The Lua C modules under /usr/local are dlopen'd by the bundled nginx and
# keep undefined lua_* symbols on purpose; don't let the brp check trip.
%global __brp_check_rpaths %{nil}

%global openresty_prefix /usr/local/openresty
%global app_sysconfdir   /etc/nginx
%global libexecdir_app   %{_libexecdir}/nginx-webdav

Name:           nginx-webdav
Version:        %{?pkg_version}%{!?pkg_version:0.0.0}
Release:        %{?pkg_release}%{!?pkg_release:1}%{?dist}
Summary:        HEPCDN WebDAV/TPC data gateway (OpenResty + Lua)

# The source repository declares no license yet (see
# https://github.com/hepcdn/nginx-webdav/issues) — do not treat this as a
# license grant.
License:        UNLICENSED
URL:            https://github.com/hepcdn/nginx-webdav
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  systemd-rpm-macros

# The entrypoint starts a private dnsmasq on :5353 (conf.d/default.conf sets
# `resolver 127.0.0.1:5353` so /etc/hosts is honoured, same as in the
# container). Everything else (glibc, libxcrypt, openssl-libs, zlib, pcre,
# bash) comes from auto-generated dependencies of the bundled binaries.
Requires:       dnsmasq
Requires:       bash
Requires:       logrotate

# Both own paths this package installs (/etc/nginx, /usr/local/openresty).
Conflicts:      nginx
Conflicts:      openresty

%description
HEPCDN's WebDAV/TPC data gateway: an OpenResty (nginx + LuaJIT) server that
serves a WebDAV tree with OpenID-Connect bearer-token authentication, X.509
proxy certificates, cross-cluster gossip and third-party-copy (COPY)
redirection. The payload ships the same patched OpenResty build that the
container image uses, so RPM and container installs behave identically.

%prep
%setup -q

%build
# Nothing to compile: the OpenResty tree is prebuilt (extracted from the
# container base image so the RPM and the image are byte-identical), and the
# application is Lua + configuration.

%install
rm -rf %{buildroot}

# --- OpenResty tree (from the container base image) ---
install -d -m 0755 %{buildroot}%{openresty_prefix}
cp -a openresty/. %{buildroot}%{openresty_prefix}/

# --- application, mirroring nginx/nginx.dockerfile ---
install -m 0644 app/nginx.conf %{buildroot}%{openresty_prefix}/nginx/conf/nginx.conf
rm -f %{buildroot}%{openresty_prefix}/nginx/html/*
cp -a app/html/. %{buildroot}%{openresty_prefix}/nginx/html/

install -d -m 0755 %{buildroot}%{app_sysconfdir}
cp -a app/conf.d %{buildroot}%{app_sysconfdir}/conf.d
cp -a app/lua    %{buildroot}%{app_sysconfdir}/lua

# Logs: real files under the prefix, rotated via the shipped logrotate
# drop-in (the container's /dev/std{out,err} symlinks cannot work under
# systemd: opening the journal fd fails with ENXIO). Runtime errors still
# reach the journal because the entrypoint renders `error_log stderr` into
# site.conf, which nginx writes directly to fd 2.
install -d -m 0755 %{buildroot}%{openresty_prefix}/nginx/logs
rm -f %{buildroot}%{openresty_prefix}/nginx/logs/*.log

# --- service plumbing ---
install -d -m 0755 %{buildroot}%{libexecdir_app}
install -m 0755 app/docker-entrypoint.sh %{buildroot}%{libexecdir_app}/docker-entrypoint.sh
# VERSION env for config.lua (gossip + User-Agent report this), mirrors the
# VERSION build-arg of nginx.dockerfile.
echo "VERSION=%{?reported_version}%{!?reported_version:%{version}-%{release}}" \
  > %{buildroot}%{libexecdir_app}/version
chmod 0644 %{buildroot}%{libexecdir_app}/version

install -D -m 0644 packaging/nginx-webdav.service \
  %{buildroot}%{_unitdir}/nginx-webdav.service
install -D -m 0644 packaging/nginx-webdav.tmpfiles \
  %{buildroot}%{_tmpfilesdir}/nginx-webdav.conf
install -D -m 0644 packaging/nginx-webdav.sysconfig \
  %{buildroot}%{_sysconfdir}/sysconfig/nginx-webdav
install -D -m 0644 packaging/nginx-webdav.logrotate \
  %{buildroot}%{_sysconfdir}/logrotate.d/nginx-webdav

%post
%systemd_post nginx-webdav.service
# Create /run/openresty for first start without a reboot (tmpfiles owns it
# across boots).
systemd-tmpfiles --create %{_tmpfilesdir}/nginx-webdav.conf >/dev/null 2>&1 || :

%preun
%systemd_preun nginx-webdav.service

%postun
%systemd_postun_with_restart nginx-webdav.service

%files
%dir %{app_sysconfdir}
%{app_sysconfdir}/conf.d
%{app_sysconfdir}/lua
%{openresty_prefix}
%{_unitdir}/nginx-webdav.service
%{_tmpfilesdir}/nginx-webdav.conf
%{libexecdir_app}
%config(noreplace) %{_sysconfdir}/sysconfig/nginx-webdav
%config(noreplace) %{_sysconfdir}/logrotate.d/nginx-webdav

%changelog
* Tue Dec 01 2026 Andrew Melo <andrew.melo@gmail.com> - 0.0.0-1
- Initial RPM: bundle the patched OpenResty tree + gateway application as a
  systemd service for RHEL 9 and clones, mirroring the container images.
