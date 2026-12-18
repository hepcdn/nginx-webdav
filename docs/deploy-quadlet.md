# Running nginx-webdav under systemd with Podman Quadlet

This recipe runs the server as a systemd service and lets you upgrade it
without cutting off transfers that are in progress.

## Requirements

- Podman 4.4 or newer; Quadlet ships with it. EL9.2+ (Alma, Rocky, RHEL) is
  fine. To check:

  ```sh
  podman --version
  /usr/libexec/podman/quadlet -dryrun          # rootful
  /usr/libexec/podman/quadlet -user -dryrun    # rootless
  ```

  The dry run prints the systemd units it would generate, or nothing when no
  unit files exist yet. A "command not found" means Quadlet is not
  installed.

## How shutdown works

The image stops with **SIGQUIT**, which is nginx's graceful shutdown:

1. nginx closes its listening sockets at once, so the port is free for a new
   container within about a second.
2. Workers finish every request in flight. Uploads complete and get their
   checksum xattrs.
3. nginx exits once the last transfer is done.

SIGTERM (Podman's default for images without a stop signal, including
releases before this change) is a *fast* shutdown. It cuts uploads off mid-write
and leaves truncated files with no checksum at their final paths.

Two timeouts bound the drain:

- `WORKER_SHUTDOWN_TIMEOUT` (container environment, nginx time syntax such as
  `4h`): after this long nginx closes any connections still open. Unset means
  no limit. It also applies to old workers during a config reload, so set it
  longer than your longest expected transfer.
- `StopTimeout=` (Quadlet, in seconds): after this long Podman sends SIGKILL.
  Set it a little longer than `WORKER_SHUTDOWN_TIMEOUT`, and set systemd's
  `TimeoutStopSec=` a little longer again, so each layer gives the one inside it
  time to finish.

## Unit file

The unit is a template whose instance name is the image tag, so two versions
can run side by side during an upgrade. Put it in
`/etc/containers/systemd/webdav@.container` (rootful). Edit the volumes and
environment to match your site; they mirror the `podman run` flags in the
README.

```ini
[Unit]
Description=nginx-webdav %i
Wants=network-online.target
After=network-online.target

[Container]
Image=ghcr.io/hepcdn/nginx-webdav:%i
ContainerName=webdav-%i
Network=host
Volume=/path/to/storage:/var/www/webdav
Volume=/etc/grid-security:/etc/grid-security:ro
Volume=/etc/nginx-webdav/config.json:/etc/nginx/lua/config.json:ro
Environment=USE_SSL=true
Environment=SERVER_NAME=webdav.example.org
Environment=PORT=1094
Environment=WORKER_SHUTDOWN_TIMEOUT=4h
# Images with this change already stop with SIGQUIT. This line also covers
# older images. Remove it if your Podman's dry run rejects the key.
StopSignal=SIGQUIT
# Slightly more than WORKER_SHUTDOWN_TIMEOUT (4h = 14400 s)
StopTimeout=14460

[Service]
Restart=on-failure
RestartSec=5
# Slightly more than StopTimeout
TimeoutStopSec=14520
# Allow time for the image pull on first start
TimeoutStartSec=900

[Install]
WantedBy=multi-user.target
```

Enable a version by creating an instance symlink. The instance inherits the
template's `[Install]` section, so it also starts at boot:

```sh
cd /etc/containers/systemd
ln -s webdav@.container webdav@0.5.3.container
systemctl daemon-reload
systemctl start webdav@0.5.3.service
```

Check the generated unit with `/usr/libexec/podman/quadlet -dryrun`. Its
`ExecStart` should include `--stop-signal SIGQUIT` and `--stop-timeout 14460`.

## Upgrading without dropping transfers

```sh
cd /etc/containers/systemd
OLD=0.5.3 NEW=0.5.4

# 1. Pull first, so the swap below doesn't wait on the registry.
podman pull ghcr.io/hepcdn/nginx-webdav:$NEW

# 2. Add the new instance.
ln -s webdav@.container webdav@$NEW.container
systemctl daemon-reload

# 3. Swap. The old instance stops listening at once and drains in the
#    background; the new one binds the port as soon as it is free.
systemctl stop --no-block webdav@$OLD.service
systemctl start webdav@$NEW.service

# 4. Once the old instance has finished draining (this can take as long as
#    your longest transfer), remove it.
systemctl is-active webdav@$OLD.service   # repeat until "inactive"
rm webdav@$OLD.container
systemctl daemon-reload
```

New connections are refused only for the second or so between the old
listener closing and the new one opening. nginx itself retries a busy port a
few times before giving up, and `Restart=on-failure` covers a slower handover.
Grid clients (FTS, gfal2, xrdcp) retry refused connections.

While the old instance drains, its dnsmasq still holds port 5353 on the host.
The new container answers DNS through it and takes the port over within a
second of the old one exiting.

To roll back, run the same procedure with `OLD` and `NEW` swapped.

## Simpler alternative: automatic updates

If a gap as long as the drain is acceptable, use a plain (non-template) unit
with a moving tag and `AutoUpdate=registry`:

```ini
[Container]
Image=ghcr.io/hepcdn/nginx-webdav:latest
AutoUpdate=registry
...
```

Then enable `podman-auto-update.timer`. Each update is a stop followed by a
start: the old container drains completely before the new one starts, so the
server refuses connections for the whole drain. Podman rolls back
automatically if the new container fails to start.

## Rootless

Put the unit in `~/.config/containers/systemd/`, use `systemctl --user`,
replace `multi-user.target` with `default.target`, and run
`loginctl enable-linger <user>` so it starts at boot. With `Network=host`, a
rootless container can only bind ports below 1024 if
`net.ipv4.ip_unprivileged_port_start` allows it.
