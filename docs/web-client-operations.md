# Running the Talos web client

What it shows and its HTTP interface: [web-client.md](web-client.md). Talos has
no detector; nothing on the page was detected by Talos.

Two processes on the sensor machine:

- `talos sensor` captures with Zeek (and optionally Suricata) in containers and
  writes a log directory. It drives Docker, so it runs on the host.
- `talos web` reads that directory and serves the page. It needs no privileges.

The `sudo` and `systemctl` steps below were not run when this was written.

## Install

Python 3.10 or later with `venv`. Build on a checkout that has
[uv](https://docs.astral.sh/uv/); versions and hashes come from `uv.lock`. Do
not let a fresh resolve pick duckdb 2.x: existing Talos code breaks on it.

    uv export --frozen --no-dev --extra web --no-emit-project -o dist/requirements.txt
    uv build --wheel --out-dir dist

On the target, with `dist/` copied over:

    sudo python3 -m venv /opt/talos
    sudo /opt/talos/bin/pip install --require-hashes -r dist/requirements.txt
    sudo /opt/talos/bin/pip install --no-deps dist/talos-0.1.0-py3-none-any.whl

Try it with simulated traffic: `/opt/talos/bin/talos web`, then
<http://127.0.0.1:8787/>.

## Run as a service

The sensor needs Docker and the images, which it never pulls itself:

    docker pull zeek/zeek:8.2.1
    docker pull jasonish/suricata:latest      # only with --suricata

If `config.yml` in `/var/lib/talos` has a `zeek:` section, its image is used.

**On a physical network card, turn off receive offloading first.** The sensor may
capture but not change the interface (no `NET_ADMIN`), so it cannot do this
itself, and large merged packets can be cut short. Run on the host, with your
interface (it does not survive a reboot):

    sudo ethtool -K IFACE gro off lro off

This has not been tested on a physical card.

Users, token and settings (replace `eth0`):

    sudo groupadd --system talos
    sudo useradd --system -g talos --no-create-home --shell /usr/sbin/nologin talos-sensor
    sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin talos-web
    sudo install -d -m 755 /etc/talos
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' |
        sudo install -m 600 /dev/stdin /etc/talos/web-token
    echo 'TALOS_IFACE=eth0' | sudo tee /etc/talos/sensor.env
    sudo install -m 644 deploy/web/talos-sensor.service deploy/web/talos-web.service /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now talos-sensor talos-web

Other sensor flags go in `TALOS_SENSOR_ARGS` in `sensor.env`, for example
`TALOS_SENSOR_ARGS=--suricata --rules /etc/talos/talos.rules` (without `--rules`
Suricata raises no alerts). `--max-log-mb` and `--memory-mb` are under Sizing.

The log directory (`--out`) must belong to the user running the sensor and must
not be world-writable, or the sensor refuses it. The unit's `StateDirectory`
(owned by `talos-sensor`, mode 0750) meets this; do not create the directory as
another user first.

**`talos-sensor` is in the `docker` group, which is root on that machine.** The
unit's restrictions limit the Python process, not what Docker will do for it.

The web unit listens on 127.0.0.1, asks for the token and may talk to loopback
only. From another machine, use an SSH tunnel
(`ssh -L 8787:127.0.0.1:8787 host`), a reverse proxy, or built-in TLS.

## Run in a container

Only the web client; keep `talos sensor` on the host.

    mkdir -m 700 secret
    (umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > secret/token)
    export TALOS_LOGS=/var/lib/talos/logs TALOS_TOKEN_FILE=$PWD/secret/token
    export TALOS_UID=$(id -u) TALOS_GID=$(id -g)
    docker compose -f deploy/web/compose.yml up -d --build

The container runs as `TALOS_UID:TALOS_GID`, which must be able to read both the
log directory and the token file. For logs written by the service above, use
`TALOS_GID=$(getent group talos | cut -d: -f3)` and a token file that user can
read. Never use 0.

The port is published on 127.0.0.1 only; `TALOS_PORT` changes it. The address
printed in the container log is the one inside the container. Root filesystem
read-only with a `/tmp` in memory, no capabilities, 256 MB (`TALOS_MEM`), one
CPU, 64 processes.

The image has no Talos config, so it lists no datasets of yours. Without compose
the image's default arguments expect `/logs` and `/run/secrets/talos_token`.

To replay a recorded log from the same directory instead, stop the service and
give all the arguments (they replace the compose `command`):

    docker compose -f deploy/web/compose.yml down
    docker compose -f deploy/web/compose.yml run --rm --service-ports web \
      --conn-log /logs/conn.2026-01-31-10-00-00.log --host 0.0.0.0 --allow-remote \
      --token-file /run/secrets/talos_token

Use the name of a file in the directory. `conn.log.1` holds only what the previous run
wrote last, which after a clean stop is the connections still open then.

With plain `docker run --read-only`, add `--tmpfs /tmp` for a replay.

## Sign-in and TLS

A token is required with `--allow-remote` or `--public-host`. It comes from
`--token-file`, or `TALOS_WEB_TOKEN`, or is made and printed once; 16 to 1024
characters. Without either flag there is no login, on loopback only.

Sessions are held in memory and last 12 hours. **A restart signs everyone out.**
Ten wrong tokens in a minute from one address make it wait.

### Built-in TLS

    talos web --logs /var/lib/talos/logs --host 0.0.0.0 --allow-remote \
      --token-file /etc/talos/web-token --tls-cert cert.pem --tls-key key.pem

The key must be unencrypted and readable only by the service user. Reach it by IP
address or the machine's hostname; for any other DNS name add
`--public-host NAME`. Restart after renewing the certificate.

To use this in the systemd unit: `sudo systemctl edit talos-web`, clear
`ExecStart=` and set the new one, add `LoadCredential=` lines for the certificate
and key (read them as `%d/NAME`), and clear the two `IPAddress*=` settings:

    [Service]
    IPAddressDeny=
    IPAddressAllow=

In a container, TLS also needs a new `healthcheck` in the compose file: the
image's asks over plain HTTP and would report unhealthy.

### Behind a reverse proxy

**Never put a proxy in front of Talos without `--public-host`: it can publish the
page with no login.** On a loopback bind with no `--public-host` or
`--allow-remote` there is no token. nginx's plain `proxy_pass` rewrites `Host` to
`127.0.0.1:8787` and adds no forwarding header, so Talos cannot tell it from a
local browser and serves everything to anyone who can reach the proxy. It only
refuses when the proxy does send `Forwarded`, `X-Forwarded-Host`,
`X-Forwarded-For` or `X-Real-IP`; do not rely on that.

Start Talos with `--public-host` set to the name browsers use. It accepts that
Host, requires the token even on loopback, and marks the cookie `Secure`, so the
proxy must serve HTTPS.

    talos web --logs /var/lib/talos/logs --public-host talos.example \
      --token-file /etc/talos/web-token

With the systemd unit, add the flag to `ExecStart` the same way. With compose,
set `TALOS_PUBLIC_HOST=talos.example` and point the proxy at the published port.

nginx:

    server {
        listen 443 ssl;
        server_name talos.example;
        ssl_certificate     /etc/nginx/tls/cert.pem;
        ssl_certificate_key /etc/nginx/tls/key.pem;

        location / {
            proxy_pass http://127.0.0.1:8787;
            proxy_set_header Host $http_host;          # unchanged, or POSTs are refused
        }
        location = /api/stream {
            proxy_pass http://127.0.0.1:8787;
            proxy_set_header Host $http_host;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_buffering off;                       # or events arrive in lumps, late
            proxy_read_timeout 1h;                     # the stream never ends
        }
    }

For another proxy the same three rules apply: pass `Host` unchanged, do not
buffer or compress `/api/stream`, and do not time it out (a comment is sent every
15 s when idle).

Behind a local proxy every visitor counts as one client for the failed-login
limit, so a stranger guessing through it can delay your sign-in there. An SSH
tunnel straight to port 8787 is counted separately.

## Token rotation

Write the new token over the old file, then restart:

    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' |
        sudo install -m 600 /dev/stdin /etc/talos/web-token
    sudo systemctl restart talos-web

With compose: rewrite `secret/token`, then
`docker compose -f deploy/web/compose.yml up -d --force-recreate`. The restart
ends every session and the old token stops working.

## Updating

Build the new `dist/` as under Install, then:

    sudo /opt/talos/bin/pip install --require-hashes -r dist/requirements.txt
    sudo /opt/talos/bin/pip install --no-deps --force-reinstall dist/talos-0.1.0-py3-none-any.whl
    sudo systemctl restart talos-sensor talos-web

Compose: `git pull`, then `up -d --build`. To move a base image, `docker pull` it
and copy the digest from `docker image inspect --format '{{.RepoDigests}}' IMAGE`
into both `FROM` lines of `deploy/web/Dockerfile`. Rebuild now and then for
Debian fixes: the pinned digest never moves by itself. The browser must reload
the page after an update.

## What is logged

`talos web` writes to stderr (`journalctl -u talos-web`, `docker logs`).
`--log-format json` gives one JSON object per line; `--log-level` sets the level.
Logged: sign-ins and failed sign-ins with the client address, what was started or
reset, refused streams, skipped input (counts and reasons) and errors. Not logged:
requests, tokens, cookies, traffic contents. The start-up lines go to stdout,
and include the token only when Talos made it up itself.

## Health and metrics

`/healthz` needs no login: `{"ok": true, "mode": ...}`, or 503 with `ok: false`
when the hub or the source has stopped by error. It does not say the sensor is
capturing: watch `talos_sensor_up` for that.

`/metrics` is Prometheus text: flows, alerts, dropped events, stream clients,
per-sensor up, healthy, uptime. When a token is required, send it as a bearer
token (in Prometheus, `authorization: {credentials_file: ...}`):

    sudo cat /etc/talos/web-token | sed 's/^/Authorization: Bearer /' |
        curl -H @- http://127.0.0.1:8787/metrics

The three counters restart at zero on a reset.

## Sizing and disk

Measured in the container with simulated traffic at 100 flows/s and four open
streams: about 27 MB of memory, 4 % of one CPU, and 80 KB/s sent to each browser.
Real replays of the lake and large live backlogs were not measured. At most 32
streams; the page keeps 2000 flows, 400 hosts and 500 alerts. The image is 90 MB
to download, 374 MB on disk.

A replay needs more than live: in the container a 100,000-flow log ran in 256 MB,
and a 1,000,000-flow log (257 MB on disk) was killed there and ran with
`TALOS_MEM=512m`. Each replay may use up to 1 GB.

**Disk.** The sensor starts new log files every 10 minutes, renames the old ones
with their time and deletes the oldest once the log directory passes
`--max-log-mb` (default 2048). Files being written are never deleted, so a very
busy network can exceed it until the next rotation. `talos web` reads everything
written while it runs, rotated or not, but not files rotated before it started;
replay one of those with `--conn-log`. At most 1000 renamed files are
kept, however small: with 10 log types and 10-minute files that is under 17 hours.
Neither limit is a retention period in days.

**Sensor memory.** `--memory-mb` (default 2048) limits each container, so allow
twice that with Suricata. Large rule sets need more; a container killed for
memory is reported on the page with exit 137.

## Privacy

The logs, the page and the API hold traffic metadata: who talked to whom, when,
on which ports, how much, and Suricata alert names. No packet contents are shown,
but this can identify people and what they use, so treat it as personal data.

- Capture only networks you are entitled to monitor, and tell their users where
  the law requires it.
- Anyone with the token sees everything. There are no roles.
- `talos web` keeps data in memory only and writes none of it, except
  temporary files while a large replay is sorted, removed when it ends. The log directory
  is the stored copy: restrict it. It is trimmed by size and number of files only, so delete old files
  yourself if you have a retention rule.
- The browser stores only which panels you collapsed, not traffic.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `cannot listen on 127.0.0.1 port N: Address already in use` | Another process (often an older `talos web`). `ss -ltnp` shows it; or use `--port` / `TALOS_PORT` |
| `host not allowed` | The name in the address bar is not loopback, the bind address or a `--public-host` |
| `reached through a proxy it was not told about` | Add `--public-host NAME` |
| Sign-in works but the next page asks again | With `--public-host` the cookie is `Secure`: use HTTPS |
| `cross-site request refused` | The proxy changes `Host`; pass it through unchanged |
| Page loads, data arrives late or in bursts | The proxy buffers `/api/stream` |
| `cannot read --token-file ...: Permission denied` | The service or container user cannot read it; check `TALOS_UID` |
| `... can be read by other users` | `chmod 600` the token file. Under systemd credentials it may appear although only the service can read the file |
| Sensor `stale` or `down` on the page | `systemctl status talos-sensor`; read `*-console.log` in the log directory |
| `... is still being written by container(s)` | The sensor was killed hard; `docker stop` the ids it names |
| `interface ... not found` | Check `TALOS_IFACE` against `ip link` |
| `image ... is not present` | `docker pull` it |
| `refusing ...: it must belong to you and not be world-writable` | `--out` is owned by another user or open to all: `chown` it to the sensor's user, `chmod 750` |
| `note: ... holds no usable Suricata alert` | The `--eve` file has no alerts Talos can read; the replay runs with no flow marked |
| Flows appear late | Zeek writes a connection when it ends |
| Replay: `No usable temporary directory` | A read-only container needs `--tmpfs /tmp` (compose has it) |
| Container exits with 137 during a replay | Out of memory: raise `TALOS_MEM` |
| Sensor `down`, `killed: if out of memory` | Raise `--memory-mb` |
| Build fails with a certificate for another name | Your DNS filter is blocking `files.pythonhosted.org` |
