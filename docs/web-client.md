# Talos web client

A local web page that shows network traffic in 3D and where the NIDS sensors are
operating. This file is the interface contract: code follows it, not the reverse.

## What it may claim

Talos has no trained model and no detection engine yet (`src/talos/engine/` and
`src/talos/model/` are empty). So:

- The client never says or implies "Talos detected". Every verdict names its source.
- A flow nobody judged is `unscored`. It is never drawn or described as benign.
  A benign label its method marks `uncertain` counts as nobody's judgement: `unscored`, with a note.
- `engine` reports layer 1 and layer 2 as `not_built`, and the page shows it.
- Demo data always carries a permanent `SIMULATED` badge. Replay shows `REPLAY`.
- Null means "not measured". Show "not measured", never 0.
- Zeek writes a conn record when a connection ENDS, so live flows appear on
  close. The page says so.

## Shape

    packets -> `talos sensor` (Zeek + optional Suricata in Docker) -> log directory
            -> `talos web` (source -> Hub -> HTTP + SSE) -> browser (three.js)

    src/talos/web/
      model.py          dataclasses + JSON shape
      hub.py            state, aggregation, alert matching, subscribers
      sources/base.py   Source protocol
      sources/zeek.py   tails conn.log / eve.json / sensor.json
      sources/lake.py   replays a lake table or a conn.log file
      sources/simulate.py  simulated traffic from a scenario and a setup
      sources/player.py    catalogue, playback, random mixes, reset
      server.py         Starlette app
      auth.py           access token, sessions, login limits
      cli.py            `talos web`
      sensor.py         `talos sensor`
      static/           index.html, login.html, css/, js/, vendor/three (0.188.0, MIT)

Python >= 3.10. Extra: `web = ["starlette>=0.40", "uvicorn>=0.30"]`. Nothing else.
Browser code: plain ES modules, no build step, import map `three` ->
`/vendor/three/three.module.js` and `three/addons/controls/OrbitControls.js` ->
`/vendor/three/OrbitControls.js`. Nothing loads from the network.

## Python interfaces

model.py: dataclasses, each with `to_dict()` giving exactly the JSON below.
Times are epoch seconds UTC (float).

    Verdict(status, klass=None, source=None, detail=None, confidence=None, severity=None)
    Flow(id, ts, sensor, src, sport, dst, dport, proto, service, duration,
         orig_bytes, resp_bytes, orig_pkts, resp_pkts, state, verdict=Verdict("unscored"))
    Alert(id, ts, sensor, src, sport, dst, dport, proto, signature, category,
          severity, source, flow_id=None)
    Sensor(id, name, kind, host, interface, networks, tools, state, started,
           last_seen, flows_total, flows_per_s, alerts_total, capture_loss, message)
    flow_from_zeek(record: dict, sensor_id: str) -> Flow      # raises ValueError if unusable
    alert_from_eve(record: dict, sensor_id: str) -> Alert | None   # None if not an alert

hub.py:

    Hub(mode, max_flows=2000, max_hosts=400, max_alerts=500, clock=time.time)
      add_flows(list[Flow]); add_alert(Alert); update_sensor(Sensor)
      snapshot() -> dict
      subscribe() -> asyncio.Queue; unsubscribe(queue)   # items: (event, data_dict)
      async run()      # `sensors` and `stats` every second (a new sensor before its first flows), flows every 100 ms

  All calls happen on the event loop thread. A full subscriber queue (max 256) is
  dropped and that client told to resync; a slow browser never blocks ingest.
  The hub owns per-sensor counters (flows_total, flows_per_s, alerts_total);
  sources set the other sensor fields.
  In live mode rates count only flows that ended in the last 30 s, so a log backlog
  read at startup is never shown as current traffic. Hub keeps its counters on update_sensor.
  Alert matching: same sensor, same proto, same 5-tuple in either direction, alert ts within
  [flow.ts - 2, flow.ts + (duration or 0) + 2]. Unmatched alerts wait 300 s for
  their flow, because conn records arrive on close. A match sets the flow's
  verdict and re-emits it (same id = replace).

sources/base.py:

    class Source(Protocol):
        mode: str                       # live | replay | demo
        async def run(self, hub) -> None    # until cancelled; replay may return

server.py: `create_app(hub, source, allowed_hosts=None, auth=None, public_hosts=(),
loopback_bind=False) -> Starlette`
cli.py: `main(argv, config_path=None) -> int`; sensor.py: the same signature.

## HTTP

| Path | Returns |
|---|---|
| `GET /` | index.html |
| `GET /api/snapshot` | snapshot JSON |
| `GET /api/stream` | SSE: `snapshot` first, then `flows`, `alert`, `sensors`, `stats`, `resync`; `stats` every second, or a comment ping after 15 s of silence |
| `GET /healthz` | `{"ok": true, "mode": ...}` |
| `/js /css /vendor` | static files |

Only `/api/play` and `/api/reset` accept POST (see Playback), and `/login` and
`/logout` when a token is in use; everything else is GET/HEAD. Binds 127.0.0.1:8787 by default. Host header is
checked (DNS rebinding), no CORS headers, strict CSP (`default-src 'self'`; the
import map is allowed by hash), nosniff, no-referrer. Binding to another address
needs `--allow-remote` and always requires the access token (see Remote access).

## JSON

    snapshot = { v: 1, mode, now, sensors: [Sensor], hosts: [Host], flows: [Flow newest last],
                 alerts: [Alert newest last], stats: Stats, engine: Engine }
    Verdict  = { status: "unscored"|"alert"|"labelled", klass, source, detail, confidence, severity }
    Flow, Alert, Sensor = the dataclass fields above
    Host     = { ip, internal, sensor, flows, bytes, alerts, first_seen, last_seen, shared }
    Stats    = { flows_total, flows_per_s, bytes_per_s, alerts_total, hosts, dropped,
                 by_proto: {tcp: n}, by_verdict: {unscored: n, alert: n, labelled_attack: n, labelled_benign: n} }
    Engine   = { l1: {state: "not_built", note}, l2: {state: "not_built", note} }

    SSE data: flows = {flows: [Flow], hosts: [changed Host]}; alert = Alert;
              sensors = {sensors: [Sensor]}; stats = Stats; resync = {}

- `verdict.source`: `suricata`, or `label:<method>` for lake labels. `klass`:
  taxonomy class for labels, signature category for alerts.
- `Sensor.state`: `up` (heartbeat < 10 s), `stale` (older), `down` (stopped or
  never started). `kind`: zeek | replay | demo. `tools`: ["zeek","suricata"].
- `Host.internal`: inside a declared network, or in a private range. `Host.sensor`:
  the sensor whose network holds it. A private host outside every declared network
  is internal with sensor null: nothing watches it. Private hosts seen by a sensor that
  declares no networks (a replay) belong to that sensor, as do link-local ones.
- `Host.shared`: one address was seen by several sensors, at least one of which
  declares no networks (a replay beside a simulation). It may stand for several
  machines: its counts are combined, the page says so, and it gets no role.
- Flow id: Zeek `uid` prefixed `<sensor>:`.

## Log directory (written by `talos sensor`, read by the live source)

    conn.log      Zeek NDJSON      eve.json   Suricata EVE (optional)
    sensor.json   {id,name,host,interface,networks,tools,state:"running"|"stopped",started,heartbeat,message}
                  rewritten atomically every 2 s

`capture_loss.log`, if Zeek writes one, gives the loss shown for the sensor. The tailer survives missing files, partial last lines, truncation, rotation and
malformed lines (counted, logged once, never fatal). `--logs` repeats: one
directory per sensor.

## Commands

    talos web                                   player, starts with the `office` simulation
    talos web --scenario ID [--attackers N] [--victims N] [--benign N] [--rate N] [--attack NAME] [--seed N]
    talos web --random [--seed N]               random mixes
    talos web --logs DIR [--logs DIR2]          live
    talos web --conn-log FILE [--eve FILE] [--speed 10] [--limit N]   replay a Zeek log
    talos web --dataset D [--method schedule] [--speed 10] [--limit N]   replay the lake
              --host 127.0.0.1 --port 8787 --allow-remote
    talos sensor --iface IFACE --out DIR [--suricata] [--rules FILE] [--id ID] [--name NAME]
                 [--max-log-mb N] [--memory-mb N]

## Browser modules (static/js)

    store.js        createStore() -> { state, apply(event, data), on(fn) -> off,
                      select(kind, id), setFilter(patch), resetFilter(), visibleFlows(), hold(on) }
                    state = { mode, connected, sensors: Map, hosts: Map, flows: Map (max 2000),
                      alerts: [], stats, engine, selection: {kind:"host"|"flow"|"sensor", id}|null,
                      filter: {verdict:"all"|"unscored"|"alert"|"labelled_attack"|"labelled_benign",
                      proto:"all"|..., sensor:"all"|id, text:""} }
                    listeners get (type, payload): "snapshot","flows","alert","sensors",
                      "stats","selection","filter","connection"
                    hold(true) is Pause: `state` becomes one frozen copy for every panel and layer
                      (selection and filters act on it) until hold(false) catches up in a snapshot;
                      only the connection and a sensor going down or coming back still show
    api.js          scenarios, play, reset, sign-out requests
    stream.js       connect(store, url="/api/stream") -> { close() }; backs off, resyncs
    scene/layout.js pure: createLayout() -> { update(sensors, hosts, roles), hostPosition(ip) -> {x,y,z}|null,
                      sensorPosition(id), zone(id) -> {center, radius}, bounds() }
    scene/stage.js  createStage(canvas, {bounds}) -> { scene, camera, controls, add(layer), remove(layer),
                      focus(position, distance), resetView(), start(), stop(), resize(), info(),
                      orbit(), pan(), zoom(), setPaused(on), time(), dispose() }
    scene/hosts.js  createHostLayer(store, layout) -> Layer
    scene/flows.js  createFlowLayer(store, layout) -> Layer
    scene/sensors.js createSensorLayer(store, layout) -> Layer
    Layer = { object3d, update(dt, t), pick(raycaster) -> {kind,id,distance}|null, dispose() }
    ui/*.js         panels; main.js wires everything and sets window.__talos =
                      { store, stage, layout } for tests

Layout: each sensor's network is a round plate with its hosts in rings, plates side
by side, in two rows from four plates on. Hosts outside every network sit on a wide arc behind them. The
sensor stands on the plate edge facing that arc: traffic crossing the boundary
passes through it. Positions are deterministic: a host keeps its slot, and moves only
when a plate grows by a size step or a fourth plate folds the row in two. On a plate that
holds both victims and benign users, victims take the back and the rest the front.

## Look

Dark, precise instrument; no glow soup, no neon grid, no gradients on text.
Tokens (css/app.css, mirrored by `scene/palette.js`):

    --bg #0b0e11  --panel #12171c  --line #242c34  --text #e6ebef  --muted #93a1ad
    --unscored #8aa0b4  --attack #ff5c39  --benign #3fb59f  --sensor #f0c64a

Colour is never the only signal: attack flows are also thicker and carry a
marker, stale sensors are dashed and labelled. System sans for text, tabular
numerals. Honours prefers-reduced-motion. All strings from traffic are
attacker-controlled: textContent only, never innerHTML.

## Playback

Every mode except live runs through a `Player`, so the page can switch what is
playing, change the setup, shuffle and reset without a restart.

Three groups of entries:

1. **Simulations**: made-up networks (`office`, `ddos`, `scan`, `bruteforce`,
   `botnet`, `web`, `insider`, `calm`, `outage`).
2. **Dataset setups, simulated**: ids `setup:<dataset>`, built from the attack
   manifests: the attacker and victim addresses they name, attack names and order
   (CIC-DDoS 2019 names no attackers: those are invented). The
   flows are SIMULATED, and every place that names one says so.
3. **Your datasets**: ids `lake:<dataset>`, a real replay, listed only when the lake
   holds the dataset (labelled `schedule` table preferred, else parquet). A remote
   lake is not probed at start; the note says to use `--dataset`. A file or dataset
   given on the command line is listed too, as `file:<name>` or `lake:<dataset>`.

Published setups (checked on the CIC pages 2026-12-22; shown as `published`, each
with its `source` URL https://www.unb.ca/cic/datasets/{ids-2017,ids-2018,ddos-2019}.html):

| Dataset | Attackers | Victims | Benign users |
|---|---|---|---|
| cic-ids-2017 | 4 machines (1 Kali, 3 Windows) | 8 named in the schedule | 25 profiled |
| cic-ids-2018 | 50 machines, 17 named in the schedule | 420 machines and 30 servers, 14 named in the schedule | not published |
| cic-ddos-2019 | not published | 2 named in the schedule (1 web server per day) | 25 profiled |

Manifest lists give two addresses for one NATed machine: victims are the private
ones, attackers the public ones. Counts that differ from the published numbers are
the player's choice and are never presented as the dataset's.

Ground truth in a simulation is known by construction, so its flows carry
`labelled` verdicts with source `label:simulation`; some attack flows also raise an
alert whose signature starts `SIMULATED`.

### Python

    simulate.py
      Phase(name, klass)                    klass: a taxonomy class
      Scenario(id, name, group, about, phases, attackers, victims, benign, rate, ...)
      Setup(attackers, victims, benign, rate, attack=None)    attack: one phase name, or None = all in order
      LIMITS = {"attackers": (0, 60), "victims": (1, 40), "benign": (0, 150), "rate": (1, 100)}
      SCENARIOS: dict[str, Scenario]; dataset_scenarios() -> dict[str, Scenario]; PUBLISHED: dict[str, dict]
      Simulation(scenario, setup, seed=7, lane=0, phases=None, clock=time.time)
        mode = "demo"; async run(hub); step(hub); describe() -> Item
      `lane` (0-3) keeps addresses and sensor ids of simulations played together apart.
    lake.py
      ReplaySource.from_file / from_lake gain sensor_id="replay" and start=0.0 (0..1, fraction of the
      time span to start at); describe() -> Item
    player.py
      Catalogue(config=None): entries() -> list[Entry]; note: str | None; build(spec, lane=0, rng=None) -> source
      Player(catalogue, spec=None, seed=None): mode; async run(hub); async play(spec); async reset()
      A Spec is the /api/play body. play and reset raise ValueError(one clear line) when they cannot start,
      and then what was playing keeps playing.
    hub.py
      reset(mode=None, playback=None, keep_sensors=False)   drops all state, new epoch, publishes `snapshot`
      set_playback(playback)                                publishes `playback`

Random mode plays a mix of 1 to 3 entries at once for 45 s, then a new mix: random
entries (at most one per dataset), counts, rate, attack subset and order, and for
real datasets a random start and speed. Real datasets are always eligible when
present. At most 200 simulated hosts per mix; the hub's 400 bounds the rest.

### HTTP

| Path | Body | Returns |
|---|---|---|
| `GET /api/scenarios` | | `{enabled, signed_in, note, limits, entries: [Entry]}`; `enabled` is false in live mode; `signed_in` is true when the request carries a valid session, so the page offers Sign out; `limits` maps each number to `[low, high]`, `speed` included |
| `POST /api/play` | Spec | 200 `{playback}`; 400 `{error}`; 409 in live mode |
| `POST /api/reset` | `{}` | 200 `{ok: true}`: playback restarts from its first flow with the same setup; a random mix restarts too; live clears the picture and keeps the sensors and the logs |

POST needs `Content-Type: application/json`, a body of at most 4 KB, and an
`Origin` that is absent or matches the Host; `Sec-Fetch-Site: cross-site` is
refused. Unknown keys, wrong types and values outside LIMITS are 400, never clamped.

    Spec  = {id, attackers?, victims?, benign?, rate?, attack?, seed?}      a simulation
          | {id, speed?, start?}                                          a real replay (speed 0.1..1000)
          | {id: "random", seed?}
    Entry = {id, name, group: "simulation"|"setup"|"dataset", about, attacks: [name], defaults: Spec without id,
             published: {attackers, victims, benign, source}|null}     published values are text or null
    Playback = {id, name, random: bool, started, next_at: epoch s|null, items: [Item]}
    Item  = {id, name, kind: "simulation"|"replay", basis: text, phase: attack name|null, sensors: [id],
             setup: {attackers, victims, benign, rate}|null, speed, start, published, roles: {ip: Role}}
    Role  = "attacker" | "victim" | "benign user"
    snapshot gains `epoch` (string, new after every reset) and `playback` (null in live mode)
    mode gains "mixed": real replay and simulation together, badge REPLAY + SIMULATED
    new SSE event: playback = Playback, sent when it changes (a phase, a new mix)

Replay setups count only addresses the manifest names; benign is null (not published
per address).

### Browser

    store.js   state gains epoch, playback, roles: Map(ip -> Role). A snapshot whose epoch differs from the
               held one clears the selection and a sensor filter, and emits "reset" BEFORE "snapshot".
               New event type "playback". resetFilter() restores the default filter.
    layout.js  reset() forgets every slot and plate. main.js calls it on "reset", before the layers.
    layers     on "reset" drop everything retained (fading links, labels) at once.
    stage.js   resetView() on "reset".
    ui/playback.js   the panel: grouped picker, attackers / victims / benign users / rate / attack for a
               simulation, speed / start for a replay, Play, Random, Reset. Hidden in live mode.
    #now-playing     a strip under the top bar: what is playing, the current attack, the counts.
    Reset all        in the view overlay, in every mode: POST /api/reset, clears selection and filters, resets the
               camera. "Reset view" stays camera only.

Spacing: hosts, rings, plates and the outside arc sit clearly apart. At the default
camera at 1440x900, neighbouring hosts of a 30-host plate have a visible gap at least
as wide as a host.

## Remote access

Loopback needs no login. `--allow-remote` always needs a token: `TALOS_WEB_TOKEN`,
or `--token-file FILE`, else a random one printed once at start. Tokens under 16
characters are refused. `/login` is a plain form (POST, rate limited); success sets a
session cookie (HttpOnly, SameSite=Strict, Secure under TLS) that is not the token
itself. Everything but `/healthz`, the login page with its stylesheet and the empty favicon
returns 401, or redirects to `/login` for a page. Tokens never appear in URLs or logs and are compared in constant time.
`--public-host NAME` (repeatable) is required behind a reverse proxy or when a
container is reached by name: it accepts that Host and always needs the token, even
on loopback. Without it a loopback server refuses requests carrying proxy headers.
`/metrics` also accepts `Authorization: Bearer <token>`.
`--tls-cert FILE --tls-key FILE` serve HTTPS; without them a remote bind warns that
traffic is not encrypted.

## Operating it

- `GET /healthz`: `{ok, mode}`; 503 with `ok: false` when the hub or the source has stopped by error.
- `GET /metrics`: Prometheus text: flows, alerts, dropped events, stream clients, per-sensor up, uptime.
- `--log-format text|json`, `--log-level`. Logs never hold a token, a cookie or traffic contents.
- At most 32 streams at once; more get 503 with Retry-After. At most 256 connections;
  request headers must arrive within 10 s, and a client that reads nothing for 60 s is
  dropped. A client that falls 20,000 flows behind is resynced.
- `deploy/web/`: container image, compose file, two systemd units. All run as a non-root user, read-only.
