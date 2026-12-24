# Web client browser tests

A real `talos web` process, driven in the installed Chrome (headless, software WebGL) by
`playwright-core` and node's test runner. Written against `docs/web-client.md`.

    cd tests/web_e2e
    npm ci              # once; downloads no browser
    npm test            # every file, one after another
    npm run test:live   # one file

| File | Covers |
|---|---|
| demo.test.mjs | badge and labelling of simulated traffic, snapshot vs store, animated canvas, CSP, POST on two paths only |
| live.test.mjs | tailing a log directory, alert matching, hostile strings, bad input, stale/down, reconnect |
| interact.test.mjs | selection, canvas picking, filters, keys, three viewport sizes, reduced motion |
| load.test.mjs | 2000 flows at once, then 200/s for 15 s; caps and main-thread blocking |
| lab.test.mjs | real packets on an isolated Docker network through `talos sensor` (skips without Docker and `zeek/zeek:8.2.1`) |
| playback-catalogue.test.mjs | every simulation plays; the attackers, victims and benign users that appear are the numbers chosen |
| playback-setups.test.mjs | dataset setups: published beside chosen, numbers appear, always called simulated |
| playback-controls.test.mjs | one attack only, edits survive events, bad values refused, Play leaves random mode |
| playback-reset.test.mjs | Reset and Reset all: empty new epoch, selection, filters, camera, same flows from the first |
| playback-sync.test.mjs | two tabs follow each other; server restart |
| playback-live.test.mjs | live mode: no panel; Reset all keeps sensors and log files and forgets the layout |
| playback-random.test.mjs | random mixes, Reset of a mix, one real 45 s mix change |
| playback-replay.test.mjs | real replay of a temporary lake: speed, start, REPLAY, REPLAY + SIMULATED, no borrowed roles |
| spacing.test.mjs | on-screen gap between neighbouring hosts at 1440x900 |
| a11y.test.mjs | accessibility: focus, announcements, contrast modes, names, narrow screens |
| controls.test.mjs | keyboard and pointer control of the view, Pause, what the playback panel says |
| remote.test.mjs | token and TLS: login, wrong token, sign-out, lost session, restart (needs `openssl`) |

Each file runs alone and takes about a minute at most. Run one at a time: Chrome with software rendering
is heavy. Frame rate is printed, never asserted. Unless a test writes its own, `TALOS_CONFIG` points at a
file that does not exist, so no dataset on this machine is listed or read.

    node playback-reset.test.mjs

To prove the reset tests can fail, copy `src/talos` to a temporary directory, break the copy, and run with
`PYTHONPATH` set to that directory.

| Variable | Default |
|---|---|
| `TALOS_PYTHON` | `/home/ar/.venvs/talos/bin/python` |
| `CHROME` | `/usr/bin/google-chrome` |
| `TALOS_SHOTS` | `$TMPDIR/talos-web-shots` (screenshots) |

Selectors rely on the ids in `static/index.html` and on `window.__talos = {store, stage, layout}`.
