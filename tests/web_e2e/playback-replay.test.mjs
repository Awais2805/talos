// A real replay of a small parquet lake built in a temporary directory, and its mix with simulations.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  PYTHON, REPO, app, clean, epochOf, play, playing, post, shot, sleep, snapshot, startServer, until, watch,
} from './helpers.mjs';

// Addresses the simulations use in lanes 0 to 2, so that a mix is bound to collide with them.
const SHARED = [0, 1, 2].flatMap((l) => [`10.${10 + 40 * l}.0.100`, `10.${20 + 40 * l}.0.10`, `10.${200 + l}.0.100`, `203.0.113.${60 * l + 1}`])
  .concat(['192.168.10.50', '205.174.165.73', '192.168.10.51', '10.10.0.101', '10.20.0.11', '192.0.2.1']);

const MAKE = `
import sys, duckdb
from pathlib import Path
from talos.common.config import Config
from talos.data.flows import feature_space_of
cfg = Config({"lake": {"root": sys.argv[1]}, "datasets": {"lab-day": {}}})
out = Path(cfg.zone("parquet", "lab-day", feature_space=feature_space_of(cfg))) / "Monday"
out.mkdir(parents=True)
ips = sys.argv[2].split(",")
pick = "[" + ",".join(repr(i) for i in ips) + "]"
duckdb.connect().execute(f"""COPY (SELECT 1499000000.0 + i AS ts, 'u' || i AS uid,
  {pick}[1 + i % {len(ips)}] AS "id.orig_h", 40000 AS "id.orig_p",
  {pick}[1 + (i + 1) % {len(ips)}] AS "id.resp_h", 80 AS "id.resp_p", 'tcp' AS proto
  FROM range(2000) t(i)) TO '{out / 'conn.parquet'}' (FORMAT PARQUET)""")
`;

describe('playback: a real replay', { timeout: 60000 }, () => {
  let a, tmp;
  before(async () => {
    tmp = mkdtempSync(join(tmpdir(), 'talos-e2e-lake-'));
    const root = join(tmp, 'lake');
    execFileSync(PYTHON, ['-c', MAKE, root, SHARED.join(',')], { cwd: REPO, timeout: 30000 });
    writeFileSync(join(tmp, 'config.yml'), `lake:\n  root: ${root}\ndatasets:\n  lab-day: {}\n`);
    a = await app([], { server: await startServer([], { config: join(tmp, 'config.yml') }) });
    await watch(a.page);
  });
  after(async () => {
    await a?.close();
    if (tmp) rmSync(tmp, { recursive: true, force: true });
  });

  const firstIndex = () => a.page.evaluate(() => Number(window.__seen.flows[0]?.id.split(':u')[1]));

  it('lists the lake under "Your datasets"', async () => {
    const texts = await a.page.locator('#pb-entry optgroup[label="Your datasets"] option').allTextContents();
    assert.deepEqual(texts, ['lab-day']);
  });

  it('replays it as REPLAY, and speed and start do what they say', async (t) => {
    let p = await play(a.page, 'lake:lab-day', { speed: 5, start: 0 });
    assert.deepEqual([p.items[0].kind, p.items[0].speed, p.items[0].start], ['replay', 5, 0]);
    await until(async () => (await a.page.locator('#mode').innerText()).trim() === 'REPLAY', { what: 'REPLAY badge' });
    await sleep(3000);
    const slow = (await snapshot(a.server)).stats.flows_total;
    assert.equal(await firstIndex(), 0);
    assert.equal((await a.page.locator('#np-items .np-badge').allInnerTexts()).join(), 'REPLAY');
    assert.doesNotMatch(await a.page.locator('#now-playing').innerText(), /SIMULATED/i);
    assert.deepEqual(await a.page.evaluate(() => window.__seen.flows.filter((f) => f.verdict.status !== 'unscored').length), 0);

    p = await play(a.page, 'lake:lab-day', { speed: 60, start: 50 });
    assert.deepEqual([p.items[0].speed, p.items[0].start], [60, 0.5]);
    await sleep(3000);
    const fast = (await snapshot(a.server)).stats.flows_total;
    const index = await firstIndex();
    t.diagnostic(`3 s at 5x: ${slow} flows; at 60x: ${fast}; first flow from 50% is u${index}`);
    assert.ok(slow >= 8 && slow <= 30, `5x for 3 s of a 1 flow/s log gave ${slow}`);
    assert.ok(fast >= 110 && fast <= 280, `60x for 3 s gave ${fast}`);
    assert.ok(index >= 995 && index <= 1005, `start 50% began at u${index}`);
    await shot(a.page, 'replay');
  });

  it('refuses a bad speed or start and keeps replaying', async () => {
    const epoch = await epochOf(a.page);
    for (const [field, value, message] of [['speed', '0', /Speed/], ['speed', '1001', /Speed/], ['start', '101', /Start/]]) {
      await a.page.fill('#pb-speed', '5');
      await a.page.fill('#pb-start', '0');
      await a.page.fill(`#pb-${field}`, value);
      await a.page.click('#pb-play');
      await sleep(150);
      assert.match(await a.page.locator('#pb-status').innerText(), message, `${field}=${value}`);
    }
    assert.equal((await post(a.server, '/api/play', { id: 'lake:lab-day', rate: 5 })).status, 400);
    assert.equal(await epochOf(a.page), epoch);
  });

  it('a random mix of replay and simulation says REPLAY + SIMULATED, and replayed hosts get no simulated role', async (t) => {
    let found;
    for (let seed = 1; seed <= 60 && !found; seed++) {
      await post(a.server, '/api/play', { id: 'random', seed });
      const { playback } = await snapshot(a.server);
      const roles = Object.assign({}, ...playback.items.filter((i) => i.kind === 'simulation').map((i) => i.roles));
      if (playback.items.some((i) => i.kind === 'replay') && SHARED.filter((ip) => roles[ip]).length >= 3) found = { seed, playback, roles };
    }
    assert.ok(found, 'no seed up to 60 mixed the replay with a simulation sharing its addresses');
    t.diagnostic(`seed ${found.seed}: ${found.playback.items.map((i) => i.id)}; shared: ${SHARED.filter((ip) => found.roles[ip]).join(' ')}`);
    await until(async () => (await a.page.locator('#mode').innerText()).trim() === 'REPLAY + SIMULATED', { what: 'mixed badge' });
    assert.deepEqual((await a.page.locator('#np-items .np-badge').allInnerTexts()).sort(),
      found.playback.items.map((i) => (i.kind === 'replay' ? 'REPLAY' : 'SIMULATED')).sort());
    const replaySensor = found.playback.items.find((i) => i.kind === 'replay').sensors[0];
    await a.page.selectOption('#f-sensor', replaySensor);
    await until(() => a.page.locator('#flow-rows tr').count(), { timeout: 10000, what: 'replayed rows' });
    await sleep(2500);
    const tagged = await a.page.locator('#flow-rows tr').evaluateAll((rows) => rows.flatMap((tr) =>
      [...tr.querySelectorAll('.role')].filter((r) => r.textContent).map((r) => r.closest('td').textContent)));
    await shot(a.page, 'mixed');
    assert.deepEqual([...new Set(tagged)].slice(0, 8), [], 'replayed rows carry a simulation\'s role');
    // the same must hold in the details of a replayed flow to a shared address
    await a.page.locator('#flow-rows tr', { hasText: SHARED.find((ip) => found.roles[ip]) }).first().click();
    await sleep(500);
    await shot(a.page, 'mixed-details');
    assert.doesNotMatch(await a.page.locator('#inspector-body').innerText(), /attacker|victim|benign user/i);
    await a.page.evaluate(() => { window.__talos.store.select(null); window.__talos.store.resetFilter(); });
  });

  it('ran without console, CSP or request errors', () => clean(a.problems));
});
