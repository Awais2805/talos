// Live mode: no playback panel, and Reset all clears the picture but keeps the sensors and the log files.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  app, assertUntouched, clean, disturb, epochOf, flowId, logDir, moved, pageFlow, post, settled, shot, sleep, snapshot,
  startServer, until,
} from './helpers.mjs';

const dir = logDir();
const flows = Array.from({ length: 60 }, (_, i) => dir.conn({ 'id.orig_h': `10.9.0.${10 + i}`, 'id.resp_h': '10.9.0.200' }));
const sha = (f) => createHash('sha256').update(readFileSync(join(dir.dir, f))).digest('hex');
const view = (page) => page.evaluate((id) => {
  const s = window.__talos.store.state;
  return { flows: s.flows.size, alerts: s.alerts.length, hosts: s.hosts.size, sensors: [...s.sensors.keys()],
    radius: window.__talos.layout.zone(id)?.radius };
}, dir.id);

describe('playback: live mode', { timeout: 60000 }, () => {
  let a;
  before(async () => {
    dir.start();
    const server = await startServer(['--logs', dir.dir]);
    a = await app(['--logs'], { server });
    // the logs are written after the page is up, so the plate grows in front of it
    dir.writeConn(...flows);
    dir.writeEve(dir.alertFor(flows[0], 'E2E before reset'));
    await until(async () => (await view(a.page)).hosts === 61 && (await view(a.page)).alerts === 1, { what: 'the flows' });
  });
  after(async () => {
    dir.stopBeating();
    await a?.close();
  });

  it('hides the playback panel and refuses to play', async () => {
    for (const sel of ['#panel-playback', '#now-playing', '#tabs button[data-tab="playback"]']) {
      assert.equal(await a.page.locator(sel).isVisible(), false, sel);
    }
    assert.ok(await a.page.locator('#reset-all').isVisible());
    assert.equal((await post(a.server, '/api/play', { id: 'office' })).status, 409);
    const list = await (await fetch(`${a.server.url}/api/scenarios`)).json();
    assert.equal(list.enabled, false);
  });

  it('Reset all clears the picture, the layout, the selection, the filters and the camera', async (t) => {
    await settled(a.page);
    const grown = await view(a.page);
    await disturb(a.page);
    const away = await settled(a.page);
    const epoch = await epochOf(a.page);
    const files = [sha('conn.log'), sha('eve.json')];
    await shot(a.page, 'live-before-reset-all');
    await a.page.click('#reset-all');
    await until(async () => (await epochOf(a.page)) !== epoch, { timeout: 5000, what: 'a new epoch' });
    await sleep(2000);
    const after = await view(a.page);
    t.diagnostic(`plate radius ${grown.radius} -> ${after.radius}`);
    assert.deepEqual([after.flows, after.alerts, after.hosts, after.sensors], [0, 0, 0, [dir.id]]);
    assert.ok(grown.radius > 8, 'the plate never grew, so its reset proves nothing');
    assert.equal(after.radius, 8, 'the layout kept the old plate size');
    await assertUntouched(a.page);
    assert.ok(moved(away, await settled(a.page)) > 5, 'the camera stayed where the person left it');
    assert.equal((await snapshot(a.server)).stats.flows_total, 0);
    assert.deepEqual([sha('conn.log'), sha('eve.json')], files, 'a log file was changed');
    assert.ok(existsSync(join(dir.dir, 'sensor.json')));
    assert.equal(await a.page.locator('#flow-rows tr').count(), 0);
    await shot(a.page, 'live-after-reset-all');
  });

  it('then shows only new traffic, with the sensor still up', async () => {
    const c = dir.conn({ 'id.resp_h': '10.9.0.99' });
    dir.writeConn(c);
    await until(() => pageFlow(a.page, flowId(dir, c)), { timeout: 4000, what: 'a new flow' });
    const v = await view(a.page);
    assert.deepEqual([v.flows, v.hosts], [1, 2]);
    assert.equal((await snapshot(a.server)).sensors[0].state, 'up');
  });

  it('ran without console or CSP errors', () => {
    a.problems.failed = a.problems.failed.filter((f) => !f.includes('/api/play'));
    clean(a.problems);
  });
});
