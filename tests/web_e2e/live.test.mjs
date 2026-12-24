import assert from 'node:assert/strict';
import { truncateSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  flowId, launch, logDir, openPage, pageFlow, ready, shot, sleep, snapshot, startServer, until,
} from './helpers.mjs';

const XSS = '<img src=x onerror="window.__pwned=1">';
const bodyText = (page) => page.evaluate(() => document.body.innerText);

describe('live mode', { timeout: 58000 }, () => {
  let server, browser, page, problems;
  const dir = logDir();

  before(async () => {
    dir.start();
    dir.writeConn(dir.conn());
    server = await startServer(['--logs', dir.dir]);
    browser = await launch();
    ({ page, problems } = await openPage(browser, server.url));
    await ready(page);
  });
  after(async () => {
    dir.stopBeating();
    await browser?.close();
    await server?.stop();
  });

  it('is not badged as simulated or replay', async () => {
    assert.equal(await page.evaluate(() => window.__talos.store.state.mode), 'live');
    const text = await bodyText(page);
    assert.doesNotMatch(text, /SIMULATED|REPLAY/);
    assert.match(text, /appears? when (a|its) connection ends/i, 'page should say live flows appear when a connection closes');
    assert.equal(await page.locator('#panel-playback').isVisible(), false);
    assert.equal(await page.locator('#now-playing').isVisible(), false);
    assert.equal((await snapshot(server)).playback, null);
  });

  it('shows an appended flow in the table and the 3D data within 2 s', async (t) => {
    const c = dir.conn({ 'id.resp_h': '10.9.0.77', 'id.resp_p': 4477 });
    const t0 = Date.now();
    dir.writeConn(c);
    await until(() => page.evaluate((id) => {
      const f = window.__talos.store.state.flows.get(id);
      return f && window.__talos.layout.hostPosition(f.dst)
        && [...document.querySelectorAll('#flow-rows tr')].some((tr) => tr.innerText.includes('10.9.0.77:4477'));
    }, flowId(dir, c)), { timeout: 2000, every: 50, what: 'flow in store, layout and page' });
    t.diagnostic(`visible after ${Date.now() - t0} ms`);
    const f = await pageFlow(page, flowId(dir, c));
    assert.equal(f.verdict.status, 'unscored');
    assert.equal(f.verdict.source, null);
  });

  it('matches an alert that arrives before its flow', async () => {
    const c = dir.conn({ 'id.resp_h': '10.9.0.31', 'id.resp_p': 8001 });
    dir.writeEve(dir.alertFor(c, 'E2E alert-first'));
    await sleep(1200);
    dir.writeConn(c);
    const f = await until(async () => {
      const f = await pageFlow(page, flowId(dir, c));
      return f?.verdict.status === 'alert' && f;
    }, { timeout: 4000, what: 'flow marked by an earlier alert' });
    assert.equal(f.verdict.source, 'suricata');
  });

  it('matches an alert that arrives after its flow, in either direction', async () => {
    const c = dir.conn({ 'id.resp_h': '10.9.0.32', 'id.resp_p': 8002 });
    dir.writeConn(c);
    await until(() => pageFlow(page, flowId(dir, c)), { timeout: 4000, what: 'flow' });
    // Suricata reports a server-to-client hit with the tuple reversed
    dir.writeEve(dir.alertFor(c, 'E2E alert-after', {
      src_ip: c['id.resp_h'], src_port: c['id.resp_p'], dest_ip: c['id.orig_h'], dest_port: c['id.orig_p'],
    }));
    const f = await until(async () => {
      const f = await pageFlow(page, flowId(dir, c));
      return f?.verdict.status === 'alert' && f;
    }, { timeout: 4000, what: 'flow marked by a later alert' });
    assert.equal(f.verdict.source, 'suricata');
    await until(async () => (await page.locator('#alert-list').innerText()).includes('E2E alert-after'),
      { timeout: 3000, what: 'alert in the alert list' });
    assert.match(await page.locator('#alert-list').innerText(), /suricata/i);
    const row = page.locator('#flow-rows tr', { hasText: '10.9.0.32:8002' });
    await until(async () => /alert.*suricata/i.test(await row.innerText()), { timeout: 3000, what: 'row marked' });
  });

  it('calls a private host outside every declared network internal, with no sensor', async () => {
    const c = dir.conn({ 'id.orig_h': '192.168.77.5', 'id.resp_h': '93.184.216.34' });
    dir.writeConn(c);
    await until(() => pageFlow(page, flowId(dir, c)), { timeout: 4000, what: 'flow' });
    const hosts = await until(async () => {
      const h = Object.fromEntries((await snapshot(server)).hosts.map((h) => [h.ip, h]));
      return h['192.168.77.5'] && h;
    }, { what: 'hosts in the snapshot' });
    assert.deepEqual([hosts['192.168.77.5'].internal, hosts['192.168.77.5'].sensor], [true, null]);
    assert.deepEqual([hosts['93.184.216.34'].internal, hosts['93.184.216.34'].sensor], [false, null]);
    assert.deepEqual([hosts['10.9.0.10'].internal, hosts['10.9.0.10'].sensor], [true, dir.id]);
  });

  it('matches an alert only to a flow of the same sensor', async () => {
    const other = logDir({ id: 'other', name: 'Other sensor', networks: ['10.8.0.0/24'] });
    other.start();
    const second = await startServer(['--logs', dir.dir, '--logs', other.dir]);
    try {
      const c = dir.conn({ 'id.resp_h': '10.9.0.34', 'id.resp_p': 8004 });
      other.writeEve(dir.alertFor(c, 'E2E wrong sensor'));
      await sleep(1200);
      dir.writeConn(c);
      const snap = await until(async () => {
        const s = await snapshot(second);
        return s.flows.some((f) => f.id === flowId(dir, c)) && s.alerts.some((a) => a.sensor === 'other') && s;
      }, { timeout: 6000, what: 'flow and alert' });
      assert.equal(snap.flows.find((f) => f.id === flowId(dir, c)).verdict.status, 'unscored');
      assert.equal(snap.alerts.find((a) => a.sensor === 'other').flow_id, null);
      assert.equal(snap.sensors.length, 2);
    } finally {
      other.stopBeating();
      await second.stop();
    }
  });

  it('renders a hostile signature as text and runs nothing', async () => {
    const c = dir.conn({ 'id.resp_h': '10.9.0.33', service: XSS });
    dir.writeConn(c);
    dir.writeEve(dir.alertFor(c, XSS));
    await until(async () => (await bodyText(page)).includes(XSS), { timeout: 4000, what: 'literal signature on the page' });
    // open every view of it: the flow and the alert detail
    await page.evaluate((id) => window.__talos.store.select('flow', id), flowId(dir, c));
    await sleep(500);
    await shot(page, 'live-alert');
    assert.equal(await page.evaluate(() => window.__pwned ?? null), null);
    assert.equal(await page.locator('img[src="x"]').count(), 0);
    await page.evaluate(() => window.__talos.store.select(null, null));
    assert.deepEqual(problems.csp, []);
    assert.deepEqual(problems.dialogs, []);
  });

  it('survives malformed, partial and truncated input', async () => {
    dir.writeConn('{not json', '', '[1,2]', 'null', '7', '"x"', '{}', '{"ts":"abc","uid":1}', '\u0000\u0001garbage',
      JSON.stringify(dir.conn({ ts: 'NaN' })), JSON.stringify(dir.conn({ 'id.orig_p': 'many' })));
    dir.writeEve('{nope', '{"event_type":"alert"}', '{"event_type":"stats"}', 'null');
    const part = dir.conn({ 'id.resp_h': '10.9.0.41' });
    const line = JSON.stringify(part);
    appendFileSync(join(dir.dir, 'conn.log'), line.slice(0, 40));
    await sleep(800);
    appendFileSync(join(dir.dir, 'conn.log'), line.slice(40) + '\n');
    await until(() => pageFlow(page, flowId(dir, part)), { timeout: 3000, what: 'flow from a split line' });
    truncateSync(join(dir.dir, 'conn.log'), 0);
    await sleep(800);
    const next = dir.conn({ 'id.resp_h': '10.9.0.42' });
    dir.writeConn(next);
    await until(() => pageFlow(page, flowId(dir, next)), { timeout: 3000, what: 'flow after truncation' });
    assert.ok((await snapshot(server)).flows.some((f) => f.id === flowId(dir, next)));
    assert.deepEqual(problems.page, []);
  });

  it('marks the sensor stale, then down', async () => {
    const state = () => page.evaluate((id) => window.__talos.store.state.sensors.get(id)?.state, dir.id);
    assert.equal(await state(), 'up');
    dir.stopBeating();
    await until(async () => (await state()) === 'stale', { timeout: 14000, what: 'stale sensor' });
    const card = page.locator('#sensor-list');
    await until(async () => /stale/i.test(await card.innerText()), { timeout: 2000, what: 'stale label on the card' });
    dir.stopped();
    await until(async () => (await state()) === 'down', { timeout: 4000, what: 'down sensor' });
    await until(async () => /\bdown\b/i.test(await card.innerText()), { timeout: 2000, what: 'down label on the card' });
    dir.start();
    await until(async () => (await state()) === 'up', { timeout: 4000, what: 'sensor back up' });
  });

  it('shows disconnected, then reconnects to a restarted server without reloading', async (t) => {
    assert.deepEqual(problems.console, [], 'console errors before the server was stopped');
    assert.deepEqual(problems.external, []);
    await page.evaluate(() => { window.__marker = 'same-document'; });
    const notice = page.locator('#conn').filter({ hasText: /disconnected/i, visible: true });
    assert.equal(await notice.count(), 0, 'disconnect notice shown while connected');
    const t0 = Date.now();
    await server.stop();
    t.diagnostic(`SIGTERM with a client attached: exit ${Date.now() - t0} ms, signal ${server.proc.signalCode}`);
    const killed = server.proc.signalCode === 'SIGKILL';
    await until(() => notice.count(), { timeout: 6000, what: 'disconnect notice' });
    assert.equal(await page.evaluate(() => window.__talos.store.state.connected), false);
    server = await startServer(['--logs', dir.dir], { port: server.port });
    await until(() => page.evaluate(() => window.__talos.store.state.connected), { timeout: 15000, what: 'reconnect' });
    const c = dir.conn({ 'id.resp_h': '10.9.0.55' });
    dir.writeConn(c);
    await until(() => pageFlow(page, flowId(dir, c)), { timeout: 4000, what: 'flow after reconnect' });
    assert.equal(await notice.count(), 0, 'notice still shown after reconnect');
    assert.equal(await page.evaluate(() => window.__marker), 'same-document');
    assert.deepEqual(problems.page, []);
    assert.equal(killed, false, 'server ignored SIGTERM while a browser was connected (needed SIGKILL after 4 s)');
  });
});
