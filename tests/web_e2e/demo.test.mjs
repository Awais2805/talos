import assert from 'node:assert/strict';
import { request } from 'node:http';
import { after, before, describe, it } from 'node:test';
import {
  canvasPixels, launch, openPage, pixelStats, post, ready, shot, sleep, snapshot, startServer, until,
} from './helpers.mjs';

/** Raw request, because fetch refuses to forge a Host header. */
const raw = (port, path, { method = 'GET', headers = {} } = {}) => new Promise((resolve, reject) => {
  const req = request({ host: '127.0.0.1', port, path, method, headers, timeout: 5000 }, (res) => {
    resolve({ status: res.statusCode, headers: res.headers });
    res.destroy();
  });
  req.on('timeout', () => req.destroy(new Error('timeout')));
  req.on('error', reject);
  req.end();
});

describe('demo mode', { timeout: 55000 }, () => {
  let server, browser, page, problems;

  before(async () => {
    server = await startServer();
    browser = await launch();
    ({ page, problems } = await openPage(browser, server.url));
    await ready(page);
    await sleep(2500); // a few stats/sensors ticks
  });
  after(async () => {
    await browser?.close();
    await server?.stop();
  });

  it('shows the permanent SIMULATED badge and names what is playing', async () => {
    assert.equal((await page.locator('#mode').innerText()).trim(), 'SIMULATED');
    assert.ok(await page.locator('#mode').isVisible());
    const strip = await page.locator('#now-playing').innerText();
    assert.match(strip, /Office, simulated/);
    assert.match(strip, /SIMULATED/);
    assert.ok(await page.locator('#panel-playback').isVisible());
  });

  it('labels every simulated flow and alert as coming from the simulation', async () => {
    const snap = await snapshot(server);
    for (const f of snap.flows) {
      assert.equal(f.verdict.source, 'label:simulation', f.id);
      assert.ok(['labelled', 'alert'].includes(f.verdict.status), `${f.id} is ${f.verdict.status}`);
    }
    await until(async () => (await snapshot(server)).alerts.length, { timeout: 12000, what: 'a simulated alert' });
    for (const a of (await snapshot(server)).alerts) {
      assert.equal(a.source, 'label:simulation');
      assert.match(a.signature, /^SIMULATED /);
    }
    await until(() => page.locator('#flow-rows tr').count(), { what: 'table rows' });
    const rows = await page.locator('#flow-rows tr td.c-verdict').allInnerTexts();
    const unnamed = rows.filter((r) => !/known from the simulation/i.test(r));
    assert.deepEqual(unnamed, [], 'rows whose verdict does not name the simulation');
  });

  it('delivers sensors, hosts and flows that match /api/snapshot', async () => {
    const snap = await snapshot(server);
    assert.equal(snap.v, 1);
    assert.equal(snap.mode, 'demo');
    for (const k of ['now', 'sensors', 'hosts', 'flows', 'alerts', 'stats', 'engine', 'epoch', 'playback']) assert.ok(k in snap, `snapshot.${k}`);
    assert.ok(snap.sensors.length && snap.hosts.length && snap.flows.length, 'empty demo snapshot');
    const keys = {
      flows: 'id ts sensor src sport dst dport proto service duration orig_bytes resp_bytes orig_pkts resp_pkts state verdict',
      sensors: 'id name kind host interface networks tools state started last_seen flows_total flows_per_s alerts_total capture_loss message',
      hosts: 'ip internal sensor flows bytes alerts first_seen last_seen shared',
    };
    for (const [name, list] of Object.entries(keys)) assert.deepEqual(Object.keys(snap[name][0]).sort(), list.split(' ').sort(), name);
    for (const s of snap.sensors) assert.equal(s.kind, 'demo');
    for (const k of ['l1', 'l2']) assert.equal(snap.engine[k].state, 'not_built');

    await until(async () => {
      const have = await page.evaluate(() => {
        const s = window.__talos.store.state;
        return { flows: [...s.flows.keys()], hosts: [...s.hosts.keys()], sensors: [...s.sensors.keys()] };
      });
      const flows = new Set(have.flows), hosts = new Set(have.hosts), sensors = new Set(have.sensors);
      // the store may have evicted the oldest if the hub is at its cap
      return snap.flows.slice(-200).every((f) => flows.has(f.id))
        && snap.hosts.every((h) => hosts.has(h.ip)) && snap.sensors.every((s) => sensors.has(s.id));
    }, { what: 'snapshot contents in the store' });
    assert.ok(await page.evaluate(() => [...window.__talos.store.state.hosts.keys()]
      .every((ip) => window.__talos.layout.hostPosition(ip))), 'a host has no 3D position');
  });

  it('draws a non-blank WebGL scene', async (t) => {
    const gl = await page.evaluate(() => {
      const c = document.querySelector('canvas');
      return !!(c.getContext('webgl2') || c.getContext('webgl'));
    });
    assert.ok(gl, 'canvas has no WebGL context');
    const info = await page.evaluate(() => JSON.parse(JSON.stringify(window.__talos.stage.info())));
    t.diagnostic(`stage.info() = ${JSON.stringify(info)}`);
    const calls = info.calls ?? info.render?.calls ?? info.drawCalls;
    assert.ok(calls > 0, 'no draw calls reported');
    const stats = pixelStats(await canvasPixels(browser, page));
    t.diagnostic(`colours=${stats.colours} nonBackground=${stats.nonBackground.toFixed(3)}`);
    assert.ok(stats.colours > 8 && stats.nonBackground > 0.02, 'canvas looks blank');
    await shot(page, 'demo');
  });

  it('animates: two frames differ', async (t) => {
    const a = await canvasPixels(browser, page);
    await sleep(700);
    const b = await canvasPixels(browser, page);
    const changed = a.filter((c, i) => c !== b[i]).length;
    t.diagnostic(`${changed} sampled pixels changed`);
    assert.ok(changed > 0);
  });

  it('never claims a Talos detection', async () => {
    const html = await page.evaluate(() => document.documentElement.outerHTML + document.body.innerText);
    assert.doesNotMatch(html, /talos\s+(has\s+)?detected|detected\s+by\s+talos/i);
  });

  // "`engine` reports layer 1 and layer 2 as `not_built`, and the page shows it."
  it('shows that the engine layers are not built, without anything having to be opened', async () => {
    assert.match(await page.evaluate(() => document.body.innerText), /not[ _-]built/i);
  });

  it('loads cleanly: no console errors, CSP violations, failed or external requests', () => {
    assert.deepEqual(problems, { console: [], page: [], failed: [], external: [], csp: [], dialogs: [] });
  });

  it('accepts POST on two paths only, and is locked down over HTTP', async () => {
    const { port } = server;
    const index = await raw(port, '/');
    assert.match(index.headers['content-security-policy'] ?? '', /default-src 'self'/);
    assert.doesNotMatch(index.headers['content-security-policy'], /unsafe-inline|unsafe-eval/);
    assert.equal(index.headers['x-content-type-options'], 'nosniff');
    assert.equal(index.headers['referrer-policy'], 'no-referrer');
    const cross = await raw(port, '/api/snapshot', { headers: { Origin: 'http://evil.example' } });
    assert.equal(cross.headers['access-control-allow-origin'], undefined);
    const rebound = await raw(port, '/api/snapshot', { headers: { Host: 'evil.example' } });
    assert.ok(rebound.status >= 400, `forged Host got ${rebound.status}`);
    const stream = await raw(port, '/api/stream', { headers: { Host: `evil.example:${port}` } });
    assert.ok(stream.status >= 400, `forged Host on the stream got ${stream.status}`);
    for (const path of ['/', '/api/snapshot', '/api/stream', '/api/scenarios', '/healthz', '/metrics', '/js/main.js']) {
      for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
        const r = await raw(port, path, { method });
        assert.ok(r.status === 405 || r.status === 404, `${method} ${path} got ${r.status}`);
      }
    }
    for (const path of ['/api/play', '/api/reset']) {
      for (const method of ['GET', 'PUT', 'DELETE']) {
        const r = await raw(port, path, { method });
        assert.ok(r.status === 405 || r.status === 404, `${method} ${path} got ${r.status}`);
      }
    }
    const epoch = (await snapshot(server)).epoch;
    const json = { 'Content-Type': 'application/json' };
    const refused = {
      'another origin': await post(server, '/api/reset', {}, { ...json, Origin: 'http://evil.example' }),
      'cross-site fetch': await post(server, '/api/reset', {}, { ...json, 'Sec-Fetch-Site': 'cross-site' }),
      'form encoded': await post(server, '/api/reset', 'a=1', { 'Content-Type': 'application/x-www-form-urlencoded' }),
      'over 4 KB': await post(server, '/api/play', { id: 'office', pad: 'x'.repeat(5000) }),
    };
    for (const [name, r] of Object.entries(refused)) assert.ok(r.status >= 400 && r.status < 500, `${name} got ${r.status}`);
    assert.equal((await snapshot(server)).epoch, epoch, 'a refused POST changed the playback');
    for (const path of ['/js/../../server.py', '/js/%2e%2e/%2e%2e/server.py', '/css//etc/passwd', '/vendor/..%2f..%2fserver.py']) {
      const r = await raw(port, path);
      assert.ok(r.status >= 400 || r.status === 307, `${path} got ${r.status}`);
    }
  });
});
