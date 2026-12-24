import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { flowId, launch, logDir, openPage, pageFlow, ready, shot, sleep, snapshot, startServer, until } from './helpers.mjs';

describe('load', { timeout: 58000 }, () => {
  let server, browser, page, problems;
  const dir = logDir({ networks: ['10.9.0.0/16'] });
  // ~300 internal hosts and some external ones
  const flow = (i) => dir.conn({
    'id.orig_h': `10.9.${i % 3}.${1 + (i % 97)}`, 'id.resp_h': i % 5 ? `10.9.3.${1 + (i % 20)}` : `93.184.${i % 7}.${1 + (i % 50)}`,
    'id.resp_p': 1 + (i % 1000), proto: i % 4 ? 'tcp' : 'udp',
  });

  before(async () => {
    dir.start();
    server = await startServer(['--logs', dir.dir]);
    browser = await launch();
    ({ page, problems } = await openPage(browser, server.url));
    await ready(page);
    await page.evaluate(() => {
      const m = (window.__perf = { longest: 0, lags: [], frames: 0, since: performance.now() });
      new PerformanceObserver((l) => { for (const e of l.getEntries()) m.longest = Math.max(m.longest, e.duration); })
        .observe({ entryTypes: ['longtask'] });
      let due = performance.now() + 100;
      setInterval(() => { m.lags.push(performance.now() - due); due = performance.now() + 100; }, 100);
      const frame = () => { m.frames++; requestAnimationFrame(frame); };
      requestAnimationFrame(frame);
    });
  });
  after(async () => {
    dir.stopBeating();
    await browser?.close();
    await server?.stop();
  });

  const perf = () => page.evaluate(() => {
    const m = window.__perf, lags = [...m.lags].sort((a, b) => a - b);
    const out = {
      longestTaskMs: Math.round(m.longest), lagMedianMs: Math.round(lags[lags.length >> 1] ?? -1),
      lagMaxMs: Math.round(lags.at(-1) ?? -1), fps: +(m.frames / ((performance.now() - m.since) / 1000)).toFixed(1),
    };
    Object.assign(m, { longest: 0, lags: [], frames: 0, since: performance.now() });
    return out;
  });
  const sizes = () => page.evaluate(() => {
    const s = window.__talos.store.state;
    return {
      flows: s.flows.size, alerts: s.alerts.length, hosts: s.hosts.size,
      rows: document.querySelectorAll('#flow-rows tr').length,
      nodes: document.getElementsByTagName('*').length, connected: s.connected,
    };
  });
  const clickLatency = async () => {
    const t0 = Date.now();
    await page.mouse.click(5, 5);
    await page.keyboard.press('Escape');
    return Date.now() - t0;
  };

  it('takes 2000 flows at once', async (t) => {
    await sleep(1000);
    await perf();
    const flows = Array.from({ length: 2000 }, (_, i) => flow(i));
    const t0 = Date.now();
    dir.writeConn(...flows);
    await until(() => pageFlow(page, flowId(dir, flows.at(-1))), { timeout: 20000, every: 250, what: 'last of 2000 flows' });
    t.diagnostic(`2000 flows in the browser after ${Date.now() - t0} ms`);
    await sleep(2000);
    const p = await perf(), s = await sizes(), click = await clickLatency();
    t.diagnostic(`${JSON.stringify(p)} ${JSON.stringify(s)} click=${click}ms`);
    assert.equal(s.connected, true);
    assert.ok(s.flows <= 2000, 'store flow cap');
    assert.ok(s.hosts <= 400, 'host cap');
    assert.ok(s.rows <= 600, `table rows uncapped: ${s.rows}`);
    assert.ok(p.longestTaskMs < 3000, `main thread blocked ${p.longestTaskMs} ms`);
    assert.ok(click < 3000, `click took ${click} ms`);
  });

  it('stays responsive at 200 flows per second for 15 s', async (t) => {
    await perf();
    let n = 2000, last;
    const clicks = [];
    const start = Date.now();
    for (let tick = 0; tick < 150; tick++) {
      const batch = Array.from({ length: 20 }, () => flow(n++));
      if (tick % 10 === 0) batch.forEach((c, i) => i < 1 && dir.writeEve(dir.alertFor(c, `E2E load ${n}`)));
      last = batch.at(-1);
      dir.writeConn(...batch);
      if (tick % 50 === 25) clicks.push(await clickLatency());
      await sleep(Math.max(0, start + (tick + 1) * 100 - Date.now()));
    }
    await until(() => pageFlow(page, flowId(dir, last)), { timeout: 8000, every: 250, what: 'the last flow' });
    t.diagnostic(`caught up ${Date.now() - start - 15000} ms after the last write`);
    const p = await perf(), s = await sizes(), stats = (await snapshot(server)).stats;
    t.diagnostic(`${JSON.stringify(p)} ${JSON.stringify(s)} clicks=${clicks} server=${JSON.stringify(stats)}`);
    await shot(page, 'load');
    assert.equal(s.connected, true);
    assert.equal(stats.flows_total, 5000);
    assert.ok(s.flows <= 2000, 'store flow cap');
    assert.ok(s.alerts <= 500, 'alert cap');
    assert.ok(s.hosts <= 400, 'host cap');
    assert.ok(s.rows <= 600, `table rows uncapped: ${s.rows}`);
    assert.ok(p.longestTaskMs < 2000, `main thread blocked ${p.longestTaskMs} ms`);
    assert.ok(p.lagMedianMs < 500, `median event delay ${p.lagMedianMs} ms`);
    assert.ok(Math.max(...clicks) < 3000, `click took ${Math.max(...clicks)} ms`);
    assert.deepEqual(problems.page, []);
    assert.deepEqual(problems.console, []);
  });
});
