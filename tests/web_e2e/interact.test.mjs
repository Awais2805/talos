import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  canvasPixels, flowId, launch, logDir, openPage, pageFlow, ready, shot, sleep, startServer, until,
} from './helpers.mjs';

// A small live network written by the test, so every click has a known target.
const dir = logDir({ name: 'Interact sensor' });
const web = dir.conn({ 'id.orig_h': '10.9.0.10', 'id.resp_h': '10.9.0.20', 'id.resp_p': 80 });
const dns = dir.conn({ 'id.orig_h': '10.9.0.11', 'id.resp_h': '10.9.0.53', 'id.resp_p': 53, proto: 'udp', service: 'dns' });
const bad = dir.conn({ 'id.orig_h': '10.9.0.12', 'id.resp_h': '93.184.216.34', 'id.resp_p': 8443, service: 'ssl' });

const selection = (page) => page.evaluate(() => window.__talos.store.state.selection);
const camera = (page) => page.evaluate(() => window.__talos.stage.camera.position.toArray());
const distance = (a, b) => Math.hypot(...a.map((v, i) => v - b[i]));
const rows = (page) => page.locator('#flow-rows tr').allInnerTexts();

/** Wait until the camera has stopped easing towards the framed view. */
async function settled(page) {
  let last = await camera(page);
  await until(async () => {
    await sleep(700);
    const now = await camera(page);
    const still = distance(last, now) < 0.05;
    last = now;
    return still;
  }, { timeout: 10000, what: 'camera at rest' });
}

/** Where a host is on screen, or null if a panel covers it. */
const project = (page, ip) => page.evaluate((ip) => {
  const { stage, layout } = window.__talos;
  const p = layout.hostPosition(ip);
  stage.camera.updateMatrixWorld();
  const v = stage.camera.position.clone().set(p.x, p.y, p.z).project(stage.camera);
  const canvas = document.querySelector('canvas');
  const r = canvas.getBoundingClientRect();
  const x = r.x + ((v.x + 1) / 2) * r.width, y = r.y + ((1 - v.y) / 2) * r.height;
  return document.elementFromPoint(x, y) === canvas ? { x, y } : null;
}, ip);

/** Pairs of panels that cover each other, and boxes that leave the viewport. */
const layoutFaults = (page) => page.evaluate(() => {
  const visible = (sel) => [...document.querySelectorAll(sel)].flatMap((el) => {
    if (!el.checkVisibility({ visibilityProperty: true })) return [];
    let { left, top, right, bottom } = el.getBoundingClientRect();
    // what a scrolling ancestor clips is not on screen
    for (let a = el.parentElement; a; a = a.parentElement) {
      if (getComputedStyle(a).overflowY === 'visible') continue;
      const c = a.getBoundingClientRect();
      left = Math.max(left, c.left); top = Math.max(top, c.top); right = Math.min(right, c.right); bottom = Math.min(bottom, c.bottom);
    }
    return right - left > 1 && bottom - top > 1 ? [{ name: el.id || el.className || sel, left, top, right, bottom }] : [];
  });
  const boxes = ['#topbar', '#panel-sensors', '#panel-engine', '#panel-alerts', '#panel-inspector', '#panel-flows',
    '#tabs', '#overlay .legend', '#view-buttons', '#panel-playback', '#now-playing'].flatMap(visible);
  const faults = [];
  for (let i = 0; i < boxes.length; i++) {
    const a = boxes[i];
    if (a.left < -1 || a.top < -1 || a.right > innerWidth + 1 || a.bottom > innerHeight + 1) faults.push(`${a.name} leaves the viewport`);
    for (const b of boxes.slice(i + 1)) {
      const w = Math.min(a.right, b.right) - Math.max(a.left, b.left);
      const h = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
      if (w > 1 && h > 1) faults.push(`${a.name} overlaps ${b.name} by ${Math.round(w)}x${Math.round(h)}`);
    }
  }
  const over = document.documentElement.scrollWidth - innerWidth;
  if (over > 0) faults.push(`horizontal overflow ${over}px`);
  return faults;
});

describe('interaction', { timeout: 58000 }, () => {
  let server, browser, page, problems;

  before(async () => {
    dir.start();
    dir.writeConn(web, dns, bad);
    dir.writeEve(dir.alertFor(bad, 'E2E clickable alert'));
    server = await startServer(['--logs', dir.dir]);
    browser = await launch();
    ({ page, problems } = await openPage(browser, server.url));
    await ready(page);
    await until(async () => (await pageFlow(page, flowId(dir, bad)))?.verdict.status === 'alert', { what: 'alert' });
    await settled(page);
  });
  after(async () => {
    dir.stopBeating();
    await browser?.close();
    await server?.stop();
  });

  it('has no playback controls in live mode', async () => {
    for (const sel of ['#panel-playback', '#now-playing', '#tabs button[data-tab="playback"]']) {
      assert.equal(await page.locator(sel).isVisible(), false, `${sel} is shown in live mode`);
    }
    assert.ok(await page.locator('#reset-all').isVisible());
  });

  it('selects a sensor from its card', async () => {
    await page.locator('#sensor-list button').click();
    assert.deepEqual(await selection(page), { kind: 'sensor', id: dir.id });
    await until(async () => (await page.locator('#inspector-body').innerText()).includes('Interact sensor'), { what: 'sensor details' });
    await sleep(1500);
    await shot(page, 'sensor-selected');
  });

  it('clears with Escape and resets the view with R', async () => {
    // single-key shortcuts act from the page or the view only: the card still has focus here
    const onCard = await camera(page);
    await page.keyboard.press('r');
    await settled(page);
    assert.ok(distance(onCard, await camera(page)) < 0.01, 'R acted while a sensor card had focus');
    await page.keyboard.press('Escape');
    assert.equal(await selection(page), null);
    await page.evaluate(() => document.activeElement.blur());
    await page.keyboard.press('r');
    await settled(page);
    const home = await camera(page);
    const p = await page.evaluate(() => {
      const r = document.querySelector('canvas').getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + 90 };
    });
    await page.mouse.move(p.x, p.y);
    await page.mouse.down();
    await page.mouse.move(p.x + 160, p.y + 40, { steps: 8 });
    await page.mouse.up();
    await settled(page);
    assert.ok(distance(home, await camera(page)) > 1, 'dragging did not move the camera');
    assert.equal(await selection(page), null, 'a drag selected something');
    await page.keyboard.press('r');
    await settled(page);
    const back = await camera(page);
    assert.ok(distance(home, back) < 1, `R did not restore the view: ${distance(home, back).toFixed(2)} units from home, ${JSON.stringify([home, back])}`);
  });

  it('picks a host on the canvas at its projected position', async (t) => {
    for (const ip of ['10.9.0.20', '93.184.216.34']) {
      await page.evaluate(() => window.__talos.store.select(null));
      const at = await project(page, ip);
      assert.ok(at, `${ip} is hidden behind a panel in the default view`);
      let hit = null, used = null;
      for (const dy of [0, -4, -8, -14]) {
        await page.mouse.click(at.x, at.y + dy);
        hit = await selection(page);
        if (hit) { used = dy; break; }
      }
      t.diagnostic(`${ip} at ${Math.round(at.x)},${Math.round(at.y)} picked ${JSON.stringify(hit)} dy=${used}`);
      assert.deepEqual(hit, { kind: 'host', id: ip });
      await until(async () => (await page.locator('#inspector-body h3').innerText()) === ip, { what: 'host details' });
    }
  });

  it('selects from a flow row and from an alert', async () => {
    await page.locator('#flow-rows tr', { hasText: '10.9.0.53:53' }).click();
    assert.deepEqual(await selection(page), { kind: 'flow', id: flowId(dir, dns) });
    await until(async () => /nobody has judged/i.test(await page.locator('#inspector-body').innerText()), { what: 'unscored details' });
    await page.locator('#alert-list button', { hasText: 'E2E clickable alert' }).click();
    assert.deepEqual(await selection(page), { kind: 'flow', id: flowId(dir, bad) });
    await until(async () => /suricata/i.test(await page.locator('#inspector-body').innerText()), { what: 'alert details' });
    await page.keyboard.press('Escape');
    assert.equal(await selection(page), null);
  });

  it('filters the flow table, and "/" reaches the search box', async () => {
    const only = async (want, what) => until(async () => {
      const r = await rows(page);
      return r.length === want.length && want.every((w) => r.some((row) => row.includes(w)));
    }, { timeout: 2000, what });
    await page.selectOption('#f-verdict', 'alert');
    await only([':8443'], 'verdict=alert');
    await page.selectOption('#f-verdict', 'unscored');
    await only([':80', ':53'], 'verdict=unscored');
    await page.selectOption('#f-verdict', 'all');
    await page.selectOption('#f-proto', 'udp');
    await only([':53'], 'proto=udp');
    await page.selectOption('#f-proto', 'all');
    await page.selectOption('#f-sensor', dir.id);
    await only([':80', ':53', ':8443'], 'sensor');
    await page.locator('body').click({ position: { x: 700, y: 20 } });
    await page.keyboard.press('/');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'f-text');
    assert.equal(await page.inputValue('#f-text'), '', 'the "/" was typed into the box');
    await page.keyboard.type('93.184');
    await only([':8443'], 'text filter');
    await page.fill('#f-text', 'r/nothing-matches');
    await until(() => page.getByText('No flow matches these filters.').isVisible(), { what: 'empty message' });
    await page.fill('#f-text', '');
    await only([':80', ':53', ':8443'], 'filters cleared');
  });

  it('fits 1280x720, 1920x1080 and 390x844 without overflow or overlap', async (t) => {
    const faults = {};
    await page.evaluate((id) => window.__talos.store.select('flow', id), flowId(dir, bad));
    for (const [width, height] of [[1280, 720], [1920, 1080], [390, 844]]) {
      await page.setViewportSize({ width, height });
      await sleep(1500);
      const found = await layoutFaults(page);
      if (width === 390) {
        for (const tab of ['sensors', 'alerts', 'details', 'flows']) {
          await page.locator(`#tabs button[data-tab="${tab}"]`).click();
          await sleep(300);
          found.push(...(await layoutFaults(page)).map((f) => `${tab} tab: ${f}`));
          await shot(page, tab === 'flows' ? 'phone' : `phone-${tab}`);
        }
        const box = await page.locator('canvas').boundingBox();
        if (box.height < 200) found.push(`3D view only ${box.height}px high`);
      } else await shot(page, `${width}x${height}`);
      if (found.length) faults[`${width}x${height}`] = found;
    }
    t.diagnostic(JSON.stringify(faults));
    assert.deepEqual(faults, {});
    assert.deepEqual(problems, { console: [], page: [], failed: [], external: [], csp: [], dialogs: [] });
  });

  it('keeps the sensor label clear of the top bar at every size', async () => {
    await page.keyboard.press('Escape');
    for (const [width, height] of [[1280, 720], [1440, 600], [1920, 1080], [390, 844]]) {
      await page.setViewportSize({ width, height });
      await sleep(300);
      await page.evaluate(() => window.__talos.stage.resetView());
      await settled(page);
      const clear = await page.evaluate(() => {
        const { stage, layout } = window.__talos;
        const [c] = layout.bounds().captions;
        stage.camera.updateMatrixWorld();
        const v = stage.camera.position.clone().set(c.x, c.y, c.z).project(stage.camera);
        const r = document.querySelector('canvas').getBoundingClientRect();
        const top = r.y + ((1 - v.y) / 2) * r.height - 45;
        return top - document.querySelector('#topbar').getBoundingClientRect().bottom;
      });
      assert.ok(clear >= 0, `${width}x${height}: label is ${-clear}px under the top bar`);
      await shot(page, `label-${width}x${height}`);
    }
  });

  it('honours prefers-reduced-motion', async (t) => {
    const quiet = await openPage(browser, server.url, { reducedMotion: 'reduce' });
    try {
      await ready(quiet.page);
      await sleep(2500);
      assert.equal(await quiet.page.evaluate(() => document.getAnimations().length), 0);
      assert.equal(await quiet.page.evaluate(() => window.__talos.stage.controls.enableDamping), false);
      const at = await camera(quiet.page);
      const a = await canvasPixels(browser, quiet.page);
      await sleep(700);
      const b = await canvasPixels(browser, quiet.page);
      const changed = a.filter((c, i) => c !== b[i]).length / a.length;
      t.diagnostic(`canvas pixels changed with motion reduced: ${(changed * 100).toFixed(2)}%`);
      assert.ok(distance(at, await camera(quiet.page)) < 0.01, 'camera drifts');
      assert.ok(changed < 0.005, `the scene keeps moving (${(changed * 100).toFixed(2)}% of pixels)`);
    } finally {
      await quiet.context.close();
    }
  });
});
