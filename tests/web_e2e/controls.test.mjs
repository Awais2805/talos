// Keyboard and pointer control of the view, the one Pause, and what the playback panel says about itself.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { app, canvasPixels, clean, epochOf, openPage, playing, post, ready, shot, sleep, snapshot, until } from './helpers.mjs';

const camera = (page) => page.evaluate(() => window.__talos.stage.camera.position.toArray()
  .concat(window.__talos.stage.controls.target.toArray()));
const focused = (page) => page.evaluate(() => document.activeElement.id);
const settled = async (page) => {
  let last = '';
  await until(async () => { const now = String(await camera(page)); const same = now === last; last = now; return same; },
    { every: 400, timeout: 20000, what: 'the camera to stop' });
};

describe('view controls, pause and the playback panel', { timeout: 150000 }, () => {
  let a, page;
  before(async () => { a = await app(['--scenario', 'office']); ({ page } = a); await sleep(2000); });
  after(() => a?.close());

  it('turns, pans and zooms from the keyboard and lets Tab leave', async () => {
    await page.focus('#scene');
    await settled(page);
    for (const key of ['ArrowLeft', 'ArrowUp', 'Shift+ArrowRight', '+', '-']) {
      const was = await camera(page);
      await page.keyboard.press(key);
      await sleep(150);
      assert.notDeepEqual(await camera(page), was, `${key} did not move the camera`);
    }
    assert.ok(await page.locator('#focus-ring').isVisible());
    await page.keyboard.press('Tab');
    assert.notEqual(await focused(page), 'scene');
  });

  it('turns and zooms from buttons', async () => {
    for (const name of ['Rotate left', 'Rotate right', 'Zoom in', 'Zoom out']) {
      await settled(page);
      const was = await camera(page);
      await page.getByRole('button', { name }).click();
      await sleep(150);
      assert.notDeepEqual(await camera(page), was, `${name} did not move the camera`);
    }
  });

  it('keeps single-key shortcuts to the page and the view', async () => {
    await page.focus('#reset-all');
    await page.keyboard.press('/');
    assert.equal(await focused(page), 'reset-all');
    await page.focus('#scene');
    await page.keyboard.press('/');
    assert.equal(await focused(page), 'f-text');
    await page.locator('#f-text').blur();
  });

  it('Pause stills the picture, not the camera or the server; Play resumes', async () => {
    await page.click('#reset');
    await settled(page);
    await page.click('#pause');
    assert.equal(await page.locator('#pause').innerText(), 'Resume');
    assert.equal(await page.locator('#pause-note').innerText(), 'Paused, new data keeps arriving');
    await sleep(2000);
    // what the page holds is frozen, so ask the server
    const flows = async () => (await snapshot(a.server)).flows.at(-1).id;
    const newest = await flows();
    const strip = await page.locator('#now-playing').innerText();
    await until(async () => {
      const first = await canvasPixels(a.browser, page);
      await sleep(1200);
      const second = await canvasPixels(a.browser, page);
      return first.every((px, i) => px === second[i]);
    }, { timeout: 15000, what: 'two identical frames while paused' });
    assert.notEqual(await flows(), newest, 'data stopped arriving');
    assert.equal(await page.locator('#now-playing').innerText(), strip);
    const was = await camera(page);
    await page.getByRole('button', { name: 'Rotate left' }).click();
    await sleep(200);
    assert.notDeepEqual(await camera(page), was, 'the camera is stuck while paused');

    await page.click('#pb-play');
    await until(async () => (await page.locator('#pause').innerText()) === 'Pause', { what: 'Play to resume' });
    await page.click('#pause');
    await page.click('#reset-all');
    await until(async () => (await page.locator('#pause').innerText()) === 'Pause', { what: 'Reset all to resume' });
  });

  it('Pause keeps the old run on screen through a new one, whatever the person zooms, filters or picks', async () => {
    const drawn = () => page.evaluate(() => {
      const [hosts, links] = window.__talos.stage.scene.children.filter((c) => c.isGroup);
      let instances = 0, lit = 0;
      hosts.traverseVisible((o) => { if (o.isInstancedMesh) instances += o.count; });
      links.traverseVisible((o) => {
        if (!o.isMesh || !o.material.isShaderMaterial) return;
        const w = o.geometry.attributes.aWidth.array;
        for (let i = 0; i < w.length; i += 98) if (w[i] > 0) lit++;
      });
      const { hosts: held, epoch } = window.__talos.store.state;
      return { instances, lit, held: held.size, epoch };
    });
    await post(a.server, '/api/play', { id: 'ddos', rate: 30 });
    await sleep(6000);
    await page.click('#pause');
    await sleep(1000);
    // a filter change redraws at once, so an arc that arrived just before the pause is on screen too
    const toggle = async () => {
      for (const value of ['tcp', 'all']) { await page.selectOption('#f-proto', value); await sleep(900); }
    };
    await toggle();
    const old = await drawn();
    const table = await page.locator('#flow-rows').innerText();
    assert.ok(old.instances > 20 && old.lit > 0, JSON.stringify(old));
    await post(a.server, '/api/play', { id: 'office' }); // another tab, or a random mix moving on
    await sleep(2500);
    await page.focus('#scene');
    for (let i = 0; i < 3; i++) { await page.keyboard.press('-'); await sleep(200); }
    await toggle();
    assert.deepEqual(await drawn(), old);
    assert.equal(await page.locator('#flow-rows').innerText(), table);
    await page.locator('#flow-rows tr').first().click();
    await sleep(500);
    assert.deepEqual({ ...await drawn(), lit: old.lit }, old, 'picking a flow changed the hosts');
    await shot(page, 'paused-over-a-new-run');
    await page.click('#pause');
    await until(async () => (await drawn()).epoch === (await snapshot(a.server)).epoch, { what: 'Resume to catch up' });
    assert.equal((await playing(page)).id, 'office');
    await page.keyboard.press('Escape');
  });

  it('never changes the resolution by itself with reduced motion', async () => {
    const quiet = await openPage(a.browser, a.server.url, { reducedMotion: 'reduce' });
    try {
      await ready(quiet.page);
      // swiftshader is slow enough that the governor steps down within a few seconds otherwise
      await sleep(7000);
      assert.equal(await quiet.page.evaluate(() => window.__talos.stage.info().pixelRatio), 1);
    } finally {
      await quiet.context.close();
    }
  });

  it('describes each field by its range and, when wrong, its error', async () => {
    const field = page.locator('#pb-attackers');
    assert.equal(await field.getAttribute('min'), '0');
    assert.equal(await field.getAttribute('max'), '60');
    assert.equal(await page.locator('#pb-attackers-range').innerText(), '0 to 60');
    assert.equal(await field.getAttribute('aria-describedby'), 'pb-attackers-range');
    await field.fill('61');
    await page.click('#pb-play');
    assert.equal(await field.getAttribute('aria-describedby'), 'pb-attackers-range pb-status');
    await field.fill('2');
    assert.equal(await field.getAttribute('aria-describedby'), 'pb-attackers-range');
  });

  it('gives the description and the basis without hovering', async () => {
    await page.selectOption('#pb-entry', 'setup:cic-ddos-2019');
    await page.click('#pb-details summary');
    assert.ok(await page.locator('#pb-about').isVisible());
    await page.click('#pb-play');
    await until(async () => (await playing(page)).id === 'setup:cic-ddos-2019', { what: 'the setup' });
    const { basis } = (await playing(page)).items[0];
    await page.click('#np-about summary');
    assert.equal(await page.locator('#np-basis').innerText(), basis);
    assert.match(basis, /SIMULATED traffic, not the/);
    await shot(page, 'about');
    await page.click('#np-about summary');
  });

  it('says in random mode that the form is not what is playing', async () => {
    const epoch = await epochOf(page);
    await page.click('#pb-random');
    await until(async () => (await epochOf(page)) !== epoch, { what: 'random' });
    await until(() => page.locator('#pb-random-note').isVisible(), { what: 'the note' });
    assert.equal(await page.locator('#pb-play').innerText(), 'Play this');
    await shot(page, 'random-form');
    await page.click('#pb-play');
    await until(async () => (await page.locator('#pb-play').innerText()) === 'Play', { what: 'leaving random' });
    assert.equal(await page.locator('#pb-random-note').isVisible(), false);
  });

  it('shows no Sign out without a session, and a legend that keeps the sensor on a phone', async () => {
    assert.equal(await page.locator('#signout').isVisible(), false);
    assert.match(await page.locator('.legend').innerText(), /drawn dashed[\s\S]*alert or label[\s\S]*Benign/);
    await page.setViewportSize({ width: 390, height: 844 });
    await sleep(500);
    assert.ok(await page.locator('.legend li', { hasText: 'Sensor' }).isVisible());
    assert.ok(await page.getByRole('button', { name: 'Zoom in' }).isVisible());
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0);
  });

  it('ran without console, CSP or request errors', () => clean(a.problems));
});

describe('legend in live mode', { timeout: 60000 }, () => {
  let a;
  before(async () => {
    const { logDir } = await import('./helpers.mjs');
    const dir = logDir();
    dir.start();
    a = await app(['--logs', dir.dir]);
    a.dir = dir;
  });
  after(async () => { a?.dir.stopBeating(); await a?.close(); });

  it('leaves out the labels a live sensor cannot produce', async () => {
    const legend = await a.page.locator('.legend').innerText();
    assert.doesNotMatch(legend, /Benign|label/);
    assert.match(legend, /drawn dashed[\s\S]*Attack: alert, drawn thicker[\s\S]*Sensor/);
  });
});
