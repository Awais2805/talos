// Random mode. The product offers no faster mix interval, so one real change is waited for.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { app, clean, epochOf, playing, post, shot, sleep, snapshot, until, watch } from './helpers.mjs';

const shape = (p) => JSON.stringify(p.items.map((i) => [i.id, i.setup]));

describe('playback: random mode', { timeout: 90000 }, () => {
  let a, first;
  before(async () => { a = await app(['--random', '--seed', '5']); await watch(a.page); first = await playing(a.page); });
  after(() => a?.close());

  it('mixes entries, keeps to the limits, and Reset restarts the same mix', async (t) => {
    const sizes = new Set();
    let several;
    for (const seed of [1, 2, 3, 4, 6, 8, 9, 11]) {
      assert.equal((await post(a.server, '/api/play', { id: 'random', seed })).status, 200);
      const { playback, hosts } = await snapshot(a.server);
      assert.ok(playback.random && playback.items.length >= 1 && playback.items.length <= 3, shape(playback));
      const datasets = playback.items.map((i) => i.id.replace(/^(setup|lake):/, ''));
      assert.equal(new Set(datasets).size, datasets.length, `one dataset twice: ${datasets}`);
      assert.ok(hosts.length <= 200);
      sizes.add(playback.items.length);
      if (playback.items.length > 1) several = seed;
    }
    t.diagnostic(`sources at once across seeds: ${[...sizes]}`);
    assert.ok([...sizes].some((n) => n > 1), 'never more than one source at a time');
    await post(a.server, '/api/play', { id: 'random', seed: several });
    await until(async () => (await playing(a.page)).items.length > 1, { what: 'a mix of several' });
    const p = await playing(a.page);
    await sleep(2500);
    assert.equal(await a.page.locator('#np-items li').count(), p.items.length);
    assert.equal((await a.page.locator('#np-items .np-badge').allInnerTexts()).join(), p.items.map(() => 'SIMULATED').join());
    const sensors = await a.page.evaluate(() => [...new Set([...window.__talos.store.state.flows.values()].map((f) => f.sensor))]);
    for (const item of p.items) assert.ok(item.sensors.some((s) => sensors.includes(s)), `no flow from ${item.id}`);
    await shot(a.page, 'random-mix');
    const epoch = await epochOf(a.page);
    await a.page.click('#pb-reset');
    await until(async () => (await epochOf(a.page)) !== epoch, { what: 'reset' });
    const again = await playing(a.page);
    assert.equal(again.random, true);
    assert.equal(shape(again), shape(p), 'reset did not restart the same mix');
  });

  it('changes the mix on its own', async (t) => {
    const p = await playing(a.page);
    const epoch = await epochOf(a.page);
    const left = p.next_at - Date.now() / 1000;
    t.diagnostic(`next mix in ${left.toFixed(1)} s`);
    assert.ok(left > 0 && left <= 46);
    await until(async () => (await epochOf(a.page)) !== epoch, { timeout: (left + 6) * 1000, every: 500, what: 'a new mix' });
    const next = await playing(a.page);
    assert.equal(next.random, true);
    assert.notEqual(shape(next), shape(p));
    await sleep(1500);
    assert.match(await a.page.locator('#np-random').innerText(), /Next mix in (4\d) s/);
    assert.equal(await a.page.locator('#np-items li').count(), next.items.length);
    await shot(a.page, 'random-next-mix');
  });

  it('ran without console, CSP or request errors', () => clean(a.problems));
});
