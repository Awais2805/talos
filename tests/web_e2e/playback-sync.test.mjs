// Two tabs follow each other, and a server restart recovers.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  app, assertUntouched, clean, disturb, epochOf, openPage, play, playing, ready, shot, sleep, startServer, until,
} from './helpers.mjs';

describe('playback: two tabs and a restart', { timeout: 60000 }, () => {
  let a, b, server;
  before(async () => {
    a = await app();
    server = a.server;
    b = await openPage(a.browser, server.url, { viewport: { width: 1440, height: 900 } });
    await ready(b.page);
  });
  after(async () => {
    await a?.browser.close();
    await server?.stop();
  });

  const same = () => until(async () => {
    const [x, y] = await Promise.all([a.page, b.page].map((p) => p.evaluate(() => {
      const s = window.__talos.store.state;
      return JSON.stringify([s.epoch, s.playback?.id, s.playback?.items[0].setup]);
    })));
    return x === y;
  }, { timeout: 5000, what: 'both tabs to agree' });

  it('what one tab plays, the other shows', async () => {
    await play(a.page, 'ddos', { attackers: 8, victims: 2, benign: 6, rate: 25 });
    await same();
    await until(async () => (await b.page.inputValue('#pb-entry')) === 'ddos', { what: 'the other form' });
    assert.equal(await b.page.inputValue('#pb-attackers'), '8');
    assert.match(await b.page.locator('#now-playing').innerText(), /DDoS, simulated[\s\S]*8 attackers, 2 victims, 6 benign users/);
    await play(b.page, 'botnet', {});
    await same();
    assert.match(await a.page.locator('#now-playing').innerText(), /Botnet, simulated/);
  });

  it('a reset in one tab clears the other', async () => {
    await sleep(2000);
    await disturb(a.page);
    const epoch = await epochOf(a.page);
    await b.page.click('#reset-all');
    await until(async () => (await epochOf(a.page)) !== epoch, { timeout: 5000, what: 'the other tab to reset' });
    await same();
    // selection and sensor filter belong to the old epoch; the text filters are this tab's own
    assert.deepEqual(await a.page.evaluate(() => [window.__talos.store.state.selection, window.__talos.store.state.filter.sensor]), [null, 'all']);
  });

  it('recovers from a server restart without a reload', async () => {
    await a.page.evaluate(() => { window.__marker = 1; });
    const epoch = await epochOf(a.page);
    const { port } = server;
    await server.stop();
    await until(() => a.page.locator('#conn').filter({ hasText: /disconnected/i }).count(), { timeout: 6000, what: 'disconnect notice' });
    await shot(a.page, 'disconnected');
    server = await startServer([], { port });
    await until(() => a.page.evaluate((e) => window.__talos.store.state.connected && window.__talos.store.state.epoch !== e, epoch),
      { timeout: 20000, what: 'reconnect with a new epoch' });
    await until(async () => (await playing(b.page))?.id === 'office', { timeout: 20000, what: 'other tab reconnect' });
    assert.equal((await playing(a.page)).id, 'office');
    assert.equal(await a.page.evaluate(() => window.__marker), 1, 'the page reloaded');
    await until(async () => (await a.page.inputValue('#pb-entry')) === 'office', { what: 'form follows the new server' });
    await play(a.page, 'scan', {});
    assert.equal((await a.page.locator('#pb-status').innerText()).trim(), '');
    assert.deepEqual(a.problems.page, []);
    assert.deepEqual(b.problems.page, []);
    await assertUntouched(b.page);
  });
});
