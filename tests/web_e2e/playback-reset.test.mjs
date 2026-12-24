// Reset and Reset all put the demo and the 3D view back to scratch.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  app, assertUntouched, clean, disturb, epochOf, moved, play, playing, settled, shot, sleep, until, watch,
} from './helpers.mjs';

const SETUP = { attackers: 3, victims: 5, benign: 12, rate: 40, attack: '' };
const head = (page) => page.evaluate(() => window.__seen.flows.slice(0, 15).map((f) => [f.id, f.src, f.sport, f.dst, f.dport]));
const sizes = (page) => page.evaluate(() => {
  const s = window.__talos.store.state;
  return { flows: s.flows.size, alerts: s.alerts.length, hosts: s.hosts.size };
});

describe('playback: reset', { timeout: 75000 }, () => {
  let a, home, first;
  before(async () => {
    a = await app();
    await watch(a.page);
    await play(a.page, 'office', SETUP);
    await sleep(6500); // past the first attack's start: flows, alerts, links, hosts
    home = await settled(a.page);
    first = await head(a.page);
  });
  after(() => a?.close());

  for (const [button, name] of [['#pb-reset', 'Reset'], ['#reset-all', 'Reset all']]) {
    it(`${name}: new epoch, nothing left, selection, filters and camera back, same setup from its first flow`, async (t) => {
      await until(async () => (await sizes(a.page)).alerts > 0, { timeout: 12000, what: 'alerts to clear' });
      await disturb(a.page);
      assert.ok(moved(home, await settled(a.page)) > 5, 'the camera was not moved, so its return proves nothing');
      const epoch = await epochOf(a.page);
      const before = await sizes(a.page);
      const started = (await playing(a.page)).started;
      await a.page.evaluate(() => { window.__seen.atReset = null; });
      await shot(a.page, `before-${button.slice(1)}`);

      await a.page.click(button);
      await until(async () => (await epochOf(a.page)) !== epoch, { timeout: 5000, what: `a new epoch after ${name}` });
      const at = await a.page.evaluate(() => window.__seen.atReset);
      assert.deepEqual([at.flows, at.alerts, at.hosts], [[], [], []], 'the new epoch starts empty');
      assert.deepEqual([at.stats.flows_total, at.stats.alerts_total, at.stats.hosts], [0, 0, 0]);
      assert.deepEqual(at.drawn, { instances: 0, ribbon: 0, labels: 0 }, 'something from before is still drawn');
      await shot(a.page, `just-after-${button.slice(1)}`);
      // the controls are cleared when the request returns, which the button shows
      await until(() => a.page.locator(button).isEnabled(), { timeout: 5000, what: `${name} to finish` });
      await assertUntouched(a.page);

      await sleep(1500);
      const p = await playing(a.page);
      assert.ok(p.started > started);
      assert.equal(p.id, 'office');
      assert.deepEqual(p.items[0].setup, { attackers: 3, victims: 5, benign: 12, rate: 40 });
      assert.deepEqual(await head(a.page), first, 'not the same flows from the first one');
      const now = await sizes(a.page);
      t.diagnostic(`before ${JSON.stringify(before)}, 1.5 s after ${JSON.stringify(now)}`);
      assert.ok(now.flows < before.flows, 'old flows are still held');
      await sleep(5000);
      const rest = await settled(a.page);
      t.diagnostic(`camera is ${moved(home, rest).toFixed(2)} units from home`);
      assert.ok(moved(home, rest) < 3, `camera did not return: ${JSON.stringify([home, rest])}`);
      await assertUntouched(a.page);
      // rows and alert items on screen belong to what is held now
      const stale = await a.page.evaluate(() => {
        const s = window.__talos.store.state;
        return {
          rows: [...document.querySelectorAll('#flow-rows tr')].filter((tr) => !s.flows.has(tr.dataset.key)).length,
          alerts: Math.max(0, document.querySelectorAll('#alert-list li').length - s.alerts.length),
        };
      });
      assert.deepEqual(stale, { rows: 0, alerts: 0 });
    });
  }

  it('Reset drops edits that were never played', async () => {
    await a.page.fill('#pb-attackers', '50');
    const epoch = await epochOf(a.page);
    await a.page.click('#pb-reset');
    await until(async () => (await epochOf(a.page)) !== epoch, { timeout: 5000, what: 'a new epoch' });
    await until(async () => (await a.page.inputValue('#pb-attackers')) === '3', { timeout: 3000, what: 'the form to show what plays' });
  });

  it('ran without console, CSP or request errors', () => clean(a.problems));
});
