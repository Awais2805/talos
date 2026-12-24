// Every made-up simulation plays from the panel, and the attacker, victim and
// benign-user addresses that appear in the traffic are the numbers chosen.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { app, castSeen, clean, counts, play, playing, shot, sleep, until, watch } from './helpers.mjs';

const SIMS = ['office', 'ddos', 'scan', 'bruteforce', 'botnet', 'web', 'insider', 'calm', 'outage'];
// none of these is any entry's default
const CHOSEN = {
  office: [12, 9, 40], ddos: [33, 3, 11], scan: [4, 7, 9], bruteforce: [5, 6, 13], botnet: [3, 5, 9],
  web: [4, 5, 11], insider: [2, 7, 13], calm: [2, 4, 10], outage: [3, 5, 9],
};

describe('playback: simulations', { timeout: 75000 }, () => {
  let a;
  before(async () => { a = await app(); await watch(a.page); });
  after(() => a?.close());

  it('lists every simulation and dataset setup, and no dataset without a config', async () => {
    const list = await (await fetch(`${a.server.url}/api/scenarios`)).json();
    assert.equal(list.enabled, true);
    const groups = Object.groupBy(list.entries, (e) => e.group);
    assert.deepEqual(groups.simulation.map((e) => e.id), SIMS);
    assert.ok(groups.setup.length >= 3);
    assert.equal(groups.dataset, undefined);
    const options = await a.page.locator('#pb-entry option').evaluateAll((os) => os.map((o) => [o.value, o.textContent]));
    assert.deepEqual(options.map((o) => o[0]).sort(), list.entries.map((e) => e.id).sort());
    for (const [id, text] of options) assert.match(text, /simulated/i, id);
  });

  for (const id of SIMS) {
    it(`${id}: the chosen numbers of attackers, victims and benign users appear`, async () => {
      const [attackers, victims, benign] = CHOSEN[id];
      const p = await play(a.page, id, { attackers, victims, benign, rate: 90 });
      assert.equal(p.id, id);
      assert.deepEqual(p.items[0].setup, { attackers, victims, benign, rate: 90 });
      const roles = Object.values(p.items[0].roles);
      assert.equal(roles.filter((r) => r === 'attacker').length, attackers, 'attacker roles');
      const want = { attackers, victims, benign };
      let last;
      await until(async () => {
        last = counts(await castSeen(a.page));
        return JSON.stringify(last) === JSON.stringify(want);
      }, { timeout: 12000, every: 200, what: 'the cast to appear' })
        .catch((e) => assert.deepEqual(last, want, e.message));
      await sleep(600);
      const cast = await castSeen(a.page);
      assert.deepEqual(counts(cast), want);
      // hosts with no role are only the external services
      assert.deepEqual(cast.none.filter((ip) => !ip.startsWith('192.0.2.')), []);
      const strip = await a.page.locator('#now-playing').innerText();
      assert.ok(strip.includes(`${attackers} attackers, ${victims} victims, ${benign} benign users`), strip);
      assert.match(strip, /SIMULATED/);
      if (id === 'ddos' || id === 'office') await shot(a.page, `sim-${id}`);
      assert.equal((await playing(a.page)).id, id);
    });
  }

  it('ran without console, CSP or request errors', () => clean(a.problems));
});
