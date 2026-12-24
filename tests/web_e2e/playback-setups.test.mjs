// Dataset setups: published numbers beside the chosen ones, the chosen numbers
// appearing in the traffic, and "simulated" everywhere the dataset is named.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { app, castSeen, clean, counts, fillForm, play, shot, sleep, until, watch } from './helpers.mjs';

// The table in docs/web-client.md, column by column.
const PUBLISHED = {
  'setup:cic-ids-2017': ['4 machines (1 Kali, 3 Windows)', '8 named in the schedule', '25 profiled', 'ids-2017'],
  'setup:cic-ids-2018': ['50 machines, 17 named in the schedule', '420 machines and 30 servers, 14 named in the schedule', 'not published', 'ids-2018'],
  'setup:cic-ddos-2019': ['not published', '2 named in the schedule (1 web server per day)', '25 profiled', 'ddos-2019'],
};
const CHOSEN = { 'setup:cic-ids-2017': [6, 5, 14], 'setup:cic-ids-2018': [20, 14, 22], 'setup:cic-ddos-2019': [9, 3, 12] };

/** Visible pieces of text that name a CIC dataset without saying it is simulated. */
const unmarked = (page) => page.evaluate(() => {
  const bad = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    if (!/cic[- ]?(ids|ddos)[- ]?20/i.test(n.textContent) || /^https:/.test(n.textContent)) continue;
    const el = n.parentElement;
    if (el.tagName !== 'OPTION' && !el.checkVisibility({ visibilityProperty: true })) continue;
    const box = el.closest('option, li, p, dd, h3, tr, button, a') ?? el;
    if (!/simulat/i.test(box.textContent)) bad.push(`${el.tagName}#${el.id}.${el.className}: ${box.textContent.slice(0, 120)}`);
  }
  return bad;
});

describe('playback: dataset setups', { timeout: 60000 }, () => {
  let a;
  before(async () => { a = await app(); await watch(a.page); });
  after(() => a?.close());

  for (const [id, [pa, pv, pb, page]] of Object.entries(PUBLISHED)) {
    it(`${id}: published beside chosen, chosen numbers appear, always called simulated`, async () => {
      await a.page.selectOption('#pb-entry', id);
      const attack = await a.page.locator('#pb-attack option').nth(1).getAttribute('value');
      const [attackers, victims, benign] = CHOSEN[id];
      // one attack: every chosen attacker then takes part within its first run
      const p = await play(a.page, id, { attackers, victims, benign, rate: 90, attack });
      assert.deepEqual(p.items[0].setup, { attackers, victims, benign, rate: 90 });
      assert.match(p.items[0].name, /simulated/i);
      assert.match(p.items[0].basis, /SIMULATED/);
      assert.match(p.items[0].basis, /chosen in the player/);
      const want = { attackers, victims, benign };
      let last;
      await until(async () => {
        last = counts(await castSeen(a.page));
        return JSON.stringify(last) === JSON.stringify(want);
      }, { timeout: 12000, every: 200, what: 'the cast to appear' })
        .catch((e) => assert.deepEqual(last, want, e.message));
      assert.deepEqual((await castSeen(a.page)).none.filter((ip) => !ip.startsWith('192.0.2.')), []);

      assert.ok(await a.page.locator('#pb-published').isVisible());
      const table = await a.page.locator('#pb-pub-rows tr').evaluateAll((rows) =>
        rows.map((r) => [...r.cells].map((c) => c.childNodes[0].textContent.trim())));
      assert.deepEqual(table, [['Attackers', pa, String(attackers)], ['Victims', pv, String(victims)], ['Benign users', pb, String(benign)]]);
      assert.equal(await a.page.locator('#pb-source a').getAttribute('href'), `https://www.unb.ca/cic/datasets/${page}.html`);

      assert.equal((await a.page.locator('#mode').innerText()).trim(), 'SIMULATED');
      assert.match(await a.page.locator('#now-playing').innerText(), /simulated/i);
      // the sensors, a selected sensor, the alerts and a selected flow all name the dataset or the source
      await a.page.locator('#panel-sensors button[data-collapse]').evaluate((b) => { if (b.getAttribute('aria-expanded') === 'false') b.click(); });
      await a.page.locator('#sensor-list button').first().click();
      await sleep(600);
      assert.deepEqual(await unmarked(a.page), []);
      await a.page.locator('#pb-published').scrollIntoViewIfNeeded();
      await shot(a.page, `setup-${id.split(':')[1]}`);
      await a.page.keyboard.press('Escape');
    });
  }

  it('marks a chosen number that differs from the published one', async () => {
    await fillForm(a.page, 'setup:cic-ids-2017', { attackers: 4 });
    const row = a.page.locator('#pb-pub-rows tr').first();
    assert.equal(await row.locator('.mark-differs').count(), 0);
    await fillForm(a.page, null, { attackers: 5 });
    assert.equal(await row.locator('.mark-differs').count(), 1);
  });

  it('ran without console, CSP or request errors', () => clean(a.problems));
});
