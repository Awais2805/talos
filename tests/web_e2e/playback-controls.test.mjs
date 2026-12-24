// One attack, edits that survive incoming events, refused values, Play ending random mode.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { app, clean, epochOf, fillForm, play, playing, post, shot, sleep, snapshot, until, watch } from './helpers.mjs';

/** Every attack flow and alert so far belongs to `name`, and there is at least one of each. */
async function onlyAttack(page, name) {
  const got = await page.evaluate(() => ({
    // a flow matched to its alert carries the signature, which is the same name after SIMULATED
    attacks: [...new Set(window.__seen.flows.filter((f) => f.verdict.klass !== 'benign')
      .map((f) => f.verdict.detail.replace(/^SIMULATED /, '')))],
    alerts: [...new Set(window.__talos.store.state.alerts.map((a) => a.signature))],
  }));
  assert.deepEqual(got, { attacks: [name], alerts: [`SIMULATED ${name}`] });
}

describe('playback: controls', { timeout: 75000 }, () => {
  let a;
  before(async () => { a = await app(); await watch(a.page); });
  after(() => a?.close());

  it('plays only the chosen attack over a second run, and keeps edits while events arrive', async (t) => {
    await play(a.page, 'office', { attack: 'SSH brute force', rate: 40 });
    // typed but not played: this must survive phase changes, stats and sensor events
    const draft = { attackers: 7, victims: 3, benign: 9, rate: 33, attack: 'PortScan' };
    await fillForm(a.page, 'web', { attackers: 7, victims: 3, benign: 9, rate: 33 });
    const attack = await a.page.locator('#pb-attack option').nth(2).getAttribute('value');
    draft.attack = attack;
    await fillForm(a.page, null, { attack });
    const phases = new Set();
    const end = Date.now() + 22000; // runs start at 3 s and 19 s
    while (Date.now() < end) {
      phases.add((await playing(a.page)).items[0].phase);
      await sleep(500);
    }
    t.diagnostic(`phases seen: ${[...phases].join(', ')}`);
    assert.deepEqual([...phases].filter(Boolean), ['SSH brute force']);
    assert.ok(phases.has(null), 'no pause between runs was observed, so no playback event was proven');
    await onlyAttack(a.page, 'SSH brute force');
    assert.match(await a.page.locator('#now-playing').innerText(), /Office, simulated/);
    const form = await a.page.evaluate(() => Object.fromEntries(
      ['entry', 'attackers', 'victims', 'benign', 'rate', 'attack'].map((n) => [n, document.querySelector(`#pb-${n}`).value])));
    assert.deepEqual(form, { entry: 'web', ...Object.fromEntries(Object.entries(draft).map(([k, v]) => [k, String(v)])) });
  });

  it('plays only the chosen attack of a dataset setup', async () => {
    await a.page.selectOption('#pb-entry', 'setup:cic-ids-2017');
    await play(a.page, 'setup:cic-ids-2017', { attack: 'SSH-Patator', rate: 40 });
    await until(() => a.page.evaluate(() => window.__talos.store.state.alerts.length), { timeout: 10000, what: 'an alert' });
    await sleep(1500);
    await onlyAttack(a.page, 'SSH-Patator');
    assert.match(await a.page.locator('#now-playing').innerText(), /SSH-Patator/);
    await shot(a.page, 'one-attack');
  });

  it('refuses bad values with a clear message, and what was playing goes on', async () => {
    await play(a.page, 'office', { attackers: 2, victims: 6, benign: 20, rate: 30, attack: '' });
    const epoch = await epochOf(a.page);
    const started = (await playing(a.page)).started;
    const bad = [
      ['attackers', '61', /Attackers.*0 to 60/], ['attackers', '-1', /Attackers.*0 to 60/], ['attackers', '2.5', /Attackers.*whole/],
      ['victims', '0', /Victims.*1 to 40/], ['victims', '41', /Victims.*1 to 40/], ['benign', '151', /Benign users.*0 to 150/],
      ['rate', '0', /Flows per second.*1 to 100/], ['rate', '101', /Flows per second.*1 to 100/], ['rate', '', /Flows per second/],
    ];
    for (const [field, value, message] of bad) {
      await fillForm(a.page, 'office', { attackers: 2, victims: 6, benign: 20, rate: 30 });
      await a.page.fill(`#pb-${field}`, value);
      await a.page.click('#pb-play');
      await sleep(150);
      assert.match(await a.page.locator('#pb-status').innerText(), message, `${field}=${value}`);
      assert.equal(await a.page.locator(`#pb-${field}`).getAttribute('aria-invalid'), 'true', `${field}=${value}`);
      assert.equal(await a.page.inputValue(`#pb-${field}`), value, `${field} was silently changed`);
    }
    await a.page.locator('#pb-status').scrollIntoViewIfNeeded();
    await shot(a.page, 'bad-value');
    assert.equal(await epochOf(a.page), epoch);
    const before = (await snapshot(a.server)).stats.flows_total;
    await until(async () => (await snapshot(a.server)).stats.flows_total > before + 10, { what: 'more flows' });
    assert.equal((await playing(a.page)).started, started);
  });

  it('the server refuses bad specs too, with one line, and keeps playing', async () => {
    const { epoch } = await snapshot(a.server);
    const specs = [
      { id: 'office', attackers: 61 }, { id: 'office', victims: 0 }, { id: 'office', rate: '20' }, { id: 'office', benign: 1.5 },
      { id: 'office', colour: 'red' }, { id: 'office', attack: 'Nope' }, { id: 'nope' }, { id: '../../etc/passwd' },
      { id: 'office', speed: 10 }, { id: 'random', attackers: 3 }, {}, '[1]', '{not json',
    ];
    for (const spec of specs) {
      const r = await post(a.server, '/api/play', spec);
      assert.equal(r.status, 400, `${JSON.stringify(spec)} got ${r.status}`);
      assert.ok(typeof r.body.error === 'string' && r.body.error && !r.body.error.includes('\n'), JSON.stringify(r.body));
    }
    assert.equal((await snapshot(a.server)).epoch, epoch);
    assert.deepEqual((await post(a.server, '/api/play', { id: 'office', attackers: 61 })).body,
      { error: 'attackers must be a whole number from 0 to 60' });
  });

  it('Random turns random mode on and Play leaves it', async () => {
    const before = await epochOf(a.page);
    await a.page.click('#pb-random');
    await until(async () => (await epochOf(a.page)) !== before && (await playing(a.page)).random, { what: 'random mode' });
    assert.equal(await a.page.locator('#pb-random').getAttribute('aria-pressed'), 'true');
    assert.match(await a.page.locator('#np-random').innerText(), /Random mix is on\. Next mix in \d+ s/);
    await sleep(1500);
    await shot(a.page, 'random');
    const p = await play(a.page, 'scan', {});
    assert.deepEqual([p.id, p.random, p.next_at, p.items.length], ['scan', false, null, 1]);
    assert.equal(await a.page.locator('#pb-random').getAttribute('aria-pressed'), 'false');
    assert.equal(await a.page.locator('#np-random').isVisible(), false);
    assert.equal(await a.page.locator('#pb-next').isVisible(), false);
  });

  it('on a phone, the extra Playback tab holds the panel and it plays', async () => {
    await a.page.setViewportSize({ width: 390, height: 844 });
    await a.page.locator('#tabs button[data-tab="playback"]').click();
    if (!(await a.page.locator('#pb-entry').isVisible())) await a.page.locator('#tabs button[data-tab="playback"]').click();
    const p = await play(a.page, 'bruteforce', { attackers: 2 });
    assert.equal(p.items[0].setup.attackers, 2);
    await sleep(3000);
    assert.equal(await a.page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 0, 'horizontal overflow');
    await shot(a.page, 'phone-playback');
  });

  it('ran without console, CSP or request errors', () => clean(a.problems));
});
