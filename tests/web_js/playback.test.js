import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore } from '../../src/talos/web/static/js/store.js';
import { createApi } from '../../src/talos/web/static/js/api.js';
import {
  buildSpec, countsText, createGate, differs, entryLabel, itemLine, randomText,
} from '../../src/talos/web/static/js/ui/playback.js';

const limits = { attackers: [0, 60], victims: [1, 40], benign: [0, 150], rate: [1, 100], speed: [0.5, 200] };
const sim = { id: 'office', group: 'simulation', name: 'Office' };
const lake = { id: 'lake:x', group: 'dataset', name: 'x' };
const values = { attackers: '4', victims: '8', benign: '25', rate: '10', attack: '', speed: '10', start: '40' };

test('a simulation spec holds numbers, and the attack only when one is chosen', () => {
  assert.deepEqual(buildSpec(sim, values, limits), { spec: { id: 'office', attackers: 4, victims: 8, benign: 25, rate: 10 } });
  assert.equal(buildSpec(sim, { ...values, attack: 'Port scan' }, limits).spec.attack, 'Port scan');
});

test('values outside the server limits are refused, never clamped', () => {
  for (const [field, bad] of [['attackers', '61'], ['attackers', '-1'], ['victims', '0'], ['victims', '2.5'],
    ['benign', ''], ['benign', 'lots'], ['rate', '101'], ['rate', '2.5']]) {
    const out = buildSpec(sim, { ...values, [field]: bad }, limits);
    assert.equal(out.field, field, `${field}=${bad}`);
    assert.equal(out.spec, undefined);
    assert.match(out.error, /from \d+ to \d+\./);
  }
  assert.equal(buildSpec(sim, values, undefined).spec, undefined);
  assert.equal(buildSpec(null, values, limits).field, 'entry');
});

test('a replay spec sends speed and the start as a fraction', () => {
  assert.deepEqual(buildSpec(lake, values, limits), { spec: { id: 'lake:x', speed: 10, start: 0.4 } });
  assert.equal(buildSpec(lake, { ...values, speed: '0' }, limits).field, 'speed');
  assert.equal(buildSpec(lake, { ...values, start: '120' }, limits).field, 'start');
  // the server's speed limits, not a copy of them
  assert.match(buildSpec(lake, { ...values, speed: '300' }, limits).error, /from 0\.5 to 200/);
  assert.equal(buildSpec(lake, values, {}).spec, undefined);
});

test('published counts are compared by their leading number only', () => {
  assert.equal(differs('4 machines (1 Kali, 3 Windows)', '4'), false);
  assert.equal(differs('4 machines (1 Kali, 3 Windows)', '6'), true);
  assert.equal(differs(null, '6'), false);
  assert.equal(differs('not published', '6'), false);
  assert.equal(differs('25 profiled', ''), false);
});

test('a simulated dataset setup says so wherever it is named', () => {
  assert.equal(entryLabel({ group: 'setup', name: 'CIC-IDS-2017 setup' }), 'CIC-IDS-2017 setup (simulated)');
  assert.equal(entryLabel({ group: 'setup', name: 'CIC-IDS-2017, simulated' }), 'CIC-IDS-2017, simulated');
  assert.equal(entryLabel(sim), 'Office');
  assert.equal(itemLine({ name: 'x', kind: 'simulation' }).badge, 'SIMULATED');
  assert.equal(itemLine({ name: 'x', kind: 'replay' }).badge, 'REPLAY');
});

test('the strip names the attack, and claims nothing about a replay it cannot know', () => {
  assert.equal(itemLine({ kind: 'simulation', phase: 'Port scan' }).attack, 'Attack: Port scan');
  assert.equal(itemLine({ kind: 'simulation', phase: null }).attack, 'No attack right now');
  assert.equal(itemLine({ kind: 'replay', phase: null }).attack, '');
});

test('counts read as words, and a replay says benign users are not published', () => {
  assert.equal(countsText({ kind: 'simulation', setup: { attackers: 4, victims: 1, benign: 25, rate: 3 } }),
    '4 attackers, 1 victim, 25 benign users');
  assert.equal(countsText({ kind: 'replay', setup: { attackers: 4, victims: 8, benign: null }, speed: 10, start: 0.4 }),
    '4 attackers, 8 victims named in the manifest; benign users not listed by address; 10× speed from 40%');
  assert.equal(countsText({ kind: 'replay', setup: null, speed: 2, start: 0 }), '2× speed');
});

test('random mode says when the next mix comes', () => {
  assert.equal(randomText({ random: false, next_at: 50 }, 0), '');
  assert.equal(randomText({ random: true, next_at: 50 }, 18.5), 'Random mix is on. Next mix in 32 s');
  assert.equal(randomText({ random: true, next_at: 50 }, 51), 'Random mix is on. Next mix due now');
});

test('the gate refuses a second request until the first ends, even after a failure', async () => {
  const seen = [];
  const gate = createGate((busy) => seen.push(busy));
  let release;
  const first = gate.run('play', () => new Promise((resolve) => { release = resolve; }));
  assert.equal(await gate.run('reset', () => assert.fail('ran twice')), false);
  release();
  assert.equal(await first, true);
  await assert.rejects(gate.run('play', async () => { throw new Error('no'); }));
  assert.equal(gate.busy, null);
  assert.deepEqual(seen, ['play', null, 'play', null]);
});

const reply = (status, body) => ({ status, ok: status < 300, redirected: false, json: async () => body });

test('api: posts JSON, and passes the server’s own words on', async () => {
  const calls = [];
  const api = createApi({ fetch: async (path, init) => { calls.push([path, init]); return reply(200, { ok: true }); } });
  await api.reset();
  assert.equal(calls[0][0], '/api/reset');
  assert.equal(calls[0][1].method, 'POST');
  assert.equal(calls[0][1].body, '{}');
  assert.equal(calls[0][1].headers['Content-Type'], 'application/json');
  const refusing = createApi({ fetch: async () => reply(400, { error: 'too many hosts' }) });
  await assert.rejects(refusing.play({ id: 'office' }), { message: 'too many hosts' });
  const broken = createApi({ fetch: async () => ({ ...reply(500), json: async () => { throw new SyntaxError('html'); } }) });
  await assert.rejects(broken.scenarios(), { message: 'talos web refused the request (HTTP 500).' });
});

test('api: a 401 sends the person to sign in', async () => {
  let sent = 0;
  const api = createApi({ toLogin: () => { sent += 1; }, fetch: async () => reply(401, {}) });
  await assert.rejects(api.reset(), /sign-in/);
  assert.equal(sent, 1);
});

test('api: an unreachable or slow server is said in plain words', async () => {
  const down = createApi({ fetch: async () => { throw new TypeError('Failed to fetch'); } });
  await assert.rejects(down.reset(), /Cannot reach talos web/);
  const slow = createApi({ timeout: 10, fetch: (path, { signal }) => new Promise((resolve, reject) => {
    const keep = setTimeout(resolve, 1000);
    signal.addEventListener('abort', () => { clearTimeout(keep); reject(signal.reason); });
  }) });
  await assert.rejects(slow.reset(), /did not answer in time/);
});

