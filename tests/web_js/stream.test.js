import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore } from '../../src/talos/web/static/js/store.js';
import { connect } from '../../src/talos/web/static/js/stream.js';

function harness() {
  const opened = [];
  let clock = 0;
  let timers = [];
  class FakeEventSource {
    constructor(url) { this.url = url; this.handlers = {}; this.closed = false; opened.push(this); }
    addEventListener(name, fn) { this.handlers[name] = fn; }
    close() { this.closed = true; }
    send(name, data) { this.handlers[name]({ data: typeof data === 'string' ? data : JSON.stringify(data) }); }
  }
  const checks = [];
  const deps = {
    check: () => { checks.push(clock); return Promise.reject(new Error('offline')); },
    EventSource: FakeEventSource,
    now: () => clock,
    setTimeout: (fn, ms) => { const t = { fn, at: clock + ms }; timers.push(t); return t; },
    clearTimeout: (t) => { timers = timers.filter((x) => x !== t); },
  };
  const advance = (ms) => {
    const end = clock + ms;
    for (;;) {
      const next = timers.filter((t) => t.at <= end).sort((a, b) => a.at - b.at)[0];
      if (!next) break;
      timers = timers.filter((t) => t !== next);
      clock = next.at;
      next.fn();
    }
    clock = end;
  };
  const store = createStore();
  const link = connect(store, '/api/stream', deps);
  return { store, link, opened, checks, advance, latest: () => opened.at(-1), pending: () => timers.length };
}
const snap = { mode: 'live', sensors: [], hosts: [], flows: [], alerts: [] };

test('connected only once a snapshot arrives, and events reach the store', () => {
  const h = harness();
  assert.equal(h.latest().url, '/api/stream');
  assert.equal(h.store.state.connected, false);
  h.latest().send('snapshot', snap);
  assert.equal(h.store.state.connected, true);
  h.latest().send('stats', { flows_per_s: 3 });
  h.latest().send('stats', 'not json');
  assert.equal(h.store.state.stats.flows_per_s, 3);
});

test('backs off from 1 s to 15 s and resets after a snapshot', () => {
  const h = harness();
  h.advance(2000);
  h.latest().send('snapshot', snap);
  for (const wait of [1000, 2000, 4000, 8000, 15000, 15000]) {
    const count = h.opened.length;
    h.latest().onerror();
    assert.equal(h.store.state.connected, false);
    assert.equal(h.store.state.lastDataAt, 2);
    h.advance(wait - 1);
    assert.equal(h.opened.length, count);
    h.advance(1);
    assert.equal(h.opened.length, count + 1);
  }
  h.latest().send('snapshot', snap);
  const count = h.opened.length;
  h.latest().onerror();
  h.advance(1000);
  assert.equal(h.opened.length, count + 1);
});

test('resync opens a fresh connection and ignores the old one', () => {
  const h = harness();
  const first = h.latest();
  first.send('snapshot', snap);
  first.send('resync', {});
  assert.equal(first.closed, true);
  assert.equal(h.opened.length, 2);
  first.send('stats', { flows_per_s: 99 });
  first.onerror();
  assert.equal(h.store.state.stats, null);
  assert.equal(h.opened.length, 2);
});

test('a silent connection is treated as lost', () => {
  const h = harness();
  h.latest().send('snapshot', snap);
  h.advance(10_000);
  assert.equal(h.store.state.connected, false);
  assert.equal(h.latest().closed, true);
});

test('close stops every timer', () => {
  const h = harness();
  h.latest().onerror();
  h.link.close();
  assert.equal(h.pending(), 0);
});

test('a playback event reaches the store', () => {
  const h = harness();
  h.latest().send('snapshot', { ...snap, epoch: 'a', playback: null });
  h.latest().send('playback', { id: 'ddos', items: [{ roles: { '10.0.0.9': 'victim' } }] });
  assert.equal(h.store.state.playback.id, 'ddos');
  assert.equal(h.store.state.roles.get('10.0.0.9'), 'victim');
});

test('a lost stream checks access, so an expired session can send the person to sign in', async () => {
  const h = harness();
  h.latest().send('snapshot', snap);
  assert.equal(h.checks.length, 0);
  h.latest().onerror();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(h.checks.length, 1);
});

test('a restarted server is followed without a reload: its new epoch resets the page', () => {
  const h = harness();
  const heard = [];
  h.latest().send('snapshot', { ...snap, epoch: 'before' });
  h.store.on((type) => heard.push(type));
  h.latest().onerror();
  h.advance(1000);
  h.latest().send('snapshot', { ...snap, epoch: 'after' });
  assert.deepEqual(heard, ['connection', 'reset', 'snapshot', 'connection']);
});
