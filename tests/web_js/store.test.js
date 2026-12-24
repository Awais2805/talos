import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore, verdictKey } from '../../src/talos/web/static/js/store.js';

const flow = (id, extra = {}) => ({
  id, ts: 1, sensor: 's1', src: '10.0.0.5', sport: 5000, dst: '1.1.1.1', dport: 443,
  proto: 'tcp', service: 'ssl', state: 'SF', verdict: { status: 'unscored' }, ...extra,
});
const host = (ip, last_seen = 1) => ({ ip, last_seen });
const snapshot = (extra = {}) => ({
  v: 1, mode: 'live', now: 1, sensors: [{ id: 's1' }], hosts: [], flows: [], alerts: [], stats: {}, engine: {}, ...extra,
});

test('a flow with the same id replaces, keeping its place', () => {
  const store = createStore();
  store.apply('flows', { flows: [flow('a'), flow('b')], hosts: [] });
  store.apply('flows', { flows: [flow('a', { verdict: { status: 'alert' } })], hosts: [] });
  assert.deepEqual([...store.state.flows.keys()], ['a', 'b']);
  assert.equal(store.state.flows.get('a').verdict.status, 'alert');
});

test('flows, hosts and alerts stay within their caps, least recently updated first out', () => {
  const store = createStore({ flows: 3, hosts: 2, alerts: 2 });
  store.apply('flows', { flows: ['a', 'b', 'c', 'd'].map((id) => flow(id)), hosts: [host('x', 5), host('y', 1), host('z', 3)] });
  assert.deepEqual([...store.state.flows.keys()], ['b', 'c', 'd']);
  assert.deepEqual([...store.state.hosts.keys()], ['y', 'z']);
  for (const id of ['1', '2', '3']) store.apply('alert', { id });
  store.apply('alert', { id: '3', signature: 'new' });
  assert.deepEqual(store.state.alerts.map((a) => a.id), ['2', '3']);
  assert.equal(store.state.alerts[1].signature, 'new');
});

test('a snapshot replaces everything, keeps the filter and a selection that still exists', () => {
  const store = createStore();
  store.apply('snapshot', snapshot({ flows: [flow('a')], hosts: [host('h')], alerts: [{ id: '1' }] }));
  store.setFilter({ proto: 'tcp' });
  store.select('flow', 'a');
  store.apply('snapshot', snapshot({ flows: [flow('a'), flow('b')] }));
  assert.equal(store.state.hosts.size, 0);
  assert.equal(store.state.alerts.length, 0);
  assert.equal(store.state.filter.proto, 'tcp');
  assert.deepEqual(store.state.selection, { kind: 'flow', id: 'a' });
  store.apply('snapshot', snapshot({ flows: [flow('b')] }));
  assert.equal(store.state.selection, null);
});

test('filters by verdict, protocol, sensor and text', () => {
  const store = createStore();
  store.apply('flows', { hosts: [], flows: [
    flow('u'),
    flow('a', { proto: 'udp', verdict: { status: 'alert', source: 'suricata', detail: 'ET SCAN <b>' } }),
    flow('m', { sensor: 's2', verdict: { status: 'labelled', klass: 'dos', source: 'label:schedule' } }),
    flow('n', { verdict: { status: 'labelled', klass: 'benign', source: 'label:schedule' } }),
  ] });
  const ids = (patch) => {
    store.setFilter({ verdict: 'all', proto: 'all', sensor: 'all', text: '', ...patch });
    return store.visibleFlows().map((f) => f.id).join('');
  };
  assert.equal(ids({}), 'uamn');
  assert.equal(ids({ verdict: 'unscored' }), 'u');
  assert.equal(ids({ verdict: 'labelled_benign' }), 'n');
  assert.equal(ids({ verdict: 'labelled_attack' }), 'm');
  assert.equal(ids({ proto: 'udp' }), 'a');
  assert.equal(ids({ sensor: 's2' }), 'm');
  assert.equal(ids({ text: ' Et Scan ' }), 'a');
  assert.equal(ids({ text: '10.0.0.5:5000' }), 'uamn');
  assert.equal(verdictKey(undefined), 'unscored');
});

test('search matches the words shown for a simulated verdict', () => {
  const store = createStore();
  store.apply('flows', { hosts: [], flows: [flow('u'),
    flow('s', { verdict: { status: 'labelled', klass: 'benign', source: 'label:simulation' } })] });
  store.setFilter({ text: 'Known from the simulation' });
  assert.deepEqual(store.visibleFlows().map((f) => f.id), ['s']);
  store.setFilter({ text: 'label:simulation' });
  assert.deepEqual(store.visibleFlows().map((f) => f.id), ['s']);
});

test('listeners hear events, a throwing one does not stop the rest, off works', (t) => {
  t.mock.method(console, 'error', () => {});
  const store = createStore();
  const heard = [];
  store.on(() => { throw new Error('layer bug'); });
  const off = store.on((type) => heard.push(type));
  store.apply('stats', { flows_per_s: 1 });
  store.apply('connection', { connected: true, lastDataAt: 9 });
  store.apply('nonsense', {});
  store.select('host', 'h');
  store.select('host', 'h');
  off();
  store.select(null);
  assert.deepEqual(heard, ['stats', 'connection', 'selection']);
  assert.equal(store.state.lastDataAt, 9);
});

test('a new epoch emits reset before snapshot, with the new data, and clears selection and sensor filter', () => {
  const store = createStore();
  const heard = [];
  store.on((type) => heard.push(`${type}:${[...store.state.flows.keys()]}`));
  store.apply('snapshot', snapshot({ epoch: 'one', flows: [flow('a')] }));
  store.select('flow', 'a');
  store.setFilter({ sensor: 's1', proto: 'tcp' });
  heard.length = 0;
  store.apply('snapshot', snapshot({ epoch: 'one', flows: [flow('a')] }));
  assert.deepEqual(heard, ['snapshot:a']);
  assert.deepEqual(store.state.selection, { kind: 'flow', id: 'a' });
  heard.length = 0;
  store.apply('snapshot', snapshot({ epoch: 'two', flows: [flow('a'), flow('b')] }));
  assert.deepEqual(heard, ['reset:a,b', 'snapshot:a,b', 'filter:a,b']);
  assert.equal(store.state.epoch, 'two');
  assert.equal(store.state.selection, null);
  assert.equal(store.state.filter.sensor, 'all');
  assert.equal(store.state.filter.proto, 'tcp');
});

test('playback and roles follow snapshot and playback events', () => {
  const store = createStore();
  const items = [{ roles: { '10.0.0.1': 'benign user', '10.0.0.2': 'victim' } },
    { roles: { '10.0.0.1': 'attacker', '10.0.0.2': 'benign user' } }];
  store.apply('snapshot', snapshot({ playback: { id: 'office', items } }));
  assert.deepEqual([...store.state.roles], [['10.0.0.1', 'attacker'], ['10.0.0.2', 'victim']]);
  store.apply('playback', { id: 'ddos', items: [{ roles: { '10.0.0.9': 'victim' } }] });
  assert.equal(store.state.playback.id, 'ddos');
  assert.deepEqual([...store.state.roles], [['10.0.0.9', 'victim']]);
  store.apply('snapshot', snapshot({ mode: 'live', playback: null }));
  assert.equal(store.state.playback, null);
  assert.equal(store.state.roles.size, 0);
});

test('resetFilter restores the default filter', () => {
  const store = createStore();
  store.setFilter({ verdict: 'alert', proto: 'udp', sensor: 's1', text: 'x' });
  const heard = [];
  store.on((type) => heard.push(type));
  store.resetFilter();
  assert.deepEqual(store.state.filter, { verdict: 'all', proto: 'all', sensor: 'all', text: '' });
  assert.deepEqual(heard, ['filter']);
});

test('a real host sharing an address with a simulated one gets no role', () => {
  const store = createStore();
  const host = (ip, sensor, internal = true) => ({ ip, sensor, internal, last_seen: 1 });
  store.apply('snapshot', { mode: 'mixed', epoch: 'e', sensors: [], flows: [], alerts: [],
    hosts: [host('10.0.0.1', 'replay'), host('10.0.0.2', 'sim'), host('203.0.113.1', null, false)],
    playback: { items: [{ sensors: ['sim'], roles: { '10.0.0.1': 'victim', '10.0.0.2': 'victim', '203.0.113.1': 'attacker' } }] } });
  assert.deepEqual(['10.0.0.1', '10.0.0.2', '203.0.113.1'].map((ip) => store.state.roles.get(ip)), [undefined, 'victim', 'attacker']);
  // for a flow, its own sensor decides, addresses outside included
  assert.equal(store.state.roles.get('203.0.113.1', 'sim'), 'attacker');
  assert.equal(store.state.roles.get('203.0.113.1', 'replay'), undefined);
});

test('a replayed host with old traffic times is not the first to go at the cap', () => {
  const store = createStore({ flows: 10, hosts: 3, alerts: 5 });
  const host = (ip, last_seen) => ({ ip, last_seen, internal: true, sensor: 's' });
  store.apply('flows', { flows: [], hosts: [host('a', 9000), host('b', 9000), host('c', 9000)] });
  store.apply('flows', { flows: [], hosts: [host('old', 1)] });
  assert.deepEqual([...store.state.hosts.keys()], ['b', 'c', 'old']);
});

test('a host shared by a replay and a simulation has no role of its own', () => {
  const store = createStore();
  store.apply('snapshot', { mode: 'mixed', epoch: 'a', hosts: [{ ...host('10.0.0.1', 1), internal: true, sensor: 'sim', shared: true }],
    playback: { items: [{ sensors: ['sim'], roles: { '10.0.0.1': 'victim' } }] } });
  assert.equal(store.state.roles.get('10.0.0.1'), undefined);
  assert.equal(store.state.roles.get('10.0.0.1', 'sim'), 'victim');
});

test('held, the store shows one frozen copy to everybody, and letting go catches up', () => {
  const store = createStore(), heard = [];
  store.on((type) => heard.push(type));
  store.apply('snapshot', { epoch: 'a', flows: [flow('f1')], hosts: [host('10.0.0.1', 1)],
    playback: { items: [{ sensors: ['s'], roles: { '10.0.0.1': 'attacker' } }] } });
  store.hold(true);
  heard.length = 0;
  // the same run goes on, then another begins that uses the same flow ids
  store.apply('flows', { flows: [flow('f2')], hosts: [host('10.0.0.2', 1)] });
  store.apply('snapshot', { epoch: 'b', flows: [{ ...flow('f1'), src: '10.9.9.9' }], hosts: [], playback: null });
  store.apply('stats', {});
  assert.deepEqual(heard, []);
  assert.deepEqual([...store.state.flows.values()], [flow('f1')]);
  assert.deepEqual([...store.state.hosts.keys()], ['10.0.0.1']);
  assert.equal(store.state.roles.get('10.0.0.1'), 'attacker');
  // what the person does acts on the copy
  store.select('flow', 'f1');
  store.setFilter({ text: 'nothing like this' });
  assert.equal(store.visibleFlows().length, 0);
  store.setFilter({ text: '' });
  assert.equal(store.visibleFlows()[0].src, flow('f1').src);
  store.apply('connection', { connected: false });
  assert.equal(store.state.connected, false);
  heard.length = 0;
  store.hold(false);
  assert.deepEqual(heard, ['reset', 'snapshot']);
  assert.equal(store.state.selection, null, 'f1 is another flow now');
  assert.equal(store.visibleFlows()[0].src, '10.9.9.9');
  store.select('flow', 'f1');
  store.hold(true);
  store.hold(false);
  assert.deepEqual(store.state.selection, { kind: 'flow', id: 'f1' }, 'the same run keeps its selection');
});

test('held, a sensor of the same run that goes down is still shown, and a sensor filter waits for the release', () => {
  const store = createStore();
  const sensor = (state, flows_total) => ({ id: 's', state, flows_total });
  store.apply('snapshot', { epoch: 'a', sensors: [sensor('up', 1)] });
  store.setFilter({ sensor: 's' });
  store.hold(true);
  store.apply('sensors', { sensors: [sensor('up', 2)] });
  assert.equal(store.state.sensors.get('s').flows_total, 1);
  store.apply('sensors', { sensors: [sensor('down', 3)] });
  assert.equal(store.state.sensors.get('s').state, 'down');
  store.apply('snapshot', { epoch: 'b', sensors: [] });
  assert.equal(store.state.filter.sensor, 's');
  assert.equal(store.state.sensors.size, 1);
  store.hold(false);
  assert.equal(store.state.filter.sensor, 'all');
});

test('a search that starts with = finds one exact address', () => {
  const store = createStore();
  const at = (id, src) => ({ ...flow(id), src, dst: '192.0.2.1' });
  store.apply('snapshot', { epoch: 'a', flows: [at('a', '10.0.0.1'), at('b', '10.0.0.15'), at('c', '110.0.0.1')] });
  store.setFilter({ text: '=10.0.0.1' });
  assert.deepEqual(store.visibleFlows().map((f) => f.id), ['a']);
  store.setFilter({ text: '10.0.0.1' });
  assert.equal(store.visibleFlows().length, 3);
});
