// The panels against the real store and a DOM stub just big enough for them.
import test from 'node:test';
import assert from 'node:assert/strict';

class Node {
  constructor(tag) {
    Object.assign(this, { tag, nodes: [], attrs: {}, dataset: {}, hidden: false, parent: null,
      scrollTop: 0, offsetTop: 0, offsetHeight: 0, value: '', listeners: {}, own: '', title: '' });
    const classes = new Set();
    this.classList = { add: (c) => classes.add(c), toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)),
      contains: (c) => classes.has(c) };
    this.cls = classes;
  }
  set className(v) { for (const c of v.split(' ')) this.cls.add(c); }
  get children() { return this.nodes.filter((n) => n instanceof Node); }
  get firstChild() { return this.children[0] ?? null; }
  get lastChild() { return this.children.at(-1) ?? null; }
  get firstElementChild() { return this.firstChild; }
  get parentElement() { return this.parent; }
  sibling(step) { return this.parent?.children[this.parent.children.indexOf(this) + step] ?? null; }
  get nextElementSibling() { return this.sibling(1); }
  get previousElementSibling() { return this.sibling(-1); }
  closest(tag) { let n = this; while (n && !n.matches(tag)) n = n.parent; return n; }
  dropFocus(kids) { if (kids.some((k) => k instanceof Node && k.contains(document.activeElement))) document.activeElement = null; }
  get isConnected() { return !!this.parent; }
  set textContent(v) { this.nodes = []; this.own = String(v); }
  get textContent() { return this.own + this.nodes.map((n) => (n instanceof Node ? n.textContent : n)).join(''); }
  adopt(n) { if (n instanceof Node) { n.remove(); n.parent = this; } return n; }
  append(...kids) { for (const k of kids) this.nodes.push(this.adopt(k)); }
  insertBefore(n, ref) { this.adopt(n); const i = ref ? this.nodes.indexOf(ref) : -1;
    this.nodes.splice(i < 0 ? this.nodes.length : i, 0, n); }
  replaceChildren(...kids) { this.dropFocus(this.nodes); for (const c of this.children) c.parent = null; this.nodes = []; this.own = ''; this.append(...kids); }
  remove() { if (this.parent) this.dropFocus([this]); if (this.parent) this.parent.nodes.splice(this.parent.nodes.indexOf(this), 1); this.parent = null; }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k.startsWith('data-')) this.dataset[k.slice(5)] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  removeAttribute(k) { delete this.attrs[k]; }
  set tabIndex(v) { this.attrs.tabindex = String(v); }
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); }
  fire(type, target = this, extra = {}) { for (const fn of this.listeners[type] ?? []) fn({ target, ...extra }); }
  contains(n) { for (; n; n = n.parent) if (n === this) return true; return false; }
  focus() { document.activeElement = this; this.fire('focusin'); for (let n = this.parent; n; n = n.parent) n.fire('focusin', this); }
  keydown(key) { for (let n = this; n; n = n.parent) n.fire('keydown', this, { key, preventDefault() {} }); }
  matches(sel) {
    const attr = /\[([\w-]+)="([^"]*)"\]/.exec(sel);
    if (attr && this.attrs[attr[1]] !== attr[2]) return false;
    const tag = /^[a-z0-9]+/.exec(sel)?.[0];
    return !tag || tag === this.tag;
  }
  querySelectorAll(sel) {
    const parts = sel.split(' ');
    let found = [this];
    for (const part of parts) {
      const walk = (n) => n.children.flatMap((c) => [...(c.matches(part) ? [c] : []), ...walk(c)]);
      found = found.flatMap(walk);
    }
    return found;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] ?? null; }
}

let ids = new Map();
let heard = {};
globalThis.document = {
  activeElement: null,
  createElement: (tag) => new Node(tag),
  getElementById(id) { if (!ids.has(id)) ids.set(id, new Node('div')); return ids.get(id); },
  querySelector: () => null,
  addEventListener(type, fn) { (heard[type] ??= []).push(fn); },
  dispatchEvent(event) { for (const fn of heard[event.type] ?? []) fn(event); },
};
const $ = (id) => document.getElementById(id);
const pause = (paused) => document.dispatchEvent(new CustomEvent('talos:pause', { detail: { paused } }));
const spoken = () => $('app').children.map((n) => n.textContent).join(' | ');

/** A new page: nothing from the last test is still listening. */
function page() {
  ids = new Map();
  heard = {};
  document.activeElement = null;
  // the flow table needs its real shape: table > thead > tr > th, tbody
  const table = new Node('table');
  const thead = new Node('thead');
  const head = new Node('tr');
  head.append(new Node('th'));
  thead.append(head);
  table.append(thead, $('flow-rows'));
}

const { createStore } = await import('../../src/talos/web/static/js/store.js');
const { createFlowTable } = await import('../../src/talos/web/static/js/ui/table.js');
const { createAlertPanel } = await import('../../src/talos/web/static/js/ui/alerts.js');
const { createInspector } = await import('../../src/talos/web/static/js/ui/inspector.js');
const { createSensorPanel } = await import('../../src/talos/web/static/js/ui/sensors.js');
const { onPause } = await import('../../src/talos/web/static/js/ui/dom.js');
const format = await import('../../src/talos/web/static/js/ui/format.js');

const sim = { status: 'labelled', klass: 'dos', source: 'label:simulation' };
const flow = (id, extra = {}) => ({ id, ts: 1000, sensor: 's', src: '10.0.0.1', sport: 1, dst: '10.0.0.2',
  dport: 80, proto: 'tcp', service: null, duration: null, orig_bytes: null, resp_bytes: null,
  orig_pkts: null, resp_pkts: null, state: null, verdict: sim, ...extra });
const alert = { id: 'a1', ts: 1000, sensor: 's', src: '10.0.0.1', sport: 1, dst: '10.0.0.2', dport: 80,
  proto: 'tcp', signature: 'SIMULATED \u202eevil', category: null, severity: null, source: 'suricata', flow_id: null };
const host = { ip: '10.0.0.1', internal: true, sensor: 's', flows: 1, bytes: null, alerts: 0, first_seen: 1, last_seen: 1 };
const snapshot = (epoch, extra = {}) => ({ mode: 'demo', epoch, now: 1000, sensors: [], hosts: [host],
  flows: [], alerts: [], stats: null, engine: null,
  playback: { items: [{ sensors: ['s'], roles: { '10.0.0.1': 'attacker', '10.0.0.2': 'victim' } }] }, ...extra });

function setup(t) {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });
  page();
  const store = createStore();
  createFlowTable(store);
  createAlertPanel(store);
  createInspector(store, { onFocus() {}, showInTable() {} });
  createSensorPanel(store, { onPick() {} });
  onPause(store.hold); // as main.js does
  return store;
}
const rows = () => $('flow-rows').children;

test('roles, simulation wording and hostile text reach the panels', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { flows: [flow('f1')] }));
  t.mock.timers.tick(500);
  const [row] = rows();
  assert.equal(row.getAttribute('role'), 'row');
  assert.match(row.textContent, /10\.0\.0\.1:1attacker.*10\.0\.0\.2:80victim/);
  assert.match(row.textContent, /Labelled attack · known from the simulation · dos/);
  assert.doesNotMatch(row.textContent, /label:|lake/);

  store.select('host', '10.0.0.1');
  t.mock.timers.tick(200);
  assert.match($('inspector-body').textContent, /Role.*attacker, set by the playback setup/s);

  store.apply('alert', alert);
  t.mock.timers.tick(600);
  assert.match($('alert-list').textContent, /⟨U\+202E⟩evil/);
  assert.doesNotMatch($('announce').textContent, /\u202e/);
});

test('a new run forgets rows, clears alerts and details, drops announcements', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { flows: [flow('old')] }));
  t.mock.timers.tick(500);
  store.select('flow', 'old');
  store.apply('alert', { ...alert, id: 'a0' });
  t.mock.timers.tick(600); // announced
  store.apply('alert', alert); // waiting for the next window
  t.mock.timers.tick(300);
  $('flow-scroll').scrollTop = 90;

  store.apply('snapshot', snapshot('b', { flows: [flow('new')] }));
  // before any timer runs
  assert.equal($('flow-scroll').scrollTop, 0);
  assert.equal($('alert-list').children.length, 0);
  assert.equal($('announce').textContent, '');
  assert.match($('inspector-body').textContent, /^Select a sensor/);
  t.mock.timers.tick(20_000);
  assert.equal($('announce').textContent, '', 'the pending announcement was dropped');
  assert.deepEqual(rows().map((r) => r.dataset.key), ['new']);
});

test('a mix that moves on while paused changes nothing on screen until Resume', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { flows: [flow('old')], alerts: [alert] }));
  t.mock.timers.tick(600);
  pause(true);
  store.apply('snapshot', snapshot('b', { flows: [flow('old', { src: '10.9.9.9' }), flow('new')], playback: null }));
  t.mock.timers.tick(20_000);
  assert.deepEqual(rows().map((r) => r.dataset.key), ['old']);
  assert.match(rows()[0].textContent, /10\.0\.0\.1:1attacker/, 'an old row stays the flow of its own run');
  assert.equal($('alert-list').children.length, 1);
  pause(false);
  t.mock.timers.tick(600);
  assert.deepEqual(rows().map((r) => r.dataset.key), ['new', 'old']);
  assert.doesNotMatch($('flow-rows').textContent, /attacker/);
  assert.equal($('alert-list').children.length, 0);
});

test('paused, the sensor cards hold their counts but still show a sensor going down', (t) => {
  const store = setup(t);
  const sensor = (state, flows_total) => [{ id: 's', name: 's', kind: 'live', tools: [], networks: [], state, flows_total }];
  store.apply('snapshot', snapshot('a', { mode: 'live', playback: null, sensors: sensor('up', 111) }));
  t.mock.timers.tick(500);
  pause(true);
  store.apply('sensors', { sensors: sensor('up', 222) });
  t.mock.timers.tick(3000);
  assert.match($('sensor-list').textContent, /111/);
  store.apply('sensors', { sensors: sensor('down', 333) });
  t.mock.timers.tick(3000);
  assert.match($('sensor-list').textContent, /333/);
  pause(false);
});

test('a replayed flow never takes a role from a simulation sharing its addresses', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { flows: [flow('real', { sensor: 'replay' }), flow('sim')] }));
  t.mock.timers.tick(600);
  const text = Object.fromEntries(rows().map((r) => [r.dataset.key, r.textContent]));
  assert.match(text.sim, /attacker.*victim/);
  assert.doesNotMatch(text.real, /attacker|victim/);
  store.select('flow', 'real');
  t.mock.timers.tick(200);
  assert.doesNotMatch($('inspector-body').textContent, /role/i);
});

test('empty tables and sensor lists say what is right for the mode', (t) => {
  const store = setup(t);
  for (const mode of ['demo', 'replay', 'mixed']) {
    store.apply('snapshot', snapshot(mode, { mode }));
    t.mock.timers.tick(500);
    assert.doesNotMatch($('flow-empty').textContent + $('sensor-none').textContent, /talos sensor/, mode);
  }
  store.apply('snapshot', snapshot('live', { mode: 'live', playback: null }));
  t.mock.timers.tick(500);
  assert.match($('flow-empty').textContent, /talos sensor/);
  assert.match($('sensor-none').textContent, /talos sensor/);
});

test('a simulated alert and sensor never read as Suricata or as a lake label', (t) => {
  const store = setup(t);
  const sensors = [{ id: 's', name: 's', kind: 'demo', tools: ['zeek', 'suricata'], networks: [], state: 'up' }];
  store.apply('snapshot', snapshot('a', { sensors, alerts: [{ ...alert, source: 'label:simulation' }] }));
  t.mock.timers.tick(500);
  assert.match($('alert-list').textContent, /known from the simulation/);
  assert.doesNotMatch($('alert-list').textContent + $('verdict-source').textContent, /label:|lake|come from Suricata/);
  assert.equal($('verdict-source').textContent, 'Simulated data. Verdicts are known from the simulation.');
});

test('mixed mode, long and missing values', () => {
  assert.equal(format.modeBadge('mixed'), 'REPLAY + SIMULATED');
  assert.equal(format.clean('x'.repeat(900)).length, 501);
  assert.equal(format.clean(null), '');
  assert.equal(format.endpoint(null, null), 'unknown address');
  assert.equal(format.endpoint('2001:db8::1', 443), '[2001:db8::1]:443');
  assert.equal(format.clock(1e20), 'not measured');
  assert.equal(format.percent('12'), 'not measured');
  assert.equal(format.number(3e12), '3.0T');
  assert.ok(format.bytes(1e30).length < 12);
  const line = format.verdictSourceLine({ mode: 'mixed', sensors: new Map(), alerts: [],
    flows: new Map([['a', flow('a')], ['b', flow('b', { verdict: { status: 'labelled', source: 'label:schedule' } })]]) });
  assert.equal(line, 'Real replay and simulated data together. Verdicts come from lake labels (label:schedule). Other verdicts are known from the simulation.');
});

test('one Pause holds the table and the alert list, and nothing is read out', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { flows: [flow('f1')] }));
  t.mock.timers.tick(600);
  pause(true);
  store.apply('flows', { flows: [flow('f2')], hosts: [] });
  store.apply('alert', alert);
  t.mock.timers.tick(10_000);
  assert.deepEqual(rows().map((r) => r.dataset.key), ['f1']);
  assert.equal($('alert-list').children.length, 0);
  assert.equal($('announce').textContent, '');
  assert.equal($('newer').hidden, true);
  assert.equal($('flow-count').textContent, '1 of 1');
  pause(false);
  t.mock.timers.tick(600);
  assert.deepEqual(rows().map((r) => r.dataset.key), ['f2', 'f1']);
  assert.equal($('alert-list').children.length, 1);
});

test('the filter result is said once, after typing, and never for arriving flows', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { flows: [flow('f1')] }));
  store.apply('flows', { flows: [flow('f2')], hosts: [] });
  t.mock.timers.tick(2000);
  assert.doesNotMatch(spoken(), /match/);
  store.setFilter({ text: 'zzz' });
  t.mock.timers.tick(700);
  assert.match(spoken(), /No flow matches these filters\./);
  store.setFilter({ text: '' });
  t.mock.timers.tick(700);
  assert.match(spoken(), /2 flows match\./);
});

test('a sensor going stale, down or up is said once each, not when flapping or after a reset', (t) => {
  const store = setup(t);
  const sensor = (state) => ({ sensors: [{ id: 's', name: 'edge', kind: 'zeek', tools: [], networks: [], state }] });
  const say = (state, ms = 200) => { store.apply('sensors', sensor(state)); t.mock.timers.tick(ms); return spoken(); };
  store.apply('snapshot', snapshot('a', { mode: 'live', ...sensor('up') }));
  t.mock.timers.tick(200);
  assert.doesNotMatch(spoken(), /edge/);
  assert.match(say('stale'), /Sensor edge is stale/);
  assert.doesNotMatch(say('up'), /up again/, 'held back: too soon after the last');
  assert.match(say('stale', 6000), /is stale/); // it flapped back, so there is nothing new to say
  assert.doesNotMatch(spoken(), /up again/);
  assert.match(say('down'), /is down/);
  t.mock.timers.tick(6000);
  assert.match(say('up'), /is up again/);
  store.apply('snapshot', snapshot('b', { mode: 'live', ...sensor('down') }));
  t.mock.timers.tick(6000);
  assert.doesNotMatch(spoken(), /edge/);
});

test('Details keeps focus when it is redrawn under the focused button', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { flows: [flow('f1')] }));
  store.select('flow', 'f1');
  t.mock.timers.tick(200);
  const button = (text) => $('inspector-body').querySelectorAll('button').find((b) => b.textContent === text);
  for (const [name, expected] of [['Source host', 'h3'], ['Clear', 'p']]) {
    const b = button(name);
    b.focus();
    b.fire('click');
    t.mock.timers.tick(200);
    assert.equal(document.activeElement?.tag, expected, name);
    assert.ok($('inspector-body').contains(document.activeElement));
  }
});

test('the alert list is one tab stop and keeps the focused alert past the newest hundred', (t) => {
  const store = setup(t);
  const old = { ...alert, id: 'old', signature: 'the old one' };
  store.apply('snapshot', snapshot('a', { alerts: [old, { ...alert, id: 'x' }] }));
  t.mock.timers.tick(300);
  const buttons = () => $('alert-list').children.map((li) => li.firstChild);
  const stops = () => buttons().filter((b) => b.getAttribute('tabindex') === '0').length;
  assert.equal(stops(), 1);
  buttons()[0].focus();
  buttons()[0].keydown('ArrowDown');
  assert.equal(document.activeElement, buttons()[1]);
  const kept = document.activeElement;
  for (let i = 0; i < 105; i++) store.apply('alert', { ...alert, id: `n${i}` });
  t.mock.timers.tick(300);
  assert.equal(buttons().length, 100);
  assert.equal(document.activeElement, kept);
  assert.equal(buttons().at(-1), kept);
  assert.equal(stops(), 1);
});

test('picking a flow or an alert asks for Details', (t) => {
  const store = setup(t);
  let asked = 0;
  document.addEventListener('talos:details', () => { asked += 1; });
  store.apply('snapshot', snapshot('a', { flows: [flow('f1')], alerts: [alert] }));
  t.mock.timers.tick(600);
  rows()[0].fire('click');
  $('alert-list').children[0].firstChild.fire('click');
  assert.equal(asked, 2);
});

test('private hosts nothing watches are listed and can be selected', (t) => {
  const store = setup(t);
  const lone = (ip) => ({ ...host, ip, sensor: null });
  store.apply('snapshot', snapshot('a', { hosts: [host, lone('172.16.5.5'), lone('172.16.5.6'), lone('172.16.5.7')] }));
  t.mock.timers.tick(200);
  const line = $('sensor-scroll').children.at(-1);
  assert.equal(line.hidden, false);
  assert.match(line.textContent, /Not watched:172\.16\.5\.5and 2 more/);
  const [first, more] = line.querySelectorAll('button');
  first.fire('click');
  assert.deepEqual(store.state.selection, { kind: 'host', id: '172.16.5.5' });
  more.fire('click');
  t.mock.timers.tick(200);
  assert.match(line.textContent, /172\.16\.5\.7show fewer/);
  store.apply('snapshot', snapshot('a', { hosts: [host] }));
  t.mock.timers.tick(200);
  assert.equal(line.hidden, true);
});

test('a shared address says that its counts are combined', (t) => {
  const store = setup(t);
  store.apply('snapshot', snapshot('a', { hosts: [{ ...host, shared: true }] }));
  store.select('host', '10.0.0.1');
  t.mock.timers.tick(300);
  assert.match($('inspector-body').textContent, /counts below are combined/);
  assert.doesNotMatch($('inspector-body').textContent, /attacker/);
});
