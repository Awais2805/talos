import test from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';

const root = new URL('../../src/talos/web/static/', import.meta.url);
// The browser resolves 'three' through the import map; do the same here.
registerHooks({
  resolve: (spec, context, next) => (spec === 'three'
    ? { url: new URL('vendor/three/three.module.js', root).href, format: 'module', shortCircuit: true }
    : next(spec, context)),
});
const texts = [];
globalThis.document = {
  createElement: () => ({
    width: 0,
    height: 0,
    getContext: () => ({
      measureText: (t) => ({ width: t.length * 7 }),
      fillText: (t) => texts.push(t),
      fillRect() {}, strokeRect() {}, setLineDash() {}, scale() {},
    }),
  }),
};

const { createSensorLayer, describeSensor, diffKeys, formatAge, formatNetworks, formatRate, SMALL_PLATE, ROOMY_PLATE } =
  await import(new URL('js/scene/sensors.js', root));
const { BufferGeometry, Material, PerspectiveCamera, Raycaster, Texture, Vector3 } = await import('three');
const { stack } = await import(new URL('js/scene/labels.js', root));

const sensor = (patch = {}) => ({
  id: 's1', name: 'office', kind: 'zeek', interface: 'eth1', networks: ['10.0.1.0/24'],
  state: 'up', last_seen: 1000, flows_per_s: 0, ...patch,
});

test('state decides the visual form', () => {
  const up = describeSensor(sensor(), 1000);
  const stale = describeSensor(sensor({ state: 'stale' }), 1014);
  const down = describeSensor(sensor({ state: 'down' }), 1014);
  assert.deepEqual([up.ring, stale.ring, down.ring], ['solid', 'dashed', 'outline']);
  assert.deepEqual([up.sweep, stale.sweep, down.sweep], [true, false, false]);
  assert.deepEqual([up.watch, stale.watch, down.watch], ['WATCHED', 'WATCH UNCONFIRMED', 'NOT WATCHED · sensor down']);
  assert.equal(describeSensor(sensor({ state: 'stale', flows_per_s: 9 }), 1014).receiving, false);
});

test('label text', () => {
  assert.equal(describeSensor(sensor(), 1000).title, 'office · eth1 · UP');
  assert.equal(describeSensor(sensor({ interface: null }), 1000).title, 'office · UP');
  assert.equal(describeSensor(sensor({ state: 'stale' }), 1014.6).title, 'office · eth1 · STALE 14 s');
  assert.equal(describeSensor(sensor({ state: 'stale', last_seen: null }), 1014).title, 'office · eth1 · STALE');
  assert.equal(describeSensor(sensor({ state: 'down' }), 1014).title, 'office · eth1 · DOWN');
  assert.equal(describeSensor(sensor(), 1000).detail, 'idle');
  assert.equal(describeSensor(sensor({ kind: 'demo', flows_per_s: 12.4 }), 1000).detail, 'SIMULATED · 12 flows/s');
  assert.equal(describeSensor(sensor({ kind: 'replay' }), 1000).detail, 'REPLAY · idle');
});

test('a lost server link never leaves a sensor shown as up', () => {
  const cut = describeSensor(sensor(), 1012, 1000);
  assert.equal(cut.title, 'office · eth1 · STALE 12 s');
  assert.equal(cut.detail, 'no data from server');
  assert.equal(cut.sweep, false);
  assert.equal(describeSensor(sensor({ state: 'down' }), 1012, 1000).state, 'down');
});

test('a replay is called replayed, never watched or "not watched"', () => {
  const replay = { kind: 'replay', interface: null, networks: [] };
  const playing = describeSensor(sensor(replay), 1000);
  assert.deepEqual([playing.networks, playing.watch], ['recorded traffic', 'REPLAYED']);
  assert.equal(playing.tinyNetworks, 'recorded traffic');
  const ended = describeSensor(sensor({ ...replay, state: 'down' }), 1000);
  assert.deepEqual([ended.watch, ended.shortWatch, ended.detail],
    ['REPLAY STOPPED', 'REPLAY STOPPED', 'REPLAY · playback stopped']);
});

test('formatting', () => {
  assert.deepEqual([-3, 14, 125, 7300, 200000].map(formatAge), ['0 s', '14 s', '2 min', '2 h', '2 d']);
  assert.equal(formatNetworks([]), 'no network declared');
  assert.equal(formatNetworks(null), 'no network declared');
  assert.equal(formatNetworks(['10.0.0.0/8', 'a', 'b', 'c']), '10.0.0.0/8 +3');
  assert.deepEqual([null, 0, 0.04, 2.25, 40.6].map(formatRate),
    ['flow rate not measured', 'idle', 'under 0.1 flows/s', '2.3 flows/s', '41 flows/s']);
});

test('add/remove bookkeeping', () => {
  assert.deepEqual(diffKeys(['a', 'b'], ['b', 'c']), { added: ['c'], removed: ['a'] });
});

test('layer follows the store, picks, and frees everything', () => {
  const live = new Set();
  const track = (proto, extra) => {
    const dispose = proto.dispose;
    proto.dispose = function () { live.delete(this); dispose.call(this); };
    extra?.();
  };
  track(BufferGeometry.prototype);
  track(Material.prototype);
  track(Texture.prototype);

  let listener, unsubscribed = false, radius = 10, outside = true;
  const state = { sensors: new Map([['s1', sensor()]]), hosts: new Map(), selection: null };
  const store = { state, on: (fn) => { listener = fn; return () => { unsubscribed = true; }; } };
  const layout = {
    update() {},
    zone: (id) => (id === null ? (outside ? { center: { x: 0, y: 0, z: -40 }, radius: 8 } : null)
      : { center: { x: 0, y: 0, z: 0 }, radius }),
    sensorPosition: () => ({ x: 0, y: 0, z: -radius }),
  };
  let clock = 1000;
  const layer = createSensorLayer(store, layout, { now: () => clock, reducedMotion: false });

  // What the renderer would hold on the GPU.
  const snapshotResources = () => layer.object3d.traverse((o) => {
    if (o.isSprite) live.add(o.material).add(o.material.map);
    else if (o.geometry) live.add(o.geometry).add(o.material);
  });
  const step = () => { layer.update(0.6); snapshotResources(); };
  const count = () => live.size;

  step();
  assert.equal(layer.object3d.children.length, 2);
  assert.ok(texts.includes('NOT WATCHED') && texts.includes('office · eth1 · UP'));
  const one = count();

  const ray = new Raycaster(new Vector3(0, 100, -radius), new Vector3(0, -1, 0));
  assert.equal(layer.pick(ray).id, 's1');
  assert.equal(layer.pick(new Raycaster(new Vector3(50, 100, 50), new Vector3(0, -1, 0))), null);

  const sweep = () => layer.object3d.children[0].children[4];
  const turn = sweep().rotation.y;
  step();
  assert.notEqual(sweep().rotation.y, turn);

  state.sensors.set('s1', sensor({ state: 'stale' }));
  clock = 1014;
  listener('sensors');
  layer.update(0.01); // visible on the very next frame
  snapshotResources();
  assert.ok(texts.includes('office · eth1 · STALE 14 s'));
  clock = 1015;
  step(); // no event: the age still counts
  assert.ok(texts.includes('office · eth1 · STALE 15 s'));

  for (let i = 0; i < 20; i++) { radius = 10 + i; step(); }
  assert.equal(count(), one, 'growing a plate must not accumulate resources');

  state.sensors.set('s2', sensor({ id: 's2', name: 'lab' }));
  step();
  assert.equal(layer.object3d.children.length, 3);
  state.sensors.delete('s2');
  step();
  assert.equal(layer.object3d.children.length, 2);
  assert.equal(count(), one);

  outside = false;
  state.sensors.clear();
  step();
  assert.equal(layer.object3d.children.length, 0);

  state.sensors.set('s1', sensor());
  step();
  layer.dispose();
  assert.equal(unsubscribed, true);
  assert.equal(layer.object3d.children.length, 0);
  // The per-view materials shared by the layer are disposed here too.
  assert.equal(live.size, 0);
});

test('reduced motion: nothing sweeps', () => {
  const state = { sensors: new Map([['s1', sensor({ flows_per_s: 5 })]]), hosts: new Map(), selection: null };
  const layout = { update() {}, zone: (id) => id && { center: { x: 0, y: 0, z: 0 }, radius: 10 }, sensorPosition: () => ({ x: 0, y: 0, z: -10 }) };
  const layer = createSensorLayer({ state, on: () => () => {} }, layout, { reducedMotion: true });
  const snapshot = () => layer.object3d.children[0].children
    .filter((c) => !c.isSprite).map((c) => [c.visible, c.rotation.y, c.scale.x]);
  layer.update(0.6);
  const first = snapshot();
  layer.update(0.6);
  assert.deepEqual(snapshot(), first);
  assert.equal(layer.object3d.children[0].children[4].visible, false); // the sweep mesh
  layer.dispose();
});

test('the short form of a label still says simulated or replay', () => {
  assert.deepEqual(describeSensor(sensor({ kind: 'demo' }), 1000).short, ['office', 'SIMULATED · UP']);
  assert.deepEqual(describeSensor(sensor({ kind: 'replay', state: 'down' }), 1000).short, ['office', 'REPLAY · DOWN']);
  assert.deepEqual(describeSensor(sensor(), 1000).short, ['office', 'UP']);
  assert.equal(describeSensor({ id: 'x' }, 1000).title, 'x · DOWN');
  assert.equal(describeSensor({}, 1000).title, 'sensor · DOWN');
});

test('stacked captions never overlap and stay inside the view', () => {
  const boxes = Array.from({ length: 8 }, (_, i) => ({ x: 20 + i * 40, top: 100, width: 110, height: 40, up: i < 4 }));
  const placed = stack(boxes, 390).map((m, i) => ({ ...boxes[i], x: boxes[i].x + m.dx, top: boxes[i].top + m.dy }));
  for (const [i, a] of placed.entries()) {
    assert.ok(a.x - a.width / 2 >= 0 && a.x + a.width / 2 <= 390);
    for (const b of placed.slice(i + 1)) {
      assert.ok(Math.abs(a.x - b.x) * 2 >= a.width + b.width || a.top >= b.top + b.height || b.top >= a.top + a.height);
    }
  }
  assert.deepEqual(stack([boxes[0]], 390), [{ dx: 35, dy: 0 }]);
  // no room above: the second goes below instead of off the top
  const atTop = { x: 100, top: 5, width: 110, height: 20, up: true };
  assert.deepEqual(stack([atTop, atTop], 390, 500).map((m) => m.dy), [0, 22]);
});

const mix = () => new Map(['a', 'b', 'c', 'd'].map((id, i) => [id, sensor({ id, name: `lab ${id}`, kind: i % 2 ? 'demo' : 'replay' })]));
const plates = { update() {}, zone: (id) => id && { center: { x: 'abcd'.indexOf(id) * 16, y: 0, z: 0 }, radius: 7 },
  sensorPosition: (id) => ({ x: 'abcd'.indexOf(id) * 16, y: 0, z: -7 }) };

test('four neighbouring sensors on a narrow screen keep their captions apart', () => {
  const layer = createSensorLayer({ state: { sensors: mix(), hosts: new Map(), selection: null }, on: () => () => {} }, plates);
  layer.update(0.6);
  const camera = new PerspectiveCamera(40, 390 / 500, 0.5, 4000);
  camera.position.set(24, 80, 110);
  camera.lookAt(24, 0, 0);
  camera.updateMatrixWorld();
  layer.object3d.updateMatrixWorld();
  const sprites = [];
  layer.object3d.traverse((o) => { if (o.isSprite) sprites.push(o); });
  const renderer = { getSize: (v) => v.set(390, 500) };
  sprites[0].onBeforeRender(renderer, null, camera);
  layer.update(0.01);
  const unit = (2 * Math.tan((20 * Math.PI) / 180)) / 500;
  const boxes = sprites.map((s) => {
    const p = new Vector3().setFromMatrixPosition(s.matrixWorld).project(camera);
    const w = s.scale.x / unit, h = s.scale.y / unit;
    const left = ((p.x + 1) / 2) * 390 - s.center.x * w, bottom = ((1 - p.y) / 2) * 500 + s.center.y * h;
    return { left, right: left + w, top: bottom - h, bottom };
  });
  assert.equal(boxes.length, 8);
  for (const [i, a] of boxes.entries()) {
    assert.ok(a.left >= -0.01 && a.right <= 390.01, 'inside the view');
    for (const b of boxes.slice(i + 1)) {
      assert.ok(a.right <= b.left + 0.01 || b.right <= a.left + 0.01 || a.bottom <= b.top + 0.01 || b.bottom <= a.top + 0.01);
    }
  }
  assert.ok(texts.includes('lab a · UP · REPLAY') && texts.includes('lab b · UP · SIM'), 'small plates: one line');
  layer.dispose();
});

test('a reset drops every view and texture at once, hundreds of times over', () => {
  const live = new Set();
  const spy = Texture.prototype.dispose;
  let listener;
  const state = { sensors: mix(), hosts: new Map(), selection: null };
  const layer = createSensorLayer({ state, on: (fn) => { listener = fn; return () => {}; } }, plates, { reducedMotion: false });
  Texture.prototype.dispose = function () { live.delete(this); spy.call(this); };
  for (let i = 0; i < 300; i++) {
    layer.update(0.6);
    layer.object3d.traverse((o) => { if (o.isSprite) live.add(o.material.map); });
    assert.equal(live.size, 8);
    listener('reset');
    assert.equal(layer.object3d.children.length, 0);
    assert.equal(live.size, 0);
  }
  layer.dispose();
  Texture.prototype.dispose = spy;
});

test('a name does not repeat its tag, and a long one is cut in the middle', () => {
  const named = (name, kind) => describeSensor(sensor({ name, kind }), 1000).short[0];
  assert.equal(named('simulated office sensor', 'demo'), 'office sensor');
  assert.equal(named('replay: cic-ids-2017', 'replay'), 'cic-ids-2017');
  assert.equal(named('simulated lab', 'zeek'), 'simulated lab', 'no tag shown, nothing dropped');
  const victims = named('simulated CIC-DDoS 2019 (day two) victims sensor', 'demo');
  const users = named('simulated CIC-DDoS 2019 (day two) users sensor', 'demo');
  assert.ok(victims.length <= 28 && victims.includes('…') && victims.startsWith('CIC-DDoS'), victims);
  assert.ok(victims.endsWith('victims sensor') && users.endsWith('users sensor'), `${victims} | ${users}`);
});

test('the one-line forms keep every state that is not plain watching spelled out', () => {
  const tiny = (patch, ...at) => { const d = describeSensor(sensor(patch), ...at); return [d.tiny, d.tinyNetworks]; };
  assert.deepEqual(tiny({ kind: 'demo', name: 'simulated Web attacks server sensor 2' }, 1000),
    ['Web attacks server 2 · UP · SIM', '10.0.1.0/24']);
  assert.deepEqual(tiny({ state: 'stale' }, 1014), ['office · STALE 14 s', '10.0.1.0/24 · UNCONFIRMED']);
  assert.deepEqual(tiny({ state: 'down' }, 1014), ['office · DOWN', '10.0.1.0/24 · NOT WATCHED']);
  assert.deepEqual(tiny({ state: 'down', kind: 'replay' }, 1014), ['office · DOWN · REPLAY', '10.0.1.0/24 · REPLAY STOPPED']);
  const long = tiny({ kind: 'demo', name: 'simulated CIC-DDoS 2019 benign user sensor 2' }, 1000)[0];
  assert.ok(long.includes('…') && long.includes('user 2 · UP · SIM'), long);
});

test('captions shrink by the plate size on screen, with slack, and not for a selection', () => {
  let listener;
  const state = { sensors: new Map([['s1', sensor({ name: 'lab' })]]), hosts: new Map(), selection: null };
  const layout = { update() {}, zone: (id) => id && { center: { x: 0, y: 0, z: 0 }, radius: 10 }, sensorPosition: () => ({ x: 0, y: 0, z: -10 }) };
  const layer = createSensorLayer({ state, on: (fn) => { listener = fn; return () => {}; } }, layout);
  layer.update(0.6);
  const camera = new PerspectiveCamera(40, 16 / 9, 0.5, 4000);
  const sprites = [];
  layer.object3d.traverse((o) => { if (o.isSprite) sprites.push(o); });
  sprites[0].onBeforeRender({ getSize: (v) => v.set(1280, 720) }, null, camera);
  // distance at which the plate is `px` wide on screen
  const see = (px) => {
    camera.position.set(0, 0, (10 * 720) / (px * Math.tan((20 * Math.PI) / 180)));
    camera.updateMatrixWorld();
    layer.update(0.01);
    return Math.round(Math.max(...sprites.map((s) => s.scale.y)) / ((2 * Math.tan((20 * Math.PI) / 180)) / 720));
  };
  const roomy = see(300), small = see(100);
  assert.ok(small < 25 && roomy > 35, `${small} ${roomy}`);
  const between = (SMALL_PLATE + ROOMY_PLATE) / 2;
  assert.equal(see(between), small, 'stays small on the way in');
  see(300);
  assert.equal(see(between), roomy, 'stays full on the way out');
  see(100);
  state.selection = { kind: 'sensor', id: 's1' };
  listener('selection');
  layer.update(0.01);
  assert.ok(see(100) >= roomy, 'selected keeps the full form');
  layer.dispose();
});
