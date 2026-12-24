import test from 'node:test';
import assert from 'node:assert/strict';
import { register } from 'node:module';

// The browser resolves "three" through the import map; do the same here.
const vendor = new URL('../../src/talos/web/static/vendor/three/', import.meta.url).href;
register(`data:text/javascript,export function resolve(s, c, next) {
  if (s === 'three') return { url: '${vendor}three.module.js', shortCircuit: true };
  if (s.startsWith('three/addons/')) return { url: '${vendor}OrbitControls.js', shortCircuit: true };
  return next(s, c); }`);

const context = new Proxy({ measureText: (t) => ({ width: t.length * 7 }) },
  { get: (o, k) => o[k] ?? (() => {}), set: () => true });
globalThis.document = { createElement: () => ({ getContext: () => context }) };

const THREE = await import('three');
const { createHostLayer, hostScale, labelOrder, labelText, zoomFor } = await import('../../src/talos/web/static/js/scene/hosts.js');
const { createLayout } = await import('../../src/talos/web/static/js/scene/layout.js');
const { createStore } = await import('../../src/talos/web/static/js/store.js');
const { createPixelGovernor } = await import('../../src/talos/web/static/js/scene/stage.js');

const host = (i, extra = {}) => ({
  ip: `10.0.0.${i}`, internal: true, sensor: 'a', flows: 1, bytes: i * 1000, alerts: 0,
  first_seen: 1, last_seen: 1, ...extra,
});

function setup(hosts) {
  const store = createStore();
  const layout = createLayout();
  const layer = createHostLayer(store, layout);
  store.apply('snapshot', { mode: 'demo', sensors: [{ id: 'a' }], hosts, flows: [], alerts: [] });
  layer.update(0, 0);
  const parts = layer.object3d.children;
  return {
    store, layout, layer,
    meshes: parts.filter((o) => o.isInstancedMesh),
    sprites: parts.filter((o) => o.isSprite),
  };
}

test('size grows with the log of bytes and stays inside the slot', () => {
  assert.equal(hostScale(0), 0.75);
  assert.ok(hostScale(1e3) < hostScale(1e6));
  assert.equal(hostScale(1e30), 1.15);
  for (const odd of [-5, NaN, undefined, null, 'x']) assert.equal(hostScale(odd), 0.75);
});

test('labels go to the selection, then alerting, then busiest', () => {
  const hosts = Array.from({ length: 30 }, (_, i) => host(i + 1));
  hosts[0].alerts = 2;
  const order = labelOrder(hosts, '10.0.0.3').map((h) => h.ip);
  assert.equal(order.length, 12);
  assert.deepEqual(order.slice(0, 3), ['10.0.0.3', '10.0.0.1', '10.0.0.30']);
});

test('internal and external hosts are separate shapes; alerting hosts get a ring', () => {
  const { meshes: [inner, outer, rings] } = setup([
    host(1), host(2, { alerts: 1 }), host(3, { internal: false, sensor: null })]);
  assert.equal(inner.count, 2);
  assert.equal(outer.count, 1);
  assert.equal(rings.count, 1);
  assert.notEqual(inner.geometry.type, outer.geometry.type);
  const a = new THREE.Color(), b = new THREE.Color();
  inner.getColorAt(0, a);
  inner.getColorAt(1, b);
  assert.notDeepEqual(a, b);
});

test('pick returns the host under the ray', () => {
  const { layer, layout } = setup([host(1), host(2)]);
  const p = layout.hostPosition('10.0.0.2');
  const ray = new THREE.Raycaster(new THREE.Vector3(p.x, 50, p.z), new THREE.Vector3(0, -1, 0));
  const hit = layer.pick(ray);
  assert.deepEqual([hit.kind, hit.id], ['host', '10.0.0.2']);
  assert.equal(layer.pick(new THREE.Raycaster(new THREE.Vector3(500, 50, 500), new THREE.Vector3(0, -1, 0))), null);
});

test('at most 12 labels, reused across updates, and none overlap on screen', () => {
  const hosts = Array.from({ length: 80 }, (_, i) => host(i + 1));
  const { store, layer, meshes: [inner], sprites } = setup(hosts);
  const textures = sprites.map((s) => s.material.map);
  const camera = new THREE.PerspectiveCamera(40, 16 / 9, 0.5, 1000);
  camera.position.set(0, 90, 90);
  camera.lookAt(0, 0, 0);
  camera.updateMatrixWorld();
  inner.onBeforeRender({ getSize: (v) => v.set(640, 360) }, null, camera);
  store.apply('flows', { flows: [], hosts: hosts.map((h) => ({ ...h, bytes: h.bytes * 2 })) });
  layer.update(0, 0);
  const shown = sprites.filter((s) => s.visible);
  assert.ok(shown.length > 0 && shown.length <= 12);
  const boxes = shown.map((s) => {
    const p = s.position.clone().project(camera);
    return { x: (p.x + 1) * 320, y: (1 - p.y) * 180 - (0.5 - s.center.y) * 20 };
  });
  for (let i = 0; i < boxes.length; i++) {
    for (let j = i + 1; j < boxes.length; j++) {
      assert.ok(Math.abs(boxes[i].y - boxes[j].y) >= 19.9 || Math.abs(boxes[i].x - boxes[j].x) >= 40);
    }
  }
  assert.deepEqual(sprites.map((s) => s.material.map), textures);
});

test('dispose releases every geometry, material and texture and stops listening', () => {
  const { store, layer, layout } = setup([host(1, { alerts: 1 })]);
  const owned = new Set();
  layer.object3d.traverse((o) => {
    if (o.isSprite) owned.add(o.material).add(o.material.map);
    else if (o.geometry) owned.add(o.geometry).add(o.material);
  });
  let released = 0;
  for (const item of owned) item.addEventListener('dispose', () => released++);
  layer.dispose();
  assert.equal(released, owned.size);
  store.apply('flows', { flows: [], hosts: [host(9)] });
  assert.equal(layout.hostPosition('10.0.0.9'), null);
});

test('the role is written before the address, and hostile characters are not', () => {
  assert.equal(labelText({ ip: '203.0.113.9', alerts: 0 }, 'attacker'), 'attacker 203.0.113.9');
  assert.equal(labelText({ ip: '10.20.0.8', alerts: 2 }, 'victim'), '! victim 10.20.0.8');
  assert.equal(labelText({ ip: '2001:db8::1', alerts: 0 }, null), '2001:db8::1');
  assert.equal(labelText({ ip: 'a\u0000b\u202ec', alerts: 0 }, null), 'a\ufffdb\ufffdc');
});

test('attackers and victims are labelled ahead of busier hosts, taking turns', () => {
  const hosts = Array.from({ length: 40 }, (_, i) => host(i + 1, { alerts: i < 30 ? 1 : 0 }));
  const roles = new Map(hosts.slice(0, 20).map((h) => [h.ip, 'victim']));
  for (const h of hosts.slice(20, 26)) roles.set(h.ip, 'attacker');
  const got = labelOrder(hosts, null, 12, roles).map((h) => roles.get(h.ip));
  assert.equal(got.filter((r) => r === 'attacker').length, 6);
  assert.equal(got.filter((r) => r === 'victim').length, 6);
  const quiet = hosts.map((h) => ({ ...h, alerts: 0 }));
  const cast = new Map([[quiet[0].ip, 'attacker'], [quiet[1].ip, 'victim'], [quiet[2].ip, 'benign user']]);
  assert.deepEqual(labelOrder(quiet, null, 3, cast).map((h) => h.ip), ['10.0.0.2', '10.0.0.1', '10.0.0.40']);
});

const playback = (roles) => ({ id: 'x', items: [{ roles }] });
const snapshot = (epoch, hosts, roles = {}) => ({
  epoch, mode: 'demo', sensors: [{ id: 'a' }], hosts, flows: [], alerts: [], playback: playback(roles),
});

test('attackers carry a spike, and roles arriving with playback are picked up', () => {
  const { store, layer, meshes: [, outer, , spikes] } = setup([host(1), host(2, { internal: false, sensor: null })]);
  assert.equal(spikes.count, 0);
  store.apply('playback', playback({ '10.0.0.2': 'attacker', '10.0.0.1': 'overlord' }));
  layer.update(0, 0);
  assert.equal(spikes.count, 1);
  assert.notEqual(spikes.geometry.type, outer.geometry.type);
  const at = new THREE.Matrix4(), body = new THREE.Matrix4();
  spikes.getMatrixAt(0, at);
  outer.getMatrixAt(0, body);
  assert.ok(at.elements[13] > body.elements[13] + 0.8, 'the spike sits above the host');
});

test('reset drops everything at once, and 300 of them allocate nothing', () => {
  const { store, layer, layout, meshes, sprites } = setup([host(1, { alerts: 1 })]);
  store.on((type) => { if (type === 'reset') layout.reset(); });
  const resources = () => {
    const all = new Set();
    layer.object3d.traverse((o) => { for (const x of [o, o.geometry, o.material, o.material?.map]) if (x) all.add(x.uuid); });
    return [...all];
  };
  const before = resources();
  let seenEmpty = false;
  store.on((type) => {
    if (type === 'reset') seenEmpty = meshes.every((m) => m.count === 0) && sprites.every((s) => !s.visible);
  });
  store.apply('snapshot', snapshot('e0', []));
  for (let i = 1; i <= 300; i++) {
    store.apply('snapshot', snapshot(`e${i}`, [host((i % 200) + 1, { alerts: 1 })], { [`10.0.0.${(i % 200) + 1}`]: 'attacker' }));
    assert.ok(seenEmpty, `something survived reset ${i}`);
    layer.update(0, 0);
    assert.equal(meshes[0].count, 1);
  }
  assert.deepEqual(resources(), before);
});

test('a host with odd values is drawn or skipped, never thrown on', () => {
  const { meshes: [inner] } = setup([
    host(1, { ip: '\u0000', bytes: -1, alerts: undefined }), host(2, { ip: 'fd00::2', bytes: NaN }), host(3, { ip: null })]);
  assert.equal(inner.count, 2);
  const m = new THREE.Matrix4();
  for (let i = 0; i < inner.count; i++) {
    inner.getMatrixAt(i, m);
    assert.ok(m.elements.every(Number.isFinite));
  }
});

test('hosts grow as the camera backs away, within limits', () => {
  assert.equal(zoomFor(100), 1);
  assert.equal(zoomFor(1), 2);
  assert.equal(zoomFor(0), 1);
  const { layer, meshes: [inner] } = setup([host(1)]);
  const width = () => { const m = new THREE.Matrix4(); inner.getMatrixAt(0, m); return m.elements[0]; };
  const near = width();
  const camera = new THREE.PerspectiveCamera(40, 1.6, 0.5, 4000);
  camera.position.set(0, 300, 300);
  camera.lookAt(0, 0, 0);
  inner.onBeforeRender({ getSize: (v) => v.set(1440, 900) }, null, camera);
  layer.update(0, 0);
  assert.ok(Math.abs(width() - 2 * near) < 1e-6);
});

/** Feed `seconds` of frames of one length; returns every ratio change. */
function run(governor, frame, seconds) {
  const changes = [];
  for (let t = 0; t < seconds; t += frame) {
    const next = governor.sample(frame);
    if (next) changes.push(next);
  }
  return changes;
}

test('pixel ratio steps down when frames stay slow and back up when they recover', () => {
  const governor = createPixelGovernor(2);
  assert.deepEqual(run(governor, 1 / 60, 30), []);
  assert.deepEqual(run(governor, 0.05, 1.04), [], 'one slow second is not enough');
  assert.deepEqual(run(governor, 1 / 60, 3), []);
  assert.deepEqual(run(governor, 0.05, 30), [1.5, 1.25, 1, 0.75]);
  assert.deepEqual(run(governor, 1 / 60, 40), [1, 1.25, 1.5, 2]);
  assert.equal(governor.ratio, 2);
  assert.equal(governor.sample(30), null, 'a stall is not a slow frame');
});

test('a machine that cannot hold the higher ratio is tried less and less often', () => {
  const governor = createPixelGovernor(1);
  let changes = 0;
  // fast at 0.75, slow at 1
  for (let t = 0; t < 600;) {
    const frame = governor.ratio === 1 ? 0.05 : 1 / 60;
    if (governor.sample(frame)) changes++;
    t += frame;
  }
  assert.ok(changes <= 16, `${changes} changes in ten minutes`);
});

test('a host label keeps off a sensor caption wherever the sensor layer put it', () => {
  const { layer, meshes: [inner], sprites } = setup([host(1)]);
  const camera = new THREE.PerspectiveCamera(40, 16 / 9, 0.5, 1000);
  camera.position.set(0, 40, 40);
  camera.lookAt(0, 0, 0);
  inner.onBeforeRender({ getSize: (v) => v.set(1280, 720) }, null, camera);
  const scene = new THREE.Scene(), sensors = new THREE.Group();
  sensors.name = 'sensors';
  scene.add(layer.object3d, sensors);
  layer.update(0, 0);
  const label = sprites.find((s) => s.visible);
  const before = label.center.y;
  // a caption lands exactly on the label, a frame after the label was placed
  const unit = (2 * Math.tan((20 * Math.PI) / 180)) / 720;
  const caption = new THREE.Sprite();
  caption.position.copy(label.position);
  caption.center.set(0.5, before);
  caption.scale.set(200 * unit, 24 * unit, 1);
  sensors.add(caption);
  layer.update(0, 0);
  assert.ok(!label.visible || label.center.y !== before, 'the label stayed under the caption');
});
