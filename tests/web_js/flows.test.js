import test from 'node:test';
import assert from 'node:assert/strict';
import { register } from 'node:module';
import { createStore } from '../../src/talos/web/static/js/store.js';

// the browser's import map, for node
const three = new URL('../../src/talos/web/static/vendor/three/three.module.js', import.meta.url).href;
register(`data:text/javascript,export async function resolve(s, c, next) {
  return s === 'three' ? { url: '${three}', format: 'module', shortCircuit: true } : next(s, c);
}`);

const F = await import('../../src/talos/web/static/js/scene/flows.js');
const { POINTS } = await import('../../src/talos/web/static/js/scene/paths.js');
const { Raycaster, Vector3 } = await import('three');

const SENSOR = { x: 0, y: 0.5, z: -6 };
let next = 0;
const flow = (src, dst, extra = {}) => ({
  id: `s1:${next++}`, ts: next, sensor: 's1', src, sport: 1000, dst, dport: 443, proto: 'tcp',
  orig_bytes: 500, resp_bytes: 4000, orig_pkts: 5, resp_pkts: 6, verdict: { status: 'unscored' }, ...extra,
});
const ALERT = { status: 'alert', source: 'suricata' };

function rig(options = {}) {
  const store = createStore();
  const positions = new Map();
  const layout = {
    hostPosition: (ip) => positions.get(ip) ?? null,
    sensorPosition: (id) => (id === 's1' ? SENSOR : null),
  };
  let time = 0;
  const layer = F.createFlowLayer(store, layout, { now: () => time, reducedMotion: false, ...options });
  const add = (...flows) => {
    const hosts = [];
    for (const f of flows) {
      for (const ip of [f.src, f.dst]) {
        if (ip.startsWith('ghost')) continue;
        if (!positions.has(ip)) {
          const i = positions.size;
          positions.set(ip, ip.startsWith('10.') ? { x: i % 8, y: 0, z: Math.floor(i / 8) % 8 }
            : { x: i % 20, y: 0, z: -20 });
        }
        hosts.push({ ip, internal: ip.startsWith('10.'), last_seen: 0 });
      }
    }
    store.apply('flows', { flows, hosts });
  };
  const [arcs, packets, markers] = layer.object3d.children;
  return {
    store, layer, positions, add, arcs, packets, markers,
    step(to = time) { time = to; layer.update(0.016, to); },
    links: () => arcs.geometry.drawRange.count / (32 * 6),
    alive() {
      const a = arcs.geometry.attributes.aAlpha.array;
      let n = 0;
      for (let slot = 0; slot < F.MAX_LINKS; slot++) if (a[slot * POINTS * 2] > 0) n++;
      return n;
    },
    finite() {
      for (const attr of Object.values(arcs.geometry.attributes)) assert.ok(attr.array.every(Number.isFinite));
      for (const mesh of [packets, markers]) {
        assert.ok(mesh.instanceMatrix.array.subarray(0, mesh.count * 16).every(Number.isFinite));
      }
    },
  };
}

test('counts and widths follow log bytes, null and zero give nothing', () => {
  assert.equal(F.packetCount(0), 0);
  assert.equal(F.packetCount(null), 0);
  assert.equal(F.packetCount(NaN), 0);
  assert.equal(F.packetCount(1e12), 8);
  assert.ok(F.packetCount(100) < F.packetCount(1e5));
  assert.ok(F.linkWidth(10, 'unscored') < F.linkWidth(1e6, 'unscored'));
  assert.ok(F.linkWidth(1000, 'attack') > 1.8 * F.linkWidth(1000, 'unscored'));
  assert.ok(Number.isFinite(F.linkWidth(null, 'benign')));
});

test('flows group by source, destination and tone', () => {
  const flows = [flow('10.0.0.1', '8.8.8.8'), flow('10.0.0.1', '8.8.8.8', { orig_bytes: null }),
    flow('8.8.8.8', '10.0.0.1'), flow('10.0.0.1', '8.8.8.8', { verdict: ALERT })];
  const all = new Map(flows.map((f) => [f.id, f]));
  const links = F.groupLinks(all, flows, new Map(), new Map(), 0);
  assert.equal(links.size, 3);
  const link = links.get('10.0.0.1|8.8.8.8|unscored');
  assert.equal(link.ids.size, 2);
  assert.equal(link.orig, 500);
  assert.equal(link.resp, 8000);
  assert.equal(link.newest, flows[1].id);
});

test('attack links sort first, then newest, up to the limit', () => {
  const links = new Map([['a', { tone: 'unscored', last: 9, ts: 0 }], ['b', { tone: 'attack', last: 1, ts: 0 }],
    ['c', { tone: 'unscored', last: 5, ts: 0 }]]);
  assert.deepEqual(F.prioritise(links, 2).map((l) => l.last), [1, 9]);
});

test('arcs through the sensor only when one end is internal', () => {
  const r = rig();
  const through = () => {
    const p = r.arcs.geometry.attributes.position.array;
    for (let v = 0; v < r.links() * POINTS * 2; v += 2) {
      if (Math.hypot(p[v * 3] - SENSOR.x, p[v * 3 + 1] - SENSOR.y, p[v * 3 + 2] - SENSOR.z) < 1e-4) return true;
    }
    return false;
  };
  r.add(flow('10.0.0.1', '10.0.0.2'), flow('1.1.1.1', '2.2.2.2'));
  r.step();
  assert.equal(r.links(), 2);
  assert.equal(through(), false);
  r.add(flow('9.9.9.9', '10.0.0.1'));
  r.step(1);
  assert.equal(through(), true);
});

test('a new verdict changes the tone at once, with no duplicate', () => {
  const r = rig();
  const f = flow('9.9.9.9', '10.0.0.1');
  r.add(f);
  r.step();
  assert.equal(r.markers.count, 0);
  const before = r.arcs.geometry.attributes.aColor.array.slice(0, 3);
  r.add({ ...f, verdict: ALERT });
  r.step(1);
  assert.equal(r.links(), 1);
  assert.equal(r.alive(), 1);
  assert.equal(r.markers.count, 1);
  assert.notDeepEqual(r.arcs.geometry.attributes.aColor.array.slice(0, 3), before);
});

test('links fade on the injected clock, attack links more slowly', () => {
  const r = rig();
  r.add(flow('10.0.0.1', '8.8.8.8'), flow('9.9.9.9', '10.0.0.2', { verdict: ALERT }));
  r.step(0);
  assert.equal(r.alive(), 2);
  r.step(19);
  assert.equal(r.alive(), 2);
  r.step(21);
  r.step(21.1);
  assert.equal(r.alive(), 1);
  assert.equal(r.markers.count, 1);
  r.step(61);
  r.step(61.1);
  assert.equal(r.alive(), 0);
  assert.equal(r.packets.count, 0);
  assert.equal(r.markers.count, 0);
});

test('a link whose flows were evicted from the store still fades', () => {
  const r = rig();
  r.add(flow('10.0.0.1', '8.8.8.8'));
  r.step(0);
  r.store.state.flows.clear();
  r.add();
  r.step(5);
  assert.equal(r.alive(), 1);
  r.store.setFilter({ proto: 'udp' });
  r.step(6);
  assert.equal(r.alive(), 0);
});

test('the filter removes links at once and the selection dims the rest', () => {
  const r = rig();
  const a = flow('10.0.0.1', '8.8.8.8'), b = flow('10.0.0.2', '1.1.1.1', { proto: 'udp' });
  r.add(a, b);
  r.step();
  const alpha = () => [0, 1].map((slot) => r.arcs.geometry.attributes.aAlpha.array[slot * POINTS * 2]);
  const [bright] = alpha();
  for (const selection of [['host', '10.0.0.1'], ['flow', a.id]]) {
    r.store.select(...selection);
    r.step();
    const values = alpha().sort((x, y) => x - y);
    assert.ok(values[1] === bright && values[0] < bright / 4, `${values}`);
    r.store.select(null);
    r.step();
  }
  r.store.setFilter({ proto: 'udp' });
  r.step();
  assert.equal(r.alive(), 1);
  r.store.setFilter({ proto: 'all' });
  r.step();
  assert.equal(r.alive(), 2);
});

test('missing hosts, zero and null bytes never give NaN', () => {
  const r = rig();
  r.add(flow('10.0.0.1', 'ghost'), flow('10.0.0.2', '8.8.8.8', { orig_bytes: 0, resp_bytes: null }),
    flow('10.0.0.3', '10.0.0.3', { orig_bytes: null, resp_bytes: null }),
    flow('10.0.0.4', '8.8.8.8', { sensor: 'gone', verdict: ALERT }));
  r.step(3);
  assert.equal(r.alive(), 3);
  r.finite();
  r.positions.set('ghost', { x: 2, y: 0, z: 2 });
  r.add();
  r.step(4);
  assert.equal(r.alive(), 4);
  r.finite();
});

test('both directions get packets, and they move from source to destination', () => {
  const r = rig();
  r.add(flow('10.0.0.1', '10.0.0.2', { resp_bytes: 0 }));
  r.step(0);
  const one = r.packets.count;
  const first = r.packets.instanceMatrix.array.slice(12, 15);
  r.step(0.05);
  const from = r.positions.get('10.0.0.1'), to = r.positions.get('10.0.0.2');
  const moved = r.packets.instanceMatrix.array;
  assert.ok((moved[12] - first[0]) * (to.x - from.x) + (moved[14] - first[2]) * (to.z - from.z) > 0);
  r.add(flow('10.0.0.1', '10.0.0.2'));
  r.step(1);
  assert.ok(r.packets.count > one);
});

test('with reduced motion packets stand still and arcs taper', () => {
  const r = rig({ reducedMotion: true });
  r.add(flow('10.0.0.1', '8.8.8.8'));
  r.step(0);
  const first = r.packets.instanceMatrix.array.slice(0, 16);
  r.step(5);
  assert.deepEqual(r.packets.instanceMatrix.array.slice(0, 16), first);
  const width = r.arcs.geometry.attributes.aWidth.array;
  assert.ok(width[0] > 3 * width[POINTS * 2 - 1]);
});

test('over the limit: 600 links and 6000 packets, attacks kept', () => {
  const r = rig();
  const flows = [flow('9.9.9.9', '10.0.0.1', { verdict: ALERT })];
  r.add(...flows);
  r.step(0);
  const many = [];
  for (let i = 0; i < 900; i++) {
    many.push(flow(`10.1.${i >> 8}.${i & 255}`, '8.8.8.8', { orig_bytes: 1e9, resp_bytes: 1e9 }));
  }
  r.add(...many);
  r.step(1);
  assert.equal(r.links(), F.MAX_LINKS);
  assert.equal(r.alive(), F.MAX_LINKS);
  assert.ok(r.packets.count < F.MAX_PACKETS / 2, 'crowded unscored links are thinned');
  assert.equal(r.markers.count, 1);
  r.finite();
});

test('attack packets are never thinned, only capped', () => {
  const r = rig();
  r.add(...Array.from({ length: 900 }, (_, i) =>
    flow(`10.1.${i >> 8}.${i & 255}`, '8.8.8.8', { orig_bytes: 1e9, resp_bytes: 1e9, verdict: ALERT })));
  r.step(1);
  assert.equal(r.packets.count, F.MAX_PACKETS);
  r.finite();
});

test('pick returns the newest flow of the link under the ray', () => {
  const r = rig();
  r.add(flow('10.0.0.1', '10.0.0.2'));
  const newest = flow('10.0.0.1', '10.0.0.2');
  r.add(newest);
  r.step();
  const p = r.arcs.geometry.attributes.position.array;
  const v = 16 * 2 * 3;
  const origin = new Vector3(p[v], p[v + 1] + 5, p[v + 2]);
  const hit = r.layer.pick(new Raycaster(origin, new Vector3(0, -1, 0)));
  assert.equal(hit.kind, 'flow');
  assert.equal(hit.id, newest.id);
  assert.ok(Math.abs(hit.distance - 5) < 0.5);
  assert.equal(r.layer.pick(new Raycaster(new Vector3(100, 100, 100), new Vector3(0, 1, 0))), null);
});

test('dispose frees geometry and materials and stops listening', () => {
  const r = rig();
  let freed = 0;
  r.arcs.geometry.addEventListener('dispose', () => freed++);
  for (const mesh of [r.arcs, r.packets, r.markers]) mesh.material.addEventListener('dispose', () => freed++);
  for (const mesh of [r.packets, r.markers]) mesh.geometry.addEventListener('dispose', () => freed++);
  r.layer.dispose();
  assert.equal(freed, 6);
  assert.equal(r.layer.object3d.children.length, 0);
  r.add(flow('10.0.0.1', '10.0.0.2'));
  assert.equal(r.layer.pick(new Raycaster()), null);
});

test('a live backlog is drawn by its real age, not as current traffic', () => {
  const wall = 10_000;
  const old = flow('10.0.0.1', '8.8.8.8', { ts: wall - 3600, duration: 5 });
  const fresh = flow('10.0.0.2', '8.8.8.8', { ts: wall - 10, duration: 9 });
  const all = new Map([old, fresh].map((f) => [f.id, f]));
  const links = F.groupLinks(all, [old, fresh], new Map(), new Map(), 0, (f) => F.liveAge(f, wall));
  assert.deepEqual([...links.values()].map((l) => l.src), ['10.0.0.2']);
  assert.equal(F.liveAge({ ts: wall + 3, duration: null }, wall), 0);
});

test('links quieten as they pile up, but never vanish', () => {
  assert.equal(F.calm(0), 1);
  assert.equal(F.calm(40), 1);
  assert.ok(F.calm(160) === 0.5 && F.calm(600) === 0.35);
});

test('after a reset nothing is left, and a repeated flow id is new again', () => {
  const r = rig();
  const f = flow('10.0.0.1', '8.8.8.8'), bad = flow('9.9.9.9', '10.0.0.2', { verdict: ALERT });
  r.add(f, bad);
  r.step(0);
  r.step(19);
  r.store.state.flows.clear();
  r.store.apply('flows', { flows: [] });
  r.step(19.5);
  assert.equal(r.alive(), 2, 'retained while fading');
  // the store's own event, as after a restarted replay
  r.store.apply('snapshot', { epoch: 'a', mode: 'demo' });
  r.store.apply('snapshot', { epoch: 'b', mode: 'demo' });
  assert.equal(r.alive(), 0, 'dropped at once, before any frame');
  assert.equal(r.links(), 0);
  assert.equal(r.packets.count + r.markers.count, 0);
  r.add(f);
  r.step(100);
  assert.equal(r.alive(), 1, 'the same id counts from now');
  r.step(119);
  assert.equal(r.alive(), 1);
});

test('hundreds of resets neither grow nor run out of slots', () => {
  const r = rig();
  const many = Array.from({ length: 700 }, (_, i) => flow(`10.1.${i >> 8}.${i & 255}`, '8.8.8.8'));
  const buffers = Object.values(r.arcs.geometry.attributes);
  for (let i = 0; i < 300; i++) {
    r.store.apply('snapshot', { epoch: `e${i}`, mode: 'demo' });
    r.add(...many);
    r.step(i);
    assert.equal(r.links(), F.MAX_LINKS);
  }
  assert.ok(buffers.every((b) => b.updateRanges.length <= F.MAX_LINKS), 'no pile of pending uploads');
});

test('batches regroup at most every REGROUP seconds; filter and snapshot do not wait', () => {
  const r = rig();
  r.add(flow('10.0.0.1', '8.8.8.8'));
  r.step(0);
  r.add(flow('10.0.0.2', '8.8.8.8', { proto: 'udp' }));
  r.step(F.REGROUP / 2);
  assert.equal(r.links(), 1);
  r.step(F.REGROUP);
  assert.equal(r.links(), 2);
  r.store.setFilter({ proto: 'udp' });
  r.step(F.REGROUP);
  assert.equal(r.alive(), 1);
});

test('unscored is dashed, benign and attack are solid, attack is the widest and brightest', () => {
  const r = rig();
  r.add(flow('10.0.0.1', '1.1.1.1'), flow('10.0.0.2', '2.2.2.2', { verdict: { status: 'labelled', klass: 'benign' } }),
    flow('3.3.3.3', '10.0.0.3', { verdict: ALERT }));
  r.step(0);
  const { aDash, aAlpha, aMinPx } = r.arcs.geometry.attributes;
  const tones = [0, 1, 2].map((slot) => {
    const v = slot * POINTS * 2;
    return { dash: aDash.array[v] > 0, alpha: aAlpha.array[v], px: aMinPx.array[v] };
  });
  const attack = tones.find((t) => t.alpha > 0.8);
  const unscored = tones.find((t) => t.dash);
  const benign = tones.find((t) => t !== attack && t !== unscored);
  assert.equal(tones.filter((t) => t.dash).length, 1);
  assert.ok(benign.alpha < unscored.alpha && unscored.alpha < attack.alpha);
  assert.ok(benign.px < unscored.px && unscored.px < attack.px);
});

test('a flood gets one large marker over its target and streams even with no bytes', () => {
  const r = rig();
  const attackers = Array.from({ length: 60 }, (_, i) =>
    flow(`198.51.100.${i}`, '10.0.0.1', { verdict: ALERT, orig_bytes: null, resp_bytes: null }));
  r.add(...attackers);
  r.step(0);
  assert.equal(r.markers.count, 1);
  assert.ok(r.packets.count >= 180);
  const m = r.markers.instanceMatrix.array, target = r.positions.get('10.0.0.1');
  assert.ok(Math.abs(m[12] - target.x) < 1e-6 && Math.abs(m[14] - target.z) < 1e-6 && m[13] > target.y + 1);
  assert.ok(m[0] > 0.8);
  r.finite();
});

test('sizes follow the width of the layout', () => {
  assert.equal(F.sceneScale(undefined), 1);
  assert.equal(F.sceneScale(10), 1);
  assert.equal(F.sceneScale(70), 2);
  assert.equal(F.sceneScale(1e6), 3);
});

test('flows with no verdict, unknown hosts or an unknown sensor do not throw', () => {
  const r = rig();
  r.add(flow('10.0.0.1', '8.8.8.8', { verdict: undefined, sensor: undefined }));
  r.store.apply('flows', { flows: [flow('10.9.9.9', '10.8.8.8', { sensor: 'nope' })] });
  r.store.select('sensor', 'nope');
  r.step(1);
  r.store.setFilter({ text: 'x' });
  r.step(2);
  r.finite();
});
