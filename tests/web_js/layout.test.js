import test from 'node:test';
import assert from 'node:assert/strict';
import { createLayout } from '../../src/talos/web/static/js/scene/layout.js';

const sensors = new Map([['a', { id: 'a' }], ['b', { id: 'b' }]]);
const inside = (i, sensor) => ({ ip: `10.${sensor ?? 'x'}.${i >> 8}.${i & 255}`, internal: true, sensor });
const outside = (i) => ({ ip: `203.0.${i >> 8}.${i & 255}`, internal: false, sensor: null });
const asMap = (list) => new Map(list.map((h) => [h.ip, h]));
const positions = (layout, list) => list.map((h) => layout.hostPosition(h.ip));
const dist = (p, q) => Math.hypot(p.x - q.x, p.y - q.y, p.z - q.z);

function mixed(n) {
  return Array.from({ length: n }, (_, i) => (i % 4 === 3 ? outside(i) : inside(i, ['a', 'b', null][i % 3])));
}

function minGap(points) {
  let best = Infinity;
  for (let i = 0; i < points.length; i++) {
    for (let j = i + 1; j < points.length; j++) best = Math.min(best, dist(points[i], points[j]));
  }
  return best;
}

test('same hosts give the same positions whatever the iteration order', () => {
  const list = mixed(120);
  const one = createLayout();
  const two = createLayout();
  one.update(sensors, asMap(list));
  two.update([...sensors.values()].reverse(), asMap([...list].reverse()));
  assert.deepEqual(positions(one, list), positions(two, list));
});

test('400 hosts of any mix never overlap', () => {
  const mixes = {
    onePlate: Array.from({ length: 400 }, (_, i) => inside(i, 'a')),
    allOutside: Array.from({ length: 400 }, (_, i) => outside(i)),
    mixed: mixed(400),
  };
  for (const [name, list] of Object.entries(mixes)) {
    const layout = createLayout();
    layout.update(sensors, asMap(list));
    assert.ok(minGap(positions(layout, list)) >= 2, `${name}: ${minGap(positions(layout, list))}`);
  }
});

test('adding hosts within a width tier moves nobody', () => {
  const layout = createLayout();
  const list = [];
  const seen = new Map();
  for (let i = 0; i < 100; i++) {
    list.push(i % 3 === 2 ? outside(i) : inside(i, i % 3 ? 'b' : 'a'));
    layout.update(sensors, asMap(list));
    for (const h of list) {
      const p = layout.hostPosition(h.ip);
      if (seen.has(h.ip)) assert.deepEqual(p, seen.get(h.ip), `${h.ip} moved at host ${i}`);
      seen.set(h.ip, p);
    }
  }
});

test('crossing a tier keeps the first plate still and plates apart', () => {
  const layout = createLayout();
  const first = [inside(0, 'a'), inside(1, 'b')];
  layout.update(sensors, asMap(first));
  const before = positions(layout, first);
  const grown = [...first, ...Array.from({ length: 60 }, (_, i) => inside(i + 2, 'a'))];
  layout.update(sensors, asMap(grown));
  assert.deepEqual(layout.hostPosition(first[0].ip), before[0]);
  const [a, b] = [layout.zone('a'), layout.zone('b')];
  assert.ok(a.radius > 7);
  assert.ok(dist(a.center, b.center) > a.radius + b.radius);
});

test('a removed host frees its slot without moving the rest', () => {
  const layout = createLayout();
  const list = mixed(60);
  layout.update(sensors, asMap(list));
  const kept = list.slice(10);
  const before = positions(layout, kept);
  layout.update(sensors, asMap(kept));
  assert.equal(layout.hostPosition(list[0].ip), null);
  assert.deepEqual(positions(layout, kept), before);
});

test('unwatched hosts get their own plate with id null and no sensor', () => {
  const layout = createLayout();
  layout.update(sensors, asMap([inside(0, 'a')]));
  assert.equal(layout.zone(null), null);
  layout.update(sensors, asMap([inside(0, 'a'), inside(1, null)]));
  assert.ok(layout.zone(null).center.x > layout.zone('b').center.x);
  assert.equal(layout.sensorPosition(null), null);
});

test('sensors sit on the plate edge facing the arc, and the arc is behind', () => {
  const layout = createLayout();
  const list = mixed(400);
  layout.update(sensors, asMap(list));
  const zone = layout.zone('a');
  assert.deepEqual(layout.sensorPosition('a'), { x: zone.center.x, y: 0, z: -zone.radius });
  for (const h of list.filter((x) => !x.internal)) {
    const p = layout.hostPosition(h.ip);
    assert.ok(p.z < 0 && p.y > 0);
    for (const id of ['a', 'b', null]) {
      const z = layout.zone(id);
      assert.ok(Math.hypot(p.x - z.center.x, p.z - z.center.z) > z.radius + 2);
    }
  }
});

test('bounds contain every host and plate, and exist when empty', () => {
  const layout = createLayout();
  assert.ok(layout.bounds().radius > 0);
  const list = mixed(200);
  layout.update(sensors, asMap(list));
  const { min, max } = layout.bounds();
  for (const p of positions(layout, list)) {
    for (const axis of ['x', 'y', 'z']) assert.ok(p[axis] >= min[axis] && p[axis] <= max[axis]);
  }
  for (const id of ['a', 'b', null]) {
    const z = layout.zone(id);
    assert.ok(z.center.x - z.radius >= min.x && z.center.x + z.radius <= max.x);
  }
});

test('bounds carry one label point per sensor, none for the unwatched plate', () => {
  const layout = createLayout();
  layout.update(sensors, asMap(mixed(60)));
  const { captions } = layout.bounds();
  assert.equal(captions.length, sensors.size);
  assert.ok(captions.every((c) => c.y > 0));
});

test('IPv6 addresses are placed like any other', () => {
  const layout = createLayout();
  const list = [
    { ip: 'fd00::1', internal: true, sensor: 'a' },
    { ip: 'fd00::2', internal: true, sensor: 'a' },
    { ip: '2001:db8::dead:beef', internal: false, sensor: null },
  ];
  layout.update(sensors, asMap(list));
  assert.ok(minGap(positions(layout, list)) >= 2);
});

test('a host moves to the right plate when a sensor\'s networks become known', () => {
  const layout = createLayout();
  const early = [inside(0, null), outside(1)];
  layout.update(sensors, asMap(early));
  assert.ok(layout.zone(null));
  const claimed = [{ ...early[0], sensor: 'b' }, { ...early[1], internal: true, sensor: 'b' }];
  layout.update(sensors, asMap(claimed));
  assert.equal(layout.zone(null), null);
  const zone = layout.zone('b');
  for (const p of positions(layout, claimed)) {
    assert.ok(Math.hypot(p.x - zone.center.x, p.z - zone.center.z) <= zone.radius);
  }
});

// A setup: one plate of `victims` victims and `benign` benign users, plus attackers outside.
function cast(victims, benign, attackers = 0) {
  const roles = new Map();
  const list = Array.from({ length: victims + benign }, (_, i) => {
    const h = inside(i, 'a');
    roles.set(h.ip, i % 3 === 0 && i / 3 < victims ? 'victim' : 'benign user');
    return h;
  });
  for (let i = 0; i < attackers; i++) {
    list.push(outside(i));
    roles.set(outside(i).ip, 'attacker');
  }
  return { list, roles };
}

test('hosts of a 30-host plate, the plates and the outside arc stand well apart', () => {
  const layout = createLayout();
  const plate = Array.from({ length: 30 }, (_, i) => inside(i, 'a'));
  const far = Array.from({ length: 40 }, (_, i) => outside(i));
  layout.update(sensors, asMap([...plate, ...far]));
  assert.ok(minGap(positions(layout, plate)) >= 3.8, `${minGap(positions(layout, plate))}`);
  assert.ok(minGap(positions(layout, far)) >= 3);
  const [a, b] = [layout.zone('a'), layout.zone('b')];
  assert.ok(b.center.x - b.radius - (a.center.x + a.radius) >= 8);
  const back = Math.min(a.center.z - a.radius, b.center.z - b.radius);
  for (const p of positions(layout, far)) assert.ok(p.z <= back - 10, `${p.z} vs plate edge ${back}`);
});

test('victims take the back of the plate and benign users the front', () => {
  const layout = createLayout();
  const { list, roles } = cast(8, 25, 4);
  layout.update(sensors, asMap(list), roles);
  for (const h of list.filter((x) => x.internal)) {
    const back = layout.hostPosition(h.ip).z < 0;
    if (roles.get(h.ip) === 'victim') assert.ok(back, `victim ${h.ip} in front`);
  }
  const depth = (role) => {
    const zs = list.filter((h) => h.internal && roles.get(h.ip) === role).map((h) => layout.hostPosition(h.ip).z);
    return zs.reduce((a, b) => a + b, 0) / zs.length;
  };
  assert.ok(depth('benign user') - depth('victim') > 5);
});

test('with roles known, nobody moves as the others arrive', () => {
  const layout = createLayout();
  const { list, roles } = cast(6, 20, 5);
  const seen = new Map();
  for (let n = 1; n <= list.length; n++) {
    const so = list.slice(0, n);
    layout.update(sensors, asMap(so), roles);
    // a caller that passes no roles must not disturb anything either
    layout.update(sensors, asMap(so));
    for (const h of so) {
      const p = layout.hostPosition(h.ip);
      if (seen.has(h.ip)) assert.deepEqual(p, seen.get(h.ip), `${h.ip} moved at host ${n}`);
      seen.set(h.ip, p);
    }
  }
});

test('roles arriving late move nobody already placed', () => {
  const layout = createLayout();
  const { list, roles } = cast(6, 20);
  layout.update(sensors, asMap(list.slice(0, 10)));
  const before = positions(layout, list.slice(0, 10));
  layout.update(sensors, asMap(list), roles);
  assert.deepEqual(positions(layout, list.slice(0, 10)), before);
});

test('400 hosts with roles fit without overlapping', () => {
  const layout = createLayout();
  const { list, roles } = cast(40, 300, 60);
  layout.update(sensors, asMap(list), roles);
  assert.ok(minGap(positions(layout, list)) >= 2.5);
  assert.ok(layout.zone('a').radius < 80);
});

test('reset forgets every slot and plate', () => {
  const layout = createLayout();
  layout.update(sensors, asMap(mixed(400)));
  layout.reset();
  assert.equal(layout.zone('a'), null);
  assert.equal(layout.hostPosition(mixed(1)[0].ip), null);
  const fresh = createLayout();
  const list = mixed(20);
  layout.update(sensors, asMap(list));
  fresh.update(sensors, asMap(list));
  assert.deepEqual(positions(layout, list), positions(fresh, list));
  assert.deepEqual(layout.bounds(), fresh.bounds());
});

test('odd values from the wire are placed or skipped, never thrown on', () => {
  const layout = createLayout();
  const hosts = [
    { ip: 'fe80::1%eth0', internal: true, sensor: 'a' }, { ip: '\u0000\u0000', internal: false },
    { ip: '', internal: true, sensor: 'nobody' }, { ip: null, internal: true }, { internal: false }, null,
  ];
  const roles = new Map([['fe80::1%eth0', 'overlord'], ['\u0000\u0000', 'victim']]);
  layout.update(sensors, hosts, roles);
  for (const h of hosts.slice(0, 3)) assert.ok(Number.isFinite(layout.hostPosition(h.ip).x));
  assert.ok(Number.isFinite(layout.bounds().radius));
});

// n sensors with `per` hosts each, and some hosts outside.
function site(n, per = 12, out = 20) {
  const ids = Array.from({ length: n }, (_, i) => `s${i}`);
  const hosts = ids.flatMap((id) => Array.from({ length: per }, (_, i) => inside(i, id)));
  return { ids, sensors: ids.map((id) => ({ id })), hosts: [...hosts, ...Array.from({ length: out }, (_, i) => outside(i))] };
}

test('1 to 8 plates stand apart in at most two rows, in front of the outside arc', () => {
  for (let n = 1; n <= 8; n++) {
    for (const per of [3, 30, 70]) {
      const { ids, sensors: list, hosts } = site(n, per);
      const layout = createLayout();
      layout.update(list, asMap(hosts));
      const zones = ids.map((id) => layout.zone(id));
      assert.equal(new Set(zones.map((z) => z.center.z)).size, n > 3 ? 2 : 1, `rows for ${n}`);
      for (let i = 0; i < n; i++) {
        const { center, radius } = zones[i];
        for (let j = i + 1; j < n; j++) {
          const gap = dist(center, zones[j].center) - radius - zones[j].radius;
          assert.ok(gap >= 7.9, `plates ${i} and ${j} of ${n}: gap ${gap}`);
        }
        assert.deepEqual(layout.sensorPosition(ids[i]), { x: center.x, y: 0, z: center.z - radius });
      }
      const back = Math.min(...zones.map((z) => z.center.z - z.radius));
      for (const h of hosts.filter((x) => !x.internal)) assert.ok(layout.hostPosition(h.ip).z <= back - 10);
      const { min, max } = layout.bounds();
      // never a long strip: from four plates the picture is at most about twice as wide as deep
      if (n > 3) assert.ok((max.x - min.x) / (max.z - min.z) < 2.5, `${n} plates of ${per}: ${(max.x - min.x) / (max.z - min.z)}`);
    }
  }
});

test('a front-row sensor looks out between the plates behind it', () => {
  const { sensors: list, hosts } = site(6, 30);
  const layout = createLayout();
  layout.update(list, asMap(hosts));
  const zones = list.map((s) => layout.zone(s.id));
  const near = Math.max(...zones.map((z) => z.center.z));
  const behind = zones.filter((z) => z.center.z < near);
  for (const front of zones.filter((z) => z.center.z === near)) {
    for (const b of behind) assert.ok(Math.abs(front.center.x - b.center.x) > b.radius / 2);
  }
});

test('beyond four plates a new one moves none of the hosts already placed', () => {
  const layout = createLayout();
  let placed = [];
  for (let n = 4; n <= 8; n++) {
    const { sensors: list, hosts } = site(n, 20, 0);
    const before = positions(layout, placed);
    layout.update(list, asMap(hosts));
    assert.deepEqual(positions(layout, placed), before, `plate ${n}`);
    placed = hosts;
  }
});

test('a plate splits only over its own hosts, so servers beside a plate of users spread over the whole plate', () => {
  const layout = createLayout();
  const sensors = [{ id: 'a', networks: ['10.1.0.0/24'] }, { id: 'b', networks: ['10.2.0.0/24'] }];
  const list = [], roles = new Map();
  for (let i = 1; i <= 30; i++) {
    list.push({ ip: `10.1.0.${i}`, internal: true, sensor: 'a' }, { ip: `10.2.0.${i}`, internal: true, sensor: 'b' });
    roles.set(`10.1.0.${i}`, 'benign user').set(`10.2.0.${i}`, 'victim');
  }
  layout.update(sensors, new Map(list.map((h) => [h.ip, h])), roles);
  const { center } = layout.zone('b');
  const front = list.filter((h) => h.sensor === 'b' && layout.hostPosition(h.ip).z > center.z).length;
  assert.ok(front >= 10, `only ${front} of 30 servers in the front half`);
});

test('a role counts on a plate only as its own sensor sees it', () => {
  const layout = createLayout();
  const list = Array.from({ length: 12 }, (_, i) => ({ ip: `10.3.0.${i + 1}`, internal: true, sensor: 'b' }));
  const roleOf = (ip, sensor) => (sensor !== 'b' ? 'benign user' : Number(ip.split('.')[3]) % 3 ? 'benign user' : 'victim');
  const roles = { keys: () => list.map((h) => h.ip), get: roleOf };
  layout.update([{ id: 'b', networks: [] }], new Map(list.map((h) => [h.ip, h])), roles);
  const { center } = layout.zone('b');
  for (const h of list) {
    if (roleOf(h.ip, 'b') === 'victim') assert.ok(layout.hostPosition(h.ip).z < center.z, `${h.ip} is not at the back`);
  }
});
