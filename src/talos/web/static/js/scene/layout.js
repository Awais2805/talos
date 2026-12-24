// Pure geometry: no three, no DOM. One round plate per sensor, internal hosts in
// rings on it, everything else on an arc behind (negative z). Up to three plates
// stand in one row along x; more make two rows, filled column by column (back,
// then front) with the front row staggered into the gaps of the back one, so a
// new plate never reorders the others.
//
// A host owns a slot (ring or arc row, index) for as long as it exists, so
// others arriving never move it. The only moves come from the plates changing
// shape: a new plate is appended on the right (the fourth also folds the row in
// two), and each plate reserves room in coarse tiers, so neighbours of a growing
// plate and the arc shift only when a tier is crossed. The first plate never
// moves. reset() forgets everything.
//
// When roles are known as a plate gets its first host, and they name both victims
// and benign users on its networks, the plate is split: victims fill the back (facing the arc),
// everyone else the front. The split is then fixed for that plate.

const RING_STEP = 4.5, SPACING = 4.2, EDGE = 3, MIN_RADIUS = 8;
const TIERS = [17, 22, 30, 39, 53], GAP = 8;
// Two rows: most plates in one row, and the ground between columns and between rows. It is
// wider than GAP because captions keep their size on screen: a front sensor's needs the room.
const ROW_PLATES = 3, COLUMN_GAP = 28, ROW_GAP = 24;
// The arc is a shallow bow of rows behind every plate. Row capacity never depends
// on the width, so a wider picture stretches the rows without reshuffling them.
const ARC_HALF = 24, ARC_WIDEN = 4, ARC_CLEAR = 18, ARC_BOW = 5, ARC_STEP = 4.5;
const HOST_Y = 0.8;

const ringSlots = (ring) => Math.floor((2 * Math.PI * ring * RING_STEP) / SPACING);
const arcSlots = (row) => 14 + 2 * row;
// Alternate rings are turned half a slot so hosts do not line up in spokes.
const ringAngle = (ring, index) => (2 * Math.PI * (index + (ring % 2) / 2)) / ringSlots(ring);

const v4 = (text) => {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
  return m && ((m[1] << 24) | (m[2] << 16) | (m[3] << 8) | m[4]) >>> 0;
};
/** Whether an address may be on a sensor's networks; true where this cannot tell (none given, or IPv6). */
function mayHold(networks, ip) {
  if (!networks?.length) return true;
  const address = v4(ip);
  return networks.some((network) => {
    const [base, bits] = String(network).split('/');
    const from = v4(base);
    if (from === null || address === null) return from === address;
    const size = 2 ** (32 - Number(bits ?? 32));
    return Math.floor(from / size) === Math.floor(address / size);
  });
}

/**
 * Share of a plate kept for victims, or 0 when it has nothing to separate. Only the roles of its own
 * hosts count: a server plate beside a plate of users would otherwise crowd into its back half.
 */
function victimShare(roles, sensor) {
  let victims = 0, benign = 0;
  for (const ip of roles?.keys?.() ?? []) {
    if (!mayHold(sensor?.networks, ip)) continue;
    const role = roles.get(ip, sensor?.id);
    if (role === 'victim') victims++;
    else if (role === 'benign user') benign++;
  }
  return victims && benign ? Math.min(0.6, Math.max(0.25, victims / (victims + benign))) : 0;
}

/** FNV-1a: spreads slots by id, identically in every browser. */
function hash(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193);
  return h >>> 0;
}

/** First ring (or row) with room; within it the hashed index, then the next free one. */
function claim(used, first, capacity, id, fits = () => true) {
  for (let ring = first; ; ring++) {
    const n = capacity(ring);
    const start = hash(id) % n;
    for (let i = 0; i < n; i++) {
      const index = (start + i) % n;
      if (!used.has(`${ring}:${index}`) && fits(ring, index)) {
        used.add(`${ring}:${index}`);
        return { ring, index };
      }
    }
  }
}

const byId = (a, b) => (a === null ? 1 : b === null ? -1 : a < b ? -1 : a > b ? 1 : 0);
const values = (items) => [...(items?.values?.() ?? items ?? [])];

/** Height of a sensor's name label above its plate; the camera leaves room for it. */
export const captionHeight = (radius) => Math.min(radius * 0.65, 4 + radius * 0.22);

export function createLayout() {
  const zones = new Map();  // sensor id | null -> {used, rings, radius, reserve, x}, in plate order
  const slots = new Map();  // ip -> {zone, ring, index}; zone === undefined means external
  const outside = new Set();
  let arc = { x: 0, half: ARC_HALF, depth: TIERS[0] };

  function release(ip) {
    const slot = slots.get(ip);
    const used = slot.zone === undefined ? outside : zones.get(slot.zone)?.used;
    used?.delete(`${slot.ring}:${slot.index}`);
    slots.delete(ip);
  }

  function arrange() {
    const list = [...zones.values()];
    const rows = list.length > ROW_PLATES ? 2 : 1;
    const reserve = (row) => Math.max(0, ...list.filter((_, i) => i % rows === row).map((z) => z.reserve));
    const depth = Math.max(TIERS[0], reserve(0));
    const front = rows > 1 ? depth + ROW_GAP + reserve(1) : 0;
    const gap = rows > 1 ? COLUMN_GAP : GAP;
    // half a column: the front row's sensors look out between the back row's plates
    const shift = rows > 1 ? Math.max(list[0].reserve, list[1].reserve) + gap / 2 : 0;
    let left = 0, right = 0, x = 0, before = null;
    for (let i = 0; i < list.length; i += rows) {
      const column = list.slice(i, i + rows);
      const width = Math.max(...column.map((z) => z.reserve));
      if (before === null) left = -width;
      else x += before + gap + width;
      before = width;
      column.forEach((zone, row) => {
        zone.x = x + row * shift;
        zone.z = row * front;
        right = Math.max(right, zone.x + zone.reserve);
      });
    }
    left ||= -TIERS[0];
    right = Math.max(right, left + 2 * TIERS[0]);
    arc = { x: (left + right) / 2, half: Math.max(ARC_HALF, (right - left) / 2 + 2), depth };
  }

  function update(sensors, hosts, roles) {
    // an address that is not a string cannot be drawn, and must not end the update
    const hostList = values(hosts).filter((h) => typeof h?.ip === 'string').sort((a, b) => byId(a.ip, b.ip));
    const zoneOf = (h) => (h.internal ? h.sensor ?? null : undefined);
    const sensorOf = new Map(values(sensors).map((s) => [s.id, s]));
    const wanted = new Set(sensorOf.keys());
    const present = new Map();
    for (const h of hostList) {
      present.set(h.ip, zoneOf(h));
      if (h.internal) wanted.add(zoneOf(h));
    }
    for (const [ip, slot] of slots) {
      if (!present.has(ip) || present.get(ip) !== slot.zone) release(ip);
    }
    for (const id of zones.keys()) if (!wanted.has(id)) zones.delete(id);
    for (const id of [...wanted].sort(byId)) {
      if (!zones.has(id)) zones.set(id, { used: new Set(), split: 0, rings: 0, radius: MIN_RADIUS, reserve: TIERS[0], x: 0, z: 0 });
    }
    for (const [ip, id] of present) {
      if (slots.has(ip)) continue;
      if (id === undefined) {
        slots.set(ip, { zone: id, ...claim(outside, 0, arcSlots, ip) });
        continue;
      }
      const zone = zones.get(id);
      if (!zone.used.size) zone.split = id === null || sensorOf.has(id) ? victimShare(roles, sensorOf.get(id)) : 0;
      const back = -Math.cos(Math.PI * zone.split), victim = roles?.get?.(ip, id) === 'victim';
      const fits = zone.split
        ? (ring, index) => (Math.cos(ringAngle(ring, index)) <= back) === victim : undefined;
      const slot = claim(zone.used, 1, ringSlots, ip, fits);
      slots.set(ip, { zone: id, ...slot });
      // Plates never shrink: a shrinking plate would drag its neighbours.
      zone.rings = Math.max(zone.rings, slot.ring);
      zone.radius = Math.max(MIN_RADIUS, zone.rings * RING_STEP + EDGE);
      zone.reserve = Math.max(zone.reserve, TIERS.find((t) => t >= zone.radius) ?? zone.radius);
    }
    arrange();
  }

  function hostPosition(ip) {
    const slot = slots.get(ip);
    if (!slot) return null;
    if (slot.zone === undefined) {
      const stagger = slot.ring % 2 ? 0.75 : 0.25;
      const u = -1 + (2 * (slot.index + stagger)) / arcSlots(slot.ring);
      return {
        x: arc.x + u * (arc.half + slot.ring * ARC_WIDEN),
        // rows step up so the ones behind stay visible, then level off
        y: 1.6 + Math.min(slot.ring, 4) * 1.2 + (hash(`y${ip}`) % 1000) / 1000 * 0.8,
        z: -(arc.depth + ARC_CLEAR + slot.ring * ARC_STEP) + ARC_BOW * u * u,
      };
    }
    const angle = ringAngle(slot.ring, slot.index);
    const radius = slot.ring * RING_STEP;
    const plate = zones.get(slot.zone);
    return { x: plate.x + radius * Math.sin(angle), y: HOST_Y, z: plate.z + radius * Math.cos(angle) };
  }

  function zone(id) {
    const z = zones.get(id);
    return z ? { center: { x: z.x, y: 0, z: z.z }, radius: z.radius } : null;
  }

  /** Base of the sensor, on the plate edge facing the arc. */
  function sensorPosition(id) {
    const z = id === null ? null : zones.get(id);
    return z ? { x: z.x, y: 0, z: z.z - z.radius } : null;
  }

  /**
   * Box around plates and hosts, with its centre, bounding-sphere radius, sensor label points and
   * the outline to frame: plate rims and outside hosts, which leave less empty than the box does.
   */
  function bounds() {
    const min = { x: Infinity, y: 0, z: Infinity };
    const max = { x: -Infinity, y: 2, z: -Infinity };
    const take = (x, y, z, r = 0) => {
      min.x = Math.min(min.x, x - r); max.x = Math.max(max.x, x + r);
      min.z = Math.min(min.z, z - r); max.z = Math.max(max.z, z + r);
      max.y = Math.max(max.y, y);
    };
    const outline = [];
    for (const z of zones.values()) {
      take(z.x, 0, z.z, z.radius);
      for (let i = 0; i < 16; i++) {
        const a = (i / 16) * 2 * Math.PI, r = z.radius * 1.12;  // the sensor's rim is wider than the plate
        outline.push({ x: z.x + r * Math.sin(a), y: 0, z: z.z + r * Math.cos(a) });
      }
    }
    for (const [ip, slot] of slots) {
      if (slot.zone !== undefined) continue;
      const p = hostPosition(ip);
      take(p.x, p.y, p.z, 1);
      outline.push(p);
    }
    if (!Number.isFinite(min.x)) take(0, 0, 0, TIERS[0]);
    const center = { x: (min.x + max.x) / 2, y: 0, z: (min.z + max.z) / 2 };
    const radius = Math.hypot(max.x - min.x, max.y - min.y, max.z - min.z) / 2;
    const captions = [...zones].filter(([id]) => id !== null)
      .map(([id, z]) => ({ ...sensorPosition(id), y: captionHeight(z.radius) }));
    return { min, max, center, radius, captions, outline };
  }

  function reset() {
    zones.clear();
    slots.clear();
    outside.clear();
    arrange();
  }

  arrange();
  return { update, reset, hostPosition, sensorPosition, zone, bounds };
}
