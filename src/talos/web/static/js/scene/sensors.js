// Where the NIDS is operating: one plate per watched network, its sensor, and what state it is in.
import { captionHeight } from './layout.js';
import {
  BoxGeometry, BufferAttribute, BufferGeometry, Color, CylinderGeometry, DoubleSide, EdgesGeometry, Group,
  LineBasicMaterial, LineSegments, Mesh, MeshBasicMaterial, OctahedronGeometry, Sphere, Vector2, Vector3,
} from 'three';
import { PALETTE } from './palette.js';
import { createLabel, stack } from './labels.js';

export const SWEEP_PERIOD = 8; // seconds per turn, fixed: it is not a measurement
const PULSE_PERIOD = 1.2;
const UNWATCHED = Symbol('unwatched');
/** A plate narrower than this on screen (CSS px) gets one-line captions, until it is wider than the second. */
export const SMALL_PLATE = 160, ROOMY_PLATE = 180;
// Below this, as on a phone, captions would hide the scene: a sensor that is up goes without (the Sensors
// list names it). Any other state is always spelled out.
export const TINY_PLATE = 60;
const KIND_WORD = { demo: 'SIMULATED', replay: 'REPLAY' };
// cut in the middle: names share their beginnings, and "users" or "victims" sits at the end
const clip = (s, n = 28) => (s.length > n ? `${s.slice(0, Math.floor(n / 3)).trimEnd()}…${s.slice(Math.floor(n / 3) + 1 - n).trimStart()}` : s);
// what the SIMULATED or REPLAY tag beside the name already says
const TAGGED = { demo: /^simulated\s+/i, replay: /^replay:\s*/i };

export function formatAge(seconds) {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h`;
  return `${Math.floor(s / 86400)} d`;
}

export function formatNetworks(networks) {
  if (!networks?.length) return 'no network declared';
  return networks.length === 1 ? networks[0] : `${networks[0]} +${networks.length - 1}`;
}

export function formatRate(rate) {
  if (rate == null) return 'flow rate not measured';
  if (rate <= 0) return 'idle';
  if (rate < 0.1) return 'under 0.1 flows/s';
  return `${rate < 10 ? Number(rate.toFixed(1)) : Math.round(rate)} flows/s`;
}

/**
 * Everything the scene shows about a sensor, decided in one place.
 * lostAt: when the page last heard from the server, if the link is down. An "up" from then is stale now.
 */
export function describeSensor(sensor, now, lostAt = null) {
  let state = sensor.state === 'up' || sensor.state === 'stale' ? sensor.state : 'down';
  const cut = state === 'up' && lostAt != null;
  if (cut) state = 'stale';
  const seen = cut ? lostAt : sensor.last_seen;
  let word = state.toUpperCase();
  if (state === 'stale' && seen != null) word += ` ${formatAge(now - seen)}`;
  // A replay that ran to its end is "down", but what is on its plate was still seen by it.
  const ended = state === 'down' && sensor.kind === 'replay';
  const replay = sensor.kind === 'replay'; // nobody watches a recording: the plate shows what it holds
  const watch = ended ? 'REPLAY STOPPED'
    : { up: replay ? 'REPLAYED' : 'WATCHED', stale: 'WATCH UNCONFIRMED', down: 'NOT WATCHED · sensor down' }[state];
  const networks = replay && !sensor.networks?.length ? 'recorded traffic' : formatNetworks(sensor.networks);
  const detail = [KIND_WORD[sensor.kind]];
  if (state === 'up') detail.push(formatRate(sensor.flows_per_s));
  else detail.push(cut ? 'no data from server' : state === 'stale' ? 'no recent heartbeat' : ended ? 'playback stopped' : 'not capturing');
  const full = String(sensor.name || sensor.id || 'sensor');
  const name = clip(full.replace(TAGGED[sensor.kind] ?? '', '') || full);
  // the short form still says which traffic is simulated or replayed
  const kind = KIND_WORD[sensor.kind];
  const mark = { demo: 'SIM', replay: 'REPLAY' }[sensor.kind];
  // every name ends in "sensor", which says nothing here
  const brief = clip(full.replace(TAGGED[sensor.kind] ?? '', '').replace(/\s+sensor\b/i, '') || full, 20);
  return {
    state,
    tiny: [brief, word, mark].filter(Boolean).join(' · '),
    // the solid rim already says watched; anything else is spelled out
    tinyNetworks: state === 'up' ? networks
      : `${networks} · ${ended ? watch : state === 'down' ? 'NOT WATCHED' : 'UNCONFIRMED'}`,
    short: [name, kind ? `${kind} · ${word}` : word],
    title: [name, sensor.interface && clip(String(sensor.interface), 16), word].filter(Boolean).join(' · '),
    detail: detail.filter(Boolean).join(' · '),
    networks,
    watch,
    shortWatch: ended ? watch : { up: watch, stale: 'UNCONFIRMED', down: 'NOT WATCHED' }[state],
    receiving: state === 'up' && sensor.flows_per_s > 0,
    ring: { up: 'solid', stale: 'dashed', down: 'outline' }[state],
    sweep: state === 'up',
  };
}

export function diffKeys(have, want) {
  const wanted = new Set(want);
  const had = new Set(have);
  return { added: [...wanted].filter((k) => !had.has(k)), removed: [...had].filter((k) => !wanted.has(k)) };
}

// ---- geometry ----

/** Collects position + RGBA vertices; one geometry per draw call. */
function painter() {
  const pos = [], col = [];
  const c = new Color();
  const put = (p, hex, alpha) => {
    c.setHex(hex);
    pos.push(p[0], p[1], p[2]);
    col.push(c.r, c.g, c.b, alpha);
  };
  return {
    line(a, b, hex, alpha) { put(a, hex, alpha); put(b, hex, alpha); },
    tri(a, b, c3, hex, alphas) { put(a, hex, alphas[0]); put(b, hex, alphas[1]); put(c3, hex, alphas[2]); },
    quad(a, b, c3, d, hex, ab, cd = ab) {
      this.tri(a, b, c3, hex, [ab, ab, cd]);
      this.tri(a, c3, d, hex, [ab, cd, cd]);
    },
    geometry() {
      const g = new BufferGeometry();
      g.setAttribute('position', new BufferAttribute(new Float32Array(pos), 3));
      g.setAttribute('color', new BufferAttribute(new Float32Array(col), 4));
      return g;
    },
  };
}

const SEGMENTS = 96;
function around(center, radius, i, y = 0, segments = SEGMENTS) {
  const a = (i / segments) * Math.PI * 2;
  return [center.x + Math.cos(a) * radius, center.y + y, center.z + Math.sin(a) * radius];
}

/** every > 1 keeps `on` of each `every` segments (dashes). */
function circle(lines, center, radius, hex, alpha, every = 1, on = 1) {
  for (let i = 0; i < SEGMENTS; i++) {
    if (i % every < on) lines.line(around(center, radius, i), around(center, radius, i + 1), hex, alpha);
  }
}

function annulus(faces, center, r0, r1, hex, alpha, every = 1, on = 1) {
  for (let i = 0; i < SEGMENTS; i++) {
    if (i % every >= on) continue;
    faces.quad(around(center, r0, i), around(center, r0, i + 1), around(center, r1, i + 1), around(center, r1, i), hex, alpha);
  }
}

/** Survey-instrument shape, unit height ~1, lens facing +z. Faces are shaded here so no lights are needed. */
function instrument() {
  const parts = [
    new CylinderGeometry(0.34, 0.4, 0.1, 8).translate(0, 0.05, 0),
    new CylinderGeometry(0.07, 0.07, 0.62, 6).translate(0, 0.41, 0),
    new BoxGeometry(0.62, 0.36, 0.4).translate(0, 0.9, 0),
    new CylinderGeometry(0.13, 0.13, 0.2, 10).rotateX(Math.PI / 2).translate(0, 0.9, 0.3),
  ];
  const faces = [], shades = [], edges = [];
  const light = new Vector3(0.4, 0.8, 0.45).normalize();
  const n = new Vector3();
  for (const part of parts) {
    const flat = part.toNonIndexed();
    const p = flat.getAttribute('position'), normal = flat.getAttribute('normal');
    for (let i = 0; i < p.count; i++) {
      faces.push(p.getX(i), p.getY(i), p.getZ(i));
      const shade = 0.35 + 0.65 * Math.max(0, n.fromBufferAttribute(normal, i).dot(light));
      shades.push(shade, shade, shade);
    }
    const outline = new EdgesGeometry(part, 30);
    edges.push(...outline.getAttribute('position').array);
    for (const g of [part, flat, outline]) g.dispose();
  }
  return { faces: new Float32Array(faces), shades: new Float32Array(shades), edges };
}

// ---- layer ----

/**
 * @param {{state: object, on: Function}} store
 * @param {{update: Function, zone: Function, sensorPosition: Function}} layout
 * @param {{now?: () => number, reducedMotion?: boolean}} [options] for tests
 */
export function createSensorLayer(store, layout, options = {}) {
  const now = options.now ?? (() => Date.now() / 1000);
  const media = globalThis.matchMedia?.('(prefers-reduced-motion: reduce)');
  const still = () => options.reducedMotion ?? media?.matches ?? false;

  const object3d = new Group();
  object3d.name = 'sensors';
  const views = new Map();
  const lens = { camera: null, size: new Vector2() };
  const probe = new Vector3();
  const shape = instrument();
  const surfaceMaterial = new MeshBasicMaterial({ vertexColors: true, transparent: true, depthWrite: false, side: DoubleSide });
  const lineMaterial = new LineBasicMaterial({ vertexColors: true, transparent: true, depthWrite: false });
  const solidMaterial = new MeshBasicMaterial({ vertexColors: true });
  const pulseMaterial = new MeshBasicMaterial({ color: PALETTE.text });
  const pulseGeometry = new OctahedronGeometry(1);

  let dirty = true, elapsed = 0, sinceSync = 0;
  const off = store.on((type) => {
    // a reset drops every view and its textures now; the next frame builds what is there then
    if (type === 'reset') for (const view of [...views.values()]) removeView(view);
    if (type !== 'stats' && type !== 'filter') dirty = true;
  });

  function createView(key) {
    const view = { key, group: new Group(), built: '', plate: createLabel([0.5, 1], lens) };
    view.surface = new Mesh(new BufferGeometry(), surfaceMaterial);
    view.lines = new LineSegments(new BufferGeometry(), lineMaterial);
    view.surface.renderOrder = -1;
    view.group.add(view.surface, view.lines, view.plate.sprite);
    if (key !== UNWATCHED) {
      view.label = createLabel([0.5, 0], lens);
      view.marker = new Mesh(new BufferGeometry(), solidMaterial);
      view.marker.geometry.setAttribute('position', new BufferAttribute(shape.faces, 3));
      view.marker.geometry.setAttribute('color', new BufferAttribute(shape.shades.slice(), 3));
      view.sweep = new Mesh(new BufferGeometry(), surfaceMaterial);
      view.pulse = new Mesh(pulseGeometry, pulseMaterial);
      view.hit = new Sphere();
      view.group.add(view.marker, view.sweep, view.pulse, view.label.sprite);
    }
    object3d.add(view.group);
    views.set(key, view);
    return view;
  }

  function removeView(view) {
    object3d.remove(view.group);
    for (const mesh of [view.surface, view.lines, view.marker, view.sweep]) mesh?.geometry.dispose();
    view.plate.dispose();
    view.label?.dispose();
    views.delete(view.key);
  }

  function replace(mesh, geometry) {
    mesh.geometry.dispose();
    mesh.geometry = geometry;
  }

  function drawUnwatched(view, zone) {
    const { center, radius: r } = zone;
    const lines = painter();
    circle(lines, center, r, PALETTE.muted, 0.8, 4, 2);
    for (let d = -r * 0.9; d < r; d += r / 6) {
      const half = Math.sqrt(r * r - d * d), k = Math.SQRT1_2;
      lines.line(
        [center.x + (d - half) * k, center.y, center.z + (-d - half) * k],
        [center.x + (d + half) * k, center.y, center.z + (-d + half) * k],
        PALETTE.muted, 0.4,
      );
    }
    replace(view.lines, lines.geometry());
    view.plate.sprite.position.set(center.x, center.y, center.z + r);
    view.plate.set(
      [{ text: 'NOT WATCHED', size: 15, color: PALETTE.text, bold: true },
        { text: 'private hosts in no declared network', size: 12, color: PALETTE.muted }],
      { fill: PALETTE.bg, border: PALETTE.muted, dashed: true },
      { room: r * 2 + 3, lines: [{ text: 'NOT WATCHED', size: 13, color: PALETTE.text, bold: true }] },
      [{ text: 'NOT WATCHED', size: 11, color: PALETTE.text, bold: true }],
    );
    view.center = center;
    view.radius = r;
  }

  function drawSensor(view, zone, at, desc, selected) {
    const { center, radius: r } = zone;
    view.selected = selected;
    view.center = center;
    view.radius = r;
    const s = Math.max(captionHeight(r) * 0.65, 0.01);
    let dx = at.x - center.x, dz = at.z - center.z;
    const length = Math.hypot(dx, dz);
    if (length < 1e-6) { dx = 0; dz = -1; } else { dx /= length; dz /= length; }

    const key = [desc.state, desc.receiving, selected, center.x, center.y, center.z, r, at.x, at.y, at.z].join();
    if (key !== view.built) {
      view.built = key;
      const faces = painter(), lines = painter();
      const tone = desc.state === 'down' ? PALETTE.muted : PALETTE.sensor;
      const inner = r * 1.03, outer = r * 1.1;
      const head = [at.x, at.y + s * 0.9, at.z];

      if (desc.state === 'up') {
        for (let i = 0; i < SEGMENTS; i++) {
          faces.tri([center.x, center.y, center.z], around(center, r, i), around(center, r, i + 1), tone, [0.05, 0.13, 0.13]);
          // Low wall: the edge of what the sensor sees.
          faces.quad(around(center, outer, i), around(center, outer, i + 1),
            around(center, outer, i + 1, r * 0.09), around(center, outer, i, r * 0.09), tone, 0.35, 0);
        }
        circle(lines, center, r, tone, 0.9);
        annulus(faces, center, inner, outer, tone, 0.75);
        // Sight lines across the plate, from the instrument to the far rim.
        const facing = Math.atan2(-dz, -dx);
        for (const spread of [-0.75, 0, 0.75]) {
          const a = facing + spread;
          lines.line(head, [center.x + Math.cos(a) * r, center.y, center.z + Math.sin(a) * r], tone, 0.3);
        }
      } else if (desc.state === 'stale') {
        for (let i = 0; i < SEGMENTS; i++) {
          faces.tri([center.x, center.y, center.z], around(center, r, i), around(center, r, i + 1), tone, [0.025, 0.025, 0.025]);
        }
        circle(lines, center, r, tone, 0.35, 4, 2);
        annulus(faces, center, inner, outer, tone, 0.4, 6, 3);
      } else {
        circle(lines, center, inner, tone, 0.75);
        circle(lines, center, outer, tone, 0.75);
      }
      if (selected) annulus(faces, center, r * 1.15, r * 1.18, PALETTE.text, 0.95);

      // Marker: solid and lit when up, dimmed when stale, wireframe only when down.
      const angle = Math.atan2(-dx, -dz);
      const edgeColor = desc.state === 'down' ? PALETTE.text : tone;
      const cos = Math.cos(angle), sin = Math.sin(angle);
      const place = (x, y, z) => [at.x + (x * cos + z * sin) * s, at.y + y * s, at.z + (z * cos - x * sin) * s];
      for (let i = 0; i < shape.edges.length; i += 6) {
        const e = shape.edges;
        lines.line(place(e[i], e[i + 1], e[i + 2]), place(e[i + 3], e[i + 4], e[i + 5]), edgeColor, desc.state === 'stale' ? 0.6 : 1);
      }
      if (desc.state === 'up' && !desc.receiving) {
        const [x, y, z] = [at.x, at.y + s * 1.3, at.z], d = s * 0.13;
        const ring = [[x + d, y, z], [x, y + d, z], [x - d, y, z], [x, y - d, z]];
        ring.forEach((p, i) => lines.line(p, ring[(i + 1) % 4], PALETTE.muted, 1));
      }

      view.marker.visible = desc.state !== 'down';
      view.marker.position.set(at.x, at.y, at.z);
      view.marker.rotation.y = angle;
      view.marker.scale.setScalar(s);
      const colors = view.marker.geometry.getAttribute('color');
      const paint = new Color(PALETTE.sensor);
      if (desc.state === 'stale') paint.lerp(new Color(PALETTE.bg), 0.6);
      for (let i = 0; i < colors.count; i++) {
        const k = shape.shades[i * 3];
        colors.setXYZ(i, paint.r * k, paint.g * k, paint.b * k);
      }
      colors.needsUpdate = true;

      const arc = painter();
      if (desc.sweep) {
        const origin = new Vector3();
        for (let i = 0; i < 20; i++) {
          arc.quad(around(origin, inner, i), around(origin, outer, i), around(origin, outer, i + 1), around(origin, inner, i + 1),
            PALETTE.text, (i / 20) ** 2, ((i + 1) / 20) ** 2);
        }
        view.sweep.position.set(center.x, center.y + r * 0.004, center.z);
      }
      replace(view.sweep, arc.geometry());
      replace(view.surface, faces.geometry());
      replace(view.lines, lines.geometry());
      view.pulse.position.set(at.x, at.y + s * 1.3, at.z);
      view.pulseSize = s * 0.13;
      view.hit.center.set(at.x, at.y + s * 0.6, at.z);
      view.hit.radius = s * 0.75;
    }

    view.sweeping = desc.sweep;
    view.sweep.visible = desc.sweep && !still();
    view.pulse.visible = desc.receiving;
    view.label.sprite.position.set(at.x, at.y + captionHeight(r), at.z);
    const border = selected ? PALETTE.text : desc.state === 'down' ? PALETTE.muted : PALETTE.sensor;
    const word = { up: PALETTE.text, stale: PALETTE.muted, down: PALETTE.text }[desc.state];
    view.label.set(
      [{ text: desc.title, size: 15, color: word, bold: true }, { text: desc.detail, size: 12, color: PALETTE.muted }],
      { fill: PALETTE.panel, border, dashed: desc.state !== 'up' },
      // A selected sensor always shows the full label.
      !selected && { room: r * 2 + 3, lines: [
        { text: desc.short[0], size: 12, color: PALETTE.muted },
        { text: desc.short[1], size: 14, color: word, bold: true }] },
      !selected && [{ text: desc.tiny, size: 11, color: word, bold: true }],
    );
    view.label.sprite.renderOrder = selected ? 12 : 11;
    // Front edge: the side away from the sensor, so the two labels never share a spot.
    view.watched = desc.state === 'up';
    const edge = r * (selected ? 1.18 : 1.1);
    view.plate.sprite.position.set(center.x - dx * edge, center.y, center.z - dz * edge);
    view.plate.set(
      [{ text: desc.networks, size: 14, color: desc.state === 'up' ? PALETTE.text : PALETTE.muted, bold: true },
        { text: desc.watch, size: 11, color: desc.state === 'up' ? PALETTE.sensor : PALETTE.muted }],
      { fill: PALETTE.bg, border: desc.state === 'up' ? PALETTE.line : PALETTE.muted, dashed: desc.state !== 'up' },
      !selected && { room: r * 2 + 3, lines: [
        { text: desc.networks, size: 11, color: PALETTE.muted },
        { text: desc.shortWatch, size: 12,
          color: desc.state === 'up' ? PALETTE.sensor : PALETTE.text, bold: true }] },
      !selected && [{ text: desc.tinyNetworks, size: 10, color: PALETTE.text, bold: desc.state !== 'up' }],
    );
  }

  /** Whether a view's plate is now too small on screen for captions of two lines. */
  function isSmall(view, camera, size) {
    const tall = camera.view?.enabled ? camera.view.fullHeight : size.y;
    const depth = -probe.set(view.center.x, view.center.y, view.center.z).applyMatrix4(camera.matrixWorldInverse).z;
    const px = (view.radius * tall) / (depth * Math.tan((camera.fov * Math.PI) / 360));
    view.tiny = px > 0 && px < TINY_PLATE;
    return px > 0 && px < (view.small ? ROOMY_PLATE : SMALL_PLATE);
  }

  /** Size every caption for this frame, then move apart the ones that would overlap. */
  function declutter() {
    const { camera, size } = lens;
    if (!camera) return;
    const found = [];
    for (const view of views.values()) {
      view.small = !view.selected && isSmall(view, camera, size);
      for (const label of [view.label, view.plate]) {
        if (!label) continue;
        label.sprite.visible = !(view.watched && view.small && view.tiny);
        if (!label.sprite.visible) continue;
        const box = label.fit(camera, size, view.small);
        // the selection keeps its place; then names, which stack upwards; then network plates
        if (box) found.push({ label, ...box, up: label === view.label, rank: view.selected ? 0 : label === view.label ? 1 : 2 });
      }
    }
    found.sort((a, b) => a.rank - b.rank || a.x - b.x);
    stack(found, size.x, size.y).forEach((move, i) => found[i].label.shift(move.dx, move.dy, found[i]));
  }

  function sync() {
    const { sensors, hosts, selection, connected, lastDataAt } = store.state;
    const lostAt = connected === false ? lastDataAt ?? null : null;
    layout.update(sensors, hosts, store.state.roles);
    const want = new Map();
    for (const sensor of sensors.values()) {
      const zone = layout.zone(sensor.id), at = layout.sensorPosition(sensor.id);
      if (zone && at) want.set(sensor.id, { sensor, zone, at });
    }
    const outside = layout.zone(null);
    if (outside) want.set(UNWATCHED, { zone: outside });

    for (const key of diffKeys(views.keys(), want.keys()).removed) removeView(views.get(key));
    for (const [key, { sensor, zone, at }] of want) {
      const view = views.get(key) ?? createView(key);
      if (key === UNWATCHED) {
        const built = [zone.center.x, zone.center.y, zone.center.z, zone.radius].join();
        if (built !== view.built) { view.built = built; drawUnwatched(view, zone); }
      } else {
        drawSensor(view, zone, at, describeSensor(sensor, now(), lostAt), selection?.kind === 'sensor' && selection.id === key);
      }
    }
  }

  return {
    object3d,
    update(dt) {
      sinceSync += dt;
      // The periodic pass keeps the STALE age counting when no event arrives.
      if (dirty || sinceSync >= 0.5) {
        dirty = false;
        sinceSync = 0;
        sync();
      }
      declutter();
      const moving = !still();
      if (moving) elapsed += dt;
      const beat = moving ? 1 + 0.45 * Math.max(0, Math.sin((elapsed / PULSE_PERIOD) * Math.PI * 2)) : 1;
      for (const view of views.values()) {
        if (view.key === UNWATCHED) continue;
        view.sweep.visible = view.sweeping && moving;
        view.sweep.rotation.y = -(elapsed / SWEEP_PERIOD) * Math.PI * 2;
        view.pulse.scale.setScalar(view.pulseSize * beat);
      }
    },
    pick(raycaster) {
      let best = null;
      const point = new Vector3();
      for (const view of views.values()) {
        if (view.key === UNWATCHED) continue;
        let distance = raycaster.ray.intersectSphere(view.hit, point) ? raycaster.ray.origin.distanceTo(point) : Infinity;
        // Sprites can only be raycast when the raycaster knows its camera.
        if (raycaster.camera && view.label.sprite.visible) distance = Math.min(distance, raycaster.intersectObject(view.label.sprite, false)[0]?.distance ?? Infinity);
        if (distance < (best?.distance ?? Infinity)) best = { kind: 'sensor', id: view.key, distance };
      }
      return best;
    },
    dispose() {
      off();
      for (const view of [...views.values()]) removeView(view);
      for (const thing of [surfaceMaterial, lineMaterial, solidMaterial, pulseMaterial, pulseGeometry]) thing.dispose();
      object3d.removeFromParent();
    },
  };
}
