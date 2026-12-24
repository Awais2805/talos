// Traffic as arcs between hosts with arrowhead packets moving in the direction of travel.
// Three draw calls: one ribbon buffer, instanced packets, instanced attack markers.
import {
  BufferAttribute, BufferGeometry, Color, ConeGeometry, DoubleSide, DynamicDrawUsage, Group,
  InstancedBufferAttribute, InstancedMesh, Mesh, MeshBasicMaterial, OctahedronGeometry, ShaderMaterial,
  Vector2, Vector3,
} from 'three';
import { PALETTE, toneOf } from './palette.js';
import { POINTS, SEGMENTS, buildPath, samplePath } from './paths.js';

export const MAX_LINKS = 600;
export const MAX_PACKETS = 6000;
export const TTL = Object.freeze({ unscored: 20, benign: 20, attack: 60 });

/** Seconds between regroups while batches keep arriving; filter, snapshot and reset do not wait. */
export const REGROUP = 0.25;
/** This many attack links onto one host is drawn as a flood: one large marker over the target. */
export const FLOOD = 8;

const VERTS = POINTS * 2;
const INDICES = SEGMENTS * 6;
const SPEED = 7; // world units per second, at scale 1
const LIFT = { unscored: 1, benign: 1.2, attack: 1.45 }; // separates tones that share both ends
// Benign is background, attack stands out, unscored is dashed so it does not rely on colour.
const STYLE = {
  benign: { alpha: 0.2, minPx: 0.8, packet: 0.75, packetPx: 1.1, dash: 0 },
  unscored: { alpha: 0.42, minPx: 1.3, packet: 0.9, packetPx: 1.4, dash: 2.4 },
  attack: { alpha: 0.85, minPx: 2.2, packet: 1.15, packetPx: 2, dash: 0 },
};
// Scene radius the sizes above were drawn for. A wider layout is seen from further off.
const REFERENCE_RADIUS = 35;

/** How much to enlarge lines, packets and markers for a layout this wide; steps of a quarter. */
export const sceneScale = (radius) => (Number.isFinite(radius)
  ? Math.max(1, Math.min(3, Math.round((radius / REFERENCE_RADIUS) * 4) / 4)) : 1);

const bytes = (v) => (Number.isFinite(v) && v > 0 ? v : 0);

export function linkWidth(total, tone) {
  const w = 0.05 + 0.035 * Math.log10(1 + bytes(total));
  return tone === 'attack' ? w * 1.8 + 0.08 : w;
}

/** 1 while there is room, falling as links pile up: many faint lines read better than a grey mass. */
export const calm = (links) => Math.max(0.35, Math.min(1, Math.sqrt(40 / Math.max(1, links))));

/** Packets for one direction: 0 for nothing measured, then about one more per 4x bytes, at most 8. */
export function packetCount(total) {
  const b = bytes(total);
  return b ? Math.min(8, 1 + Math.floor(Math.log2(1 + b / 500) / 2)) : 0;
}

/** Seconds since a live flow ended, so old log records are not drawn as current traffic. */
export const liveAge = (flow, wall = Date.now() / 1000) =>
  Math.max(0, wall - flow.ts - (flow.duration ?? 0));

/**
 * Stamp arrival times and group flows into (src, dst, tone) links. A link whose flows left the store
 * keeps fading; one whose flows are still there (filtered out, or changed tone) goes at once.
 * @param {Map} seen flow id -> {at, tone}, carried between calls
 * @param {Map} previous the links returned last time
 */
export function groupLinks(all, visible, seen, previous, now, ageOf = () => 0) {
  for (const flow of all.values()) {
    const tone = toneOf(flow.verdict);
    const record = seen.get(flow.id);
    if (!record) seen.set(flow.id, { at: now - ageOf(flow), tone });
    else if (record.tone !== tone) { record.at = now; record.tone = tone; }
  }
  for (const id of seen.keys()) if (!all.has(id)) seen.delete(id);

  const links = new Map();
  for (const flow of visible) {
    const { at, tone } = seen.get(flow.id);
    const key = `${flow.src}|${flow.dst}|${tone}`;
    let link = links.get(key);
    if (!link) {
      link = { key, src: flow.src, dst: flow.dst, tone, ids: new Set(), orig: 0, resp: 0,
        last: -Infinity, ts: -Infinity, newest: null, sensor: null, sensors: new Set() };
      links.set(key, link);
    }
    link.ids.add(flow.id);
    link.sensors.add(flow.sensor);
    link.orig += bytes(flow.orig_bytes);
    link.resp += bytes(flow.resp_bytes);
    if (at > link.last || (at === link.last && flow.ts >= link.ts)) {
      link.last = at;
      link.ts = flow.ts;
      link.newest = flow.id;
      link.sensor = flow.sensor;
    }
  }
  for (const [key, link] of links) if (now - link.last >= TTL[link.tone]) links.delete(key);
  for (const [key, old] of previous) {
    if (links.has(key) || now - old.last >= TTL[old.tone]) continue;
    let held = false;
    for (const id of old.ids) if (all.has(id)) { held = true; break; }
    if (!held) links.set(key, old);
  }
  return links;
}

/** Attack first, then newest; at most `limit`. */
export function prioritise(links, limit = MAX_LINKS) {
  return [...links.values()]
    .sort((a, b) => (b.tone === 'attack') - (a.tone === 'attack') || b.last - a.last || b.ts - a.ts)
    .slice(0, limit);
}

const VERTEX = `
attribute vec3 aTangent;
attribute float aSide;
attribute float aWidth;
attribute vec3 aColor;
attribute float aAlpha;
attribute float aDist;
attribute float aDash;
attribute float aMinPx;
uniform float uViewHeight;
varying vec3 vColor;
varying float vAlpha;
varying float vDist;
varying float vDash;
void main() {
  vec4 world = modelMatrix * vec4(position, 1.0);
  vec3 across = cross(aTangent, cameraPosition - world.xyz);
  float len = length(across);
  // never thinner than aMinPx on screen, however far the camera has to stand
  float pixel = -(viewMatrix * world).z * 2.0 / (projectionMatrix[1][1] * uViewHeight);
  float width = aWidth > 0.0 ? max(aWidth, aMinPx * pixel) : 0.0;
  if (len > 0.0) world.xyz += across / len * (aSide * width * 0.5);
  vDist = aDist;
  vDash = aDash;
  vColor = aColor;
  vAlpha = aAlpha;
  gl_Position = projectionMatrix * viewMatrix * world;
}`;

const FRAGMENT = `
varying vec3 vColor;
varying float vAlpha;
varying float vDist;
varying float vDash;
void main() {
  if (vAlpha <= 0.0 || (vDash > 0.0 && fract(vDist / vDash) > 0.55)) discard;
  gl_FragColor = vec4(vColor, vAlpha);
  #include <colorspace_fragment>
}`;

function ribbonGeometry() {
  const geometry = new BufferGeometry();
  const count = MAX_LINKS * VERTS;
  for (const [name, size] of [['position', 3], ['aTangent', 3], ['aSide', 1], ['aWidth', 1],
    ['aColor', 3], ['aAlpha', 1], ['aDist', 1], ['aDash', 1], ['aMinPx', 1]]) {
    const attribute = new BufferAttribute(new Float32Array(count * size), size);
    attribute.setUsage(DynamicDrawUsage);
    geometry.setAttribute(name, attribute);
  }
  const side = geometry.attributes.aSide.array;
  for (let v = 0; v < count; v++) side[v] = v % 2 ? 1 : -1;
  const index = new Uint16Array(MAX_LINKS * INDICES);
  let o = 0;
  for (let slot = 0; slot < MAX_LINKS; slot++) {
    for (let i = 0; i < SEGMENTS; i++) {
      const v = slot * VERTS + i * 2;
      index.set([v, v + 1, v + 2, v + 1, v + 3, v + 2], o);
      o += 6;
    }
  }
  geometry.setIndex(new BufferAttribute(index, 1));
  geometry.setDrawRange(0, 0);
  return geometry;
}

// baked per-face brightness, so no lights are needed
function shadeFaces(geometry) {
  const count = geometry.attributes.position.count;
  const colour = new Float32Array(count * 3);
  for (let v = 0; v < count; v++) colour.fill([1, 0.35, 0.6, 0.18][Math.floor(v / 3) % 4], v * 3, v * 3 + 3);
  geometry.setAttribute('color', new BufferAttribute(colour, 3));
}

function instanced(geometry, capacity) {
  const material = new MeshBasicMaterial({ vertexColors: !!geometry.attributes.color });
  const mesh = new InstancedMesh(geometry, material, capacity);
  mesh.instanceMatrix.setUsage(DynamicDrawUsage);
  mesh.instanceColor = new InstancedBufferAttribute(new Float32Array(capacity * 3), 3);
  mesh.instanceColor.setUsage(DynamicDrawUsage);
  mesh.count = 0;
  mesh.frustumCulled = false;
  return mesh;
}

// column-major instance matrix: x, y, z basis vectors (already scaled), then position
function writeMatrix(m, o, xx, xy, xz, yx, yy, yz, zx, zy, zz, px, py, pz) {
  m[o] = xx; m[o + 1] = xy; m[o + 2] = xz; m[o + 3] = 0;
  m[o + 4] = yx; m[o + 5] = yy; m[o + 6] = yz; m[o + 7] = 0;
  m[o + 8] = zx; m[o + 9] = zy; m[o + 10] = zz; m[o + 11] = 0;
  m[o + 12] = px; m[o + 13] = py; m[o + 14] = pz; m[o + 15] = 1;
}

const reducedQuery = () => globalThis.matchMedia?.('(prefers-reduced-motion: reduce)') ?? null;

/**
 * @param {{now?: () => number, reducedMotion?: boolean}} [options] for tests; `now` is in seconds
 * @returns {import('./stage.js').Layer}
 */
export function createFlowLayer(store, layout, options = {}) {
  const now = options.now ?? (() => performance.now() / 1000);
  const media = options.reducedMotion === undefined ? reducedQuery() : null;
  let reduced = options.reducedMotion ?? media?.matches ?? false;

  const ribbon = ribbonGeometry();
  const material = new ShaderMaterial({
    vertexShader: VERTEX, fragmentShader: FRAGMENT, transparent: true, depthWrite: false, side: DoubleSide,
    uniforms: { uViewHeight: { value: 720 } },
  });
  const arcs = new Mesh(ribbon, material);
  arcs.frustumCulled = false;
  // the camera is only known while drawing; packets use it to stay visible from far off
  let camera = null;
  const viewSize = new Vector2();
  arcs.onBeforeRender = (renderer, scene, active) => {
    camera = active;
    material.uniforms.uViewHeight.value = renderer.getSize(viewSize).y || 720;
  };
  const cone = new ConeGeometry(1, 1, 6);
  const diamond = new OctahedronGeometry(1);
  // lit by face so the diamond keeps its shape against a line of the same colour
  shadeFaces(diamond);
  const packets = instanced(cone, MAX_PACKETS);
  const markers = instanced(diamond, MAX_LINKS);
  const object3d = new Group();
  object3d.add(arcs, packets, markers);

  const points = new Float32Array(MAX_LINKS * POINTS * 3);
  const sample = new Float64Array(6);
  const background = new Color(PALETTE.bg);
  const white = new Color(PALETTE.text);
  // per tone: ribbon, request packet (lighter), response packet
  const colours = Object.fromEntries(['unscored', 'attack', 'benign'].map((tone) => {
    const base = new Color(PALETTE[tone]);
    return [tone, {
      line: base,
      orig: base.clone().lerp(white, { attack: 0.55, unscored: 0.6, benign: 0.1 }[tone]),
      resp: tone === 'benign' ? base.clone().lerp(background, 0.3) : base.clone().lerp(white, tone === 'attack' ? 0.3 : 0.15),
    }];
  }));
  const dimmed = new Color();

  const seen = new Map();
  let links = new Map();
  let drawn = []; // links with a slot, in priority order
  const free = Array.from({ length: MAX_LINKS }, (_, i) => MAX_LINKS - 1 - i);
  let dirty = true;
  let urgent = true; // regroup on the next frame instead of waiting for REGROUP
  let grouped = -Infinity;
  let scale = 1;
  let restyle = true;
  let quiet = 1; // calm() of the links now drawn; attack and selected links ignore it

  // Forget everything: after a reset the same flow ids mean new flows.
  function drop() {
    links = new Map();
    drawn = [];
    seen.clear();
    free.length = 0;
    for (let i = MAX_LINKS - 1; i >= 0; i--) free.push(i);
    for (const attribute of Object.values(ribbon.attributes)) {
      if (attribute === ribbon.attributes.aSide) continue;
      attribute.array.fill(0);
      attribute.clearUpdateRanges();
      attribute.needsUpdate = true;
    }
    ribbon.setDrawRange(0, 0);
    packets.count = 0;
    markers.count = 0;
    dirty = urgent = true;
  }

  const off = store.on((type, payload) => {
    if (type === 'snapshot' && payload?.now != null) skew = payload.now - Date.now() / 1000;
    if (type === 'flows' || type === 'sensors') dirty = true;
    else if (type === 'snapshot') dirty = urgent = true;
    else if (type === 'reset') drop();
    else if (type === 'filter') {
      // retained (fading) links have no flow left to test against the new filter
      for (const link of links.values()) {
        if (![...link.ids].some((id) => store.state.flows.has(id))) link.last = -Infinity; // regroup drops it
      }
      dirty = urgent = true;
    } else if (type === 'selection') restyle = true;
  });
  const onMotion = (event) => { reduced = event.matches; rebuildAll(); };
  media?.addEventListener?.('change', onMotion);

  const touch = (attribute, start, count) => {
    attribute.addUpdateRange(start * attribute.itemSize, count * attribute.itemSize);
    attribute.needsUpdate = true;
  };

  function writeGeometry(link) {
    const { position, aTangent, aWidth, aColor, aDist, aDash, aMinPx } = ribbon.attributes;
    const style = STYLE[link.tone];
    let travelled = 0;
    const start = link.slot * VERTS;
    const p = link.slot * POINTS * 3;
    const { line } = colours[link.tone];
    for (let i = 0; i < POINTS; i++) {
      const at = p + i * 3;
      const prev = p + Math.max(0, i - 1) * 3, next = p + Math.min(SEGMENTS, i + 1) * 3;
      const taper = reduced ? 1.8 - 1.5 * (i / SEGMENTS) : 1; // taper shows direction
      if (i) travelled += Math.hypot(points[at] - points[prev], points[at + 1] - points[prev + 1], points[at + 2] - points[prev + 2]);
      for (let v = start + i * 2; v < start + i * 2 + 2; v++) {
        position.array.set([points[at], points[at + 1], points[at + 2]], v * 3);
        aTangent.array.set([points[next] - points[prev], points[next + 1] - points[prev + 1],
          points[next + 2] - points[prev + 2]], v * 3);
        aColor.array.set([line.r, line.g, line.b], v * 3);
        aWidth.array[v] = link.width * taper;
        aMinPx.array[v] = style.minPx * taper;
        aDist.array[v] = travelled;
        aDash.array[v] = style.dash * scale;
      }
    }
    for (const attribute of [position, aTangent, aWidth, aColor, aDist, aDash, aMinPx]) touch(attribute, start, VERTS);
  }

  function release(link) {
    if (link.slot === undefined) return;
    const { aAlpha, aWidth } = ribbon.attributes;
    const start = link.slot * VERTS;
    aAlpha.array.fill(0, start, start + VERTS);
    aWidth.array.fill(0, start, start + VERTS);
    touch(aAlpha, start, VERTS);
    touch(aWidth, start, VERTS);
    free.push(link.slot);
    link.slot = undefined;
  }

  // Where the link runs now, or null while the layout does not know both ends.
  function route(link) {
    const a = layout.hostPosition(link.src), b = layout.hostPosition(link.dst);
    if (!a || !b) return null;
    const hosts = store.state.hosts;
    const inside = !!hosts.get(link.src)?.internal, outside = !!hosts.get(link.dst)?.internal;
    const via = inside !== outside ? layout.sensorPosition(link.sensor) : null;
    const local = inside && outside;
    // between plates the arc climbs, so it clears any plate in between that never saw the traffic
    const apart = local && hosts.get(link.src).sensor !== hosts.get(link.dst).sensor;
    const lift = (apart ? 0.3 : local ? 0.14 : via ? 0.16 : 0.28) * LIFT[link.tone];
    // low on a plate; elsewhere capped so a long arc does not climb over the sensor captions
    const height = (local && !apart ? 2.2 : 9) * scale * LIFT[link.tone];
    // everything the shape depends on, to tell whether it has to be rebuilt
    const key = [a.x, a.y, a.z, b.x, b.y, b.z, via?.x, via?.y, via?.z, lift, scale];
    return { a, b, via, lift, height, key };
  }

  let skew = 0; // server clock minus this browser's
  function regroup() {
    const previous = links;
    links = groupLinks(store.state.flows, store.visibleFlows(), seen, previous, now(),
      store.state.mode === 'live' ? (flow) => liveAge(flow, Date.now() / 1000 + skew) : undefined);
    // carry slots and geometry over to the new link objects
    for (const [key, old] of previous) {
      const link = links.get(key);
      if (!link) release(old);
      else if (link !== old) {
        link.slot = old.slot;
        link.drawnWidth = old.drawnWidth;
        link.route = old.route;
        link.length = old.length;
        link.first = old.first;
        link.mid = old.mid;
      }
    }
    scale = sceneScale(layout.bounds?.()?.radius);
    const ordered = prioritise(links, links.size);
    drawn = [];
    let budget = MAX_PACKETS;
    let top = 0;
    const wanted = [];
    for (const link of ordered) {
      if (wanted.length === MAX_LINKS) { release(link); continue; }
      const next = route(link);
      if (next) wanted.push([link, next]);
      else release(link);
    }
    quiet = calm(wanted.filter(([link]) => link.tone !== 'attack').length);
    const onto = new Map(); // target -> attack links arriving
    for (const [link] of wanted) if (link.tone === 'attack') onto.set(link.dst, (onto.get(link.dst) ?? 0) + 1);
    for (const [link, next] of wanted) {
      if (link.slot === undefined) {
        link.slot = free.pop();
        link.route = null;
      }
      // quantised so that a link growing byte by byte does not rebuild every batch
      const crowd = link.tone === 'attack' ? onto.get(link.dst) : 0;
      link.flood = crowd >= FLOOD ? crowd : 0;
      // many heavy lines into one point would merge into a solid wedge, so they slim down
      link.width = Math.round(linkWidth(link.orig + link.resp, link.tone)
        * (link.flood ? Math.max(0.6, Math.sqrt(FLOOD / crowd)) : 1) * 50) / 50 * scale;
      if (!link.route?.every((v, i) => v === next.key[i]) || link.drawnWidth !== link.width) {
        const offset = link.slot * POINTS * 3;
        const built = buildPath(points, offset, next.a, next.b, next.via, next.lift, next.height);
        if (!built) { release(link); continue; }
        link.route = next.key;
        link.drawnWidth = link.width;
        link.length = built.length;
        link.first = built.first;
        samplePath(points, offset, built.length, built.first, built.length / 2, sample);
        // on a sensor crossing the middle can be the sensor itself, where markers would pile up
        const clear = next.via && Math.abs(built.length / 2 - built.first) < 3 * scale;
        if (clear) {
          const far = built.first > built.length - built.first ? built.first / 2 : (built.first + built.length) / 2;
          samplePath(points, offset, built.length, built.first, far, sample);
        }
        link.mid = [sample[0], sample[1], sample[2]];
        writeGeometry(link);
      }
      // nothing measured either way (or a bare SYN): one packet still shows the direction
      let out = packetCount(link.orig), back = packetCount(link.resp);
      if (!out && !back) out = 1;
      if (link.tone !== 'attack') {
        const share = quiet * quiet * (link.tone === 'benign' ? 0.5 : 1);
        out = Math.ceil(out * share);
        back = Math.ceil(back * share);
      } else if (link.flood) out = Math.max(out, 3); // a SYN flood measures no bytes, but must stream
      link.nOrig = Math.min(out, budget);
      budget -= link.nOrig;
      link.nResp = Math.min(back, budget);
      budget -= link.nResp;
      link.level = -1;
      drawn.push(link);
      top = Math.max(top, link.slot + 1);
    }
    ribbon.setDrawRange(0, top * INDICES);
    restyle = true;
    dirty = urgent = false;
    grouped = now();
  }

  function rebuildAll() {
    for (const link of links.values()) link.route = null;
    dirty = urgent = true;
  }

  function applySelection() {
    const selection = store.state.selection;
    for (const link of drawn) {
      link.lit = !selection
        || (selection.kind === 'host' && (link.src === selection.id || link.dst === selection.id))
        || (selection.kind === 'flow' && link.ids.has(selection.id))
        || (selection.kind === 'sensor' && link.sensors.has(selection.id));
      link.level = -1;
    }
    restyle = false;
  }

  const strengthOf = (link) => (link.tone === 'attack' || (store.state.selection && link.lit) ? 1 : quiet);

  let packetUsed = 0;
  let markerUsed = 0;

  function drawPackets(link, t, alpha, count, back) {
    if (!count || !(link.length > 1e-6)) return;
    // hundreds of pale request packets would merge into a white blob
    const colour = colours[link.tone][back || link.flood ? 'resp' : 'orig'];
    const strength = strengthOf(link);
    const fade = link.lit ? (1 - strength) * 0.7 : 0.8;
    const shade = fade ? dimmed.copy(colour).lerp(background, fade) : colour;
    const style = STYLE[link.tone];
    const shrink = (0.4 + 0.6 * alpha) * (link.lit ? 0.5 + 0.5 * strength : 0.6) * (back ? 0.85 : 1);
    const world = (0.13 * scale + link.width * 0.4) * style.packet * shrink;
    // flood links share their last leg, so their packets fan out into one broad stream
    const lane = 0.06 * scale + link.width * 0.6 + (link.flood ? ((link.slot % 9) - 4) * 0.14 * scale : 0);
    const m = packets.instanceMatrix.array;
    const c = packets.instanceColor.array;
    for (let i = 0; i < count; i++) {
      const phase = (i + (back ? 0.75 : 0.25)) / count;
      let u = reduced ? phase : (phase + (t * SPEED * scale) / link.length) % 1;
      if (u < 0) u += 1;
      samplePath(points, link.slot * POINTS * 3, link.length, link.first, (back ? 1 - u : u) * link.length, sample);
      let tx = sample[3], ty = sample[4], tz = sample[5];
      if (back) { tx = -tx; ty = -ty; tz = -tz; }
      // x = tangent cross up: flips with direction, so the two directions keep to their own lanes
      let xx = -tz, xz = tx;
      const n = Math.hypot(xx, xz);
      if (n > 1e-6) { xx /= n; xz /= n; } else { xx = 1; xz = 0; }
      const zx = -xz * ty, zy = xz * tx - xx * tz, zz = xx * ty;
      const size = Math.max(world, style.packetPx * shrink * pixelAt(sample[0], sample[1], sample[2]));
      const long = size * 3.4;
      writeMatrix(m, packetUsed * 16, xx * size, 0, xz * size, tx * long, ty * long, tz * long,
        zx * size, zy * size, zz * size, sample[0] + xx * lane, sample[1], sample[2] + xz * lane);
      c[packetUsed * 3] = shade.r;
      c[packetUsed * 3 + 1] = shade.g;
      c[packetUsed * 3 + 2] = shade.b;
      packetUsed++;
    }
  }

  /** World units covered by one screen pixel at a point; 0 before the first frame is drawn. */
  function pixelAt(x, y, z) {
    if (!camera) return 0;
    const e = camera.matrixWorldInverse.elements;
    const depth = -(e[2] * x + e[6] * y + e[10] * z + e[14]);
    return depth > 0 ? (2 * depth) / (camera.projectionMatrix.elements[5] * material.uniforms.uViewHeight.value) : 0;
  }

  const floods = new Map(); // target -> {n, lit, alpha}, refilled every frame

  function drawMarker(x, y, z, radius, lit) {
    const s = Math.max(radius, 4 * pixelAt(x, y, z)) * (lit ? 1 : 0.5);
    writeMatrix(markers.instanceMatrix.array, markerUsed * 16, s, 0, 0, 0, s * 1.4, 0, 0, 0, s, x, y, z);
    const colour = lit ? colours.attack.line : dimmed.copy(colours.attack.line).lerp(background, 0.8);
    colour.toArray(markers.instanceColor.array, markerUsed * 3);
    markerUsed++;
  }

  function update(dt, t) {
    const time = now();
    if (dirty && (urgent || time - grouped >= REGROUP)) regroup();
    if (restyle) applySelection();
    const alphas = ribbon.attributes.aAlpha;
    let changed = false;
    packetUsed = 0;
    markerUsed = 0;
    floods.clear();
    for (const link of drawn) {
      const ttl = TTL[link.tone];
      const age = time - link.last;
      if (age >= ttl) dirty = true; // dropped on the next frame
      const alpha = Math.max(0, Math.min(1, (1 - age / ttl) * 1.6));
      const base = STYLE[link.tone].alpha;
      const level = Math.round(alpha * base * strengthOf(link) * (link.lit ? 1 : 0.14) * 100) / 100;
      if (level !== link.level) {
        link.level = level;
        alphas.array.fill(level, link.slot * VERTS, (link.slot + 1) * VERTS);
        changed = true;
      }
      if (alpha <= 0) continue;
      drawPackets(link, t, alpha, link.nOrig, false);
      drawPackets(link, t, alpha, link.nResp, true);
      if (link.flood) {
        const flood = floods.get(link.dst);
        if (!flood) floods.set(link.dst, { n: link.flood, lit: link.lit, alpha });
        else { flood.lit ||= link.lit; flood.alpha = Math.max(flood.alpha, alpha); }
      } else if (link.tone === 'attack') {
        drawMarker(link.mid[0], link.mid[1], link.mid[2], 0.8 * scale * (0.4 + 0.6 * alpha), link.lit);
      }
    }
    for (const [ip, { n, lit, alpha }] of floods) {
      const at = layout.hostPosition(ip);
      if (!at) continue;
      // grows with the number of senders, but stays low and small enough not to hide the sensor behind it
      const radius = scale * Math.min(1.4, 0.9 + Math.log2(n / FLOOD) * 0.2) * (0.4 + 0.6 * alpha);
      drawMarker(at.x, at.y + 1.4 * radius + 0.8, at.z, radius, lit);
    }
    // whole-attribute upload: simpler than a range per fading link, and only when a level moved
    if (changed) {
      alphas.clearUpdateRanges();
      alphas.needsUpdate = true;
    }
    packets.count = packetUsed;
    markers.count = markerUsed;
    packets.instanceMatrix.needsUpdate = true;
    packets.instanceColor.needsUpdate = true;
    markers.instanceMatrix.needsUpdate = true;
    markers.instanceColor.needsUpdate = true;
  }

  const v0 = new Vector3(), v1 = new Vector3(), onRay = new Vector3();

  function pick(raycaster) {
    const { ray } = raycaster;
    let best = null, bestSq = Infinity;
    for (const link of drawn) {
      if (!store.state.flows.has(link.newest)) continue;
      const reach = Math.max(link.width, 0.35 * scale);
      const p = link.slot * POINTS * 3;
      v1.fromArray(points, p);
      for (let i = 1; i <= SEGMENTS; i++) {
        v0.copy(v1);
        v1.fromArray(points, p + i * 3);
        const sq = ray.distanceSqToSegment(v0, v1, onRay);
        if (sq <= reach * reach && sq < bestSq) {
          bestSq = sq;
          best = { kind: 'flow', id: link.newest, distance: ray.origin.distanceTo(onRay) };
        }
      }
    }
    return best;
  }

  function dispose() {
    off();
    media?.removeEventListener?.('change', onMotion);
    object3d.removeFromParent();
    object3d.clear();
    ribbon.dispose();
    material.dispose();
    for (const mesh of [packets, markers]) {
      mesh.material.dispose();
      mesh.dispose();
    }
    cone.dispose();
    diamond.dispose();
    links = new Map();
    drawn = [];
    seen.clear();
  }

  return { object3d, update, pick, dispose };
}
