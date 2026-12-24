// Hosts: cubes on a plate are internal, octahedra on the arc are external.
// An alerting host is attack-toned AND ringed AND marked "!" in its label.
// An attacker carries a downward spike above it, and roles are written in labels.
//
// This layer keeps the layout current: it calls layout.update() as soon as the
// store changes, so layers subscribed after it already see the new positions.
import * as THREE from 'three';
import { PALETTE } from './palette.js';
import { captionHeight } from './layout.js';

const MAX_HOSTS = 400, MAX_LABELS = 12;
// Label canvas in CSS px (drawn at 2x). Wide enough for a full IPv6 address.
const LABEL_W = 300, LABEL_H = 20;
const LIFTS = [20, -20, 40, -40, 60];  // px above the host anchor, tried in turn
const ALERT_ROOM = 18;        // px kept clear around an alerting or selected host
const BOX = 0.68;             // edge of an internal host at scale 1, in world units
const MIN_PX = 6.5, MAX_ZOOM = 2;   // hosts grow as the camera backs off, up to what the spacing can take

export const hostScale = (bytes) => (bytes > 0 ? Math.min(1.15, 0.75 + 0.06 * Math.log10(1 + bytes)) : 0.75);

/** Factor that keeps a host about MIN_PX wide, in steps of 0.1 so it does not rebuild every frame. */
export const zoomFor = (pxPerUnit) =>
  (pxPerUnit > 0 ? Math.round(Math.min(MAX_ZOOM, Math.max(1, MIN_PX / (BOX * pxPerUnit))) * 10) / 10 : 1);

const ROLES = new Set(['attacker', 'victim', 'benign user']);
const roleIn = (roles, ip) => {
  const role = roles?.get?.(ip);
  return ROLES.has(role) ? role : null;
};

export function labelText(host, role) {
  // control characters from the wire would break or hide the line
  const ip = String(host.ip).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '\ufffd');
  return `${host.alerts > 0 ? '! ' : ''}${role ? `${role} ` : ''}${ip}`;
}

/**
 * Who gets a label: the selection, then alerting hosts, then attackers and victims, then the busiest.
 * Attackers and victims take turns, so neither side of an attack fills every label.
 */
export function labelOrder(hosts, selected, limit = MAX_LABELS, roles = null) {
  const sorted = [...hosts].sort((a, b) => b.alerts - a.alerts || b.bytes - a.bytes || (a.ip < b.ip ? -1 : 1));
  const taken = new Map();  // how many of each kind came before
  const keyed = sorted.map((host) => {
    const role = roles?.get?.(host.ip);
    const cast = role === 'attacker' || role === 'victim';
    const rank = host.ip === selected ? 0 : (host.alerts > 0 ? 1 : 3) + (cast ? 0 : 1);
    const kind = `${rank}${role}`, turn = cast ? taken.get(kind) ?? 0 : 0;
    taken.set(kind, turn + 1);
    return { host, rank, turn };
  });
  keyed.sort((a, b) => a.rank - b.rank || a.turn - b.turn);  // stable, so ties keep the order above
  return keyed.slice(0, limit).map((k) => k.host);
}

function instanced(geometry, material, group) {
  const mesh = new THREE.InstancedMesh(geometry, material, MAX_HOSTS);
  mesh.count = 0;
  mesh.frustumCulled = false;
  group.add(mesh);
  return mesh;
}

function makeLabel(group) {
  const canvas = document.createElement('canvas');
  canvas.width = LABEL_W * 2;
  canvas.height = LABEL_H * 2;
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.minFilter = THREE.LinearFilter;
  texture.generateMipmaps = false;
  const sprite = new THREE.Sprite(new THREE.SpriteMaterial(
    { map: texture, transparent: true, depthTest: false, depthWrite: false, sizeAttenuation: false }));
  sprite.renderOrder = 10;
  sprite.visible = false;
  group.add(sprite);
  return { canvas, texture, sprite, key: '', width: 0, ip: null };
}

const css = (hex) => `#${hex.toString(16).padStart(6, '0')}`;

function draw(label, host, role, selected) {
  const alerting = host.alerts > 0;
  const text = labelText(host, role);
  const key = `${text}|${selected}`;
  if (label.key === key) return;
  label.key = key;
  const ctx = label.canvas.getContext('2d');
  ctx.setTransform(2, 0, 0, 2, 0, 0);
  ctx.clearRect(0, 0, LABEL_W, LABEL_H);
  ctx.font = `${alerting || selected ? '600 ' : ''}12px system-ui, sans-serif`;
  label.width = Math.min(LABEL_W, Math.ceil(ctx.measureText(text).width) + 12);
  const left = (LABEL_W - label.width) / 2;
  ctx.fillStyle = css(selected ? PALETTE.text : PALETTE.panel);
  ctx.fillRect(left, 1, label.width, LABEL_H - 2);
  ctx.strokeStyle = css(alerting ? PALETTE.attack : selected ? PALETTE.text : PALETTE.line);
  ctx.lineWidth = alerting ? 2 : 1;
  ctx.strokeRect(left + 1, 2, label.width - 2, LABEL_H - 4);
  ctx.fillStyle = css(selected ? PALETTE.bg : PALETTE.text);
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText(text, LABEL_W / 2, LABEL_H / 2 + 0.5, LABEL_W - 12);
  label.texture.needsUpdate = true;
}

export function createHostLayer(store, layout) {
  const object3d = new THREE.Group();
  const lit = () => new THREE.MeshLambertMaterial({ color: 0xffffff });
  const inner = instanced(new THREE.BoxGeometry(BOX, BOX, BOX), lit(), object3d);
  const outer = instanced(new THREE.OctahedronGeometry(0.65), lit(), object3d);
  // Flat ring around alerting hosts: the cue that does not depend on colour.
  const ringGeometry = new THREE.TorusGeometry(1, 0.09, 6, 40).rotateX(Math.PI / 2);
  const rings = instanced(ringGeometry, new THREE.MeshBasicMaterial({ color: PALETTE.attack }), object3d);

  // Downward spike over attackers: a shape, so it reads without colour.
  const spikes = instanced(new THREE.ConeGeometry(0.55, 0.9, 4).rotateX(Math.PI),
    new THREE.MeshBasicMaterial({ color: PALETTE.text }), object3d);

  const marker = new THREE.Mesh(
    new THREE.TorusGeometry(1, 0.06, 6, 48).rotateX(Math.PI / 2),
    new THREE.MeshBasicMaterial({ color: PALETTE.text }));
  const cageSource = new THREE.BoxGeometry(1, 1, 1);
  const cage = new THREE.LineSegments(new THREE.EdgesGeometry(cageSource),
    new THREE.LineBasicMaterial({ color: PALETTE.text }));
  cageSource.dispose();
  marker.add(cage);
  marker.visible = false;
  object3d.add(marker);

  // Drop lines give the floating external hosts a readable place on the ground.
  const stemPoints = new THREE.BufferAttribute(new Float32Array(MAX_HOSTS * 6), 3);
  const stems = new THREE.LineSegments(new THREE.BufferGeometry().setAttribute('position', stemPoints),
    new THREE.LineBasicMaterial({ color: PALETTE.muted, transparent: true, opacity: 0.35 }));
  stems.frustumCulled = false;
  object3d.add(stems);

  const labels = Array.from({ length: MAX_LABELS }, () => makeLabel(object3d));
  const ids = new Map([[inner, []], [outer, []]]);
  const matrix = new THREE.Matrix4();
  const color = new THREE.Color();
  const size = new THREE.Vector2();
  const projected = new THREE.Vector3();
  for (const mesh of ids.keys()) mesh.setColorAt(0, color);
  let dirty = true, camera = null, zoom = 1, centre = null, seenView = '', seenCaptions = '';

  // The only way a layer learns the camera and viewport, needed to place labels.
  inner.onBeforeRender = (renderer, scene, activeCamera) => {
    camera = activeCamera;
    renderer.getSize(size);
  };

  const sync = () => layout.update(store.state.sensors, store.state.hosts, store.state.roles);

  /** Forget everything drawn, keeping the buffers and textures for the next picture. */
  function clear() {
    for (const list of ids.values()) list.length = 0;
    for (const mesh of [inner, outer, rings, spikes]) mesh.count = 0;
    stems.geometry.setDrawRange(0, 0);
    marker.visible = false;
    for (const label of labels) {
      label.ip = null;
      label.key = '';
      label.sprite.visible = false;
    }
  }

  const off = store.on((type) => {
    if (type === 'reset') clear();
    else if (type === 'snapshot' || type === 'flows' || type === 'sensors') sync();
    else if (type !== 'selection' && type !== 'playback') return;
    dirty = true;  // roles arrive with playback; the frame loop redraws
  });
  sync();

  const place = (mesh, index, p, sx, sy = sx) => {
    matrix.makeScale(sx, sy, sx).setPosition(p.x, p.y, p.z);
    mesh.setMatrixAt(index, matrix);
  };

  function rebuild() {
    const { hosts, selection, roles } = store.state;
    const selected = selection?.kind === 'host' ? selection.id : null;
    const placed = [];
    let ringCount = 0, stemCount = 0, spikeCount = 0;
    for (const list of ids.values()) list.length = 0;
    marker.visible = false;
    for (const host of hosts.values()) {
      const p = layout.hostPosition(host.ip);
      if (!p || placed.length >= MAX_HOSTS) continue;
      placed.push(host);
      const mesh = host.internal ? inner : outer;
      const index = ids.get(mesh).push(host.ip) - 1;
      const scale = hostScale(host.bytes) * zoom;
      place(mesh, index, p, scale);
      if (roleIn(roles, host.ip) === 'attacker') {
        place(spikes, spikeCount++, { x: p.x, y: p.y + 0.6 * scale + 0.55 * zoom, z: p.z }, zoom);
      }
      mesh.setColorAt(index, color.setHex(host.alerts > 0 ? PALETTE.attack : PALETTE.unscored));
      if (host.alerts > 0) place(rings, ringCount++, p, 0.4 * zoom + 0.5 * scale, zoom);
      if (!host.internal) {
        stemPoints.setXYZ(stemCount * 2, p.x, 0, p.z);
        stemPoints.setXYZ(stemCount * 2 + 1, p.x, p.y, p.z);
        stemCount++;
      }
      if (host.ip === selected) {
        const radius = 0.75 + 0.55 * scale;
        marker.position.set(p.x, p.y, p.z);
        marker.scale.setScalar(radius);
        cage.scale.setScalar((1.25 * scale) / radius);
        marker.visible = true;
      }
    }
    for (const [mesh, list] of ids) {
      mesh.count = list.length;
      mesh.instanceMatrix.needsUpdate = true;
      mesh.instanceColor.needsUpdate = true;
      mesh.computeBoundingSphere();
    }
    rings.count = ringCount;
    rings.instanceMatrix.needsUpdate = true;
    spikes.count = spikeCount;
    spikes.instanceMatrix.needsUpdate = true;
    stems.geometry.setDrawRange(0, stemCount * 2);
    stemPoints.needsUpdate = true;

    const order = labelOrder(placed, selected, MAX_LABELS, roles);
    labels.forEach((label, i) => {
      const host = order[i];
      label.ip = host?.ip ?? null;
      if (!host) return;
      const role = roleIn(roles, host.ip);
      draw(label, host, role, host.ip === selected);
      const p = layout.hostPosition(host.ip);
      const above = 0.5 * hostScale(host.bytes) * zoom + (role === 'attacker' ? 1.1 * zoom : 0);
      label.sprite.position.set(p.x, p.y + above, p.z);
    });
  }

  /** CSS px of screen height the field of view spans: the view offset's, when the panels set one. */
  const viewHeight = () => (camera?.view?.enabled ? camera.view.fullHeight : size.y);

  /** Redo the zoom when the camera has moved; true when anything on screen may have shifted. */
  function viewChanged() {
    if (!camera) return false;
    camera.updateMatrixWorld();
    const key = `${camera.matrixWorld.elements.join()}|${camera.projectionMatrix.elements.join()}|${size.x}x${size.y}`;
    if (key === seenView) return false;
    seenView = key;
    centre ??= new THREE.Vector3();
    const { center } = layout.bounds();
    const distance = camera.position.distanceTo(centre.set(center.x, center.y, center.z));
    const tan = Math.tan(THREE.MathUtils.degToRad(camera.fov / 2));
    const next = zoomFor(viewHeight() / (2 * tan * Math.max(1, distance)));
    if (next !== zoom) {
      zoom = next;
      dirty = true;
    }
    return true;
  }

  /** Where a world point lands, in CSS px; null behind the camera. */
  function onScreen(x, y, z) {
    projected.set(x, y, z).project(camera);
    return projected.z < 1 ? { x: ((projected.x + 1) / 2) * size.x, y: ((1 - projected.y) / 2) * size.y } : null;
  }

  /** World scale per CSS px for a sprite that ignores distance; 0 before the first frame. */
  const spriteUnit = () => {
    const high = viewHeight();
    return camera && high ? (2 * Math.tan(THREE.MathUtils.degToRad(camera.fov / 2))) / high : 0;
  };

  /**
   * Screen boxes of the sensor layer's captions, read from its sprites: that layer stacks them
   * apart, so where they are is not where the layout alone would put them.
   */
  function captionBoxes() {
    const unit = spriteUnit();
    const boxes = [];
    if (!unit) return boxes;
    object3d.parent?.getObjectByName('sensors')?.traverse((sprite) => {
      if (!sprite.isSprite || !sprite.visible) return;
      const at = onScreen(sprite.position.x, sprite.position.y, sprite.position.z);
      if (!at) return;
      const width = sprite.scale.x / unit, height = sprite.scale.y / unit;
      boxes.push({ x: Math.round(at.x + (0.5 - sprite.center.x) * width),
        y: Math.round(at.y - (0.5 - sprite.center.y) * height), width: Math.round(width), height: Math.round(height) });
    });
    return boxes;
  }

  /** Screen boxes labels must stay off: the sensors with their captions, and hosts that matter. */
  function obstacles() {
    const boxes = captionBoxes();
    // The view offset starts below the top bar and the now-playing strip: nothing is read under them.
    const covered = camera.view?.enabled ? -camera.view.offsetY : 0;
    if (covered > 0) boxes.push({ x: size.x / 2, y: covered / 2, width: size.x * 2, height: covered });
    for (const id of store.state.sensors.keys()) {
      const at = layout.sensorPosition(id), zone = layout.zone(id);
      if (!at) continue;
      // the mast, from the plate up to where its name hangs
      const base = onScreen(at.x, 0, at.z), top = onScreen(at.x, captionHeight(zone.radius), at.z);
      if (base && top) boxes.push({ x: base.x, y: (base.y + top.y) / 2, width: 60, height: base.y - top.y });
    }
    const selected = store.state.selection?.id;
    for (const host of store.state.hosts.values()) {
      const p = (host.alerts > 0 || host.ip === selected) && layout.hostPosition(host.ip);
      const s = p && onScreen(p.x, p.y, p.z);
      if (s) boxes.push({ ...s, width: ALERT_ROOM, height: ALERT_ROOM });
    }
    return boxes;
  }

  /** Greedy, in priority order: a label that fits nowhere is hidden, except the selection's. */
  function declutter() {
    const unit = spriteUnit();
    const taken = unit ? obstacles() : [];
    const selected = store.state.selection?.id;
    for (const label of labels) {
      const { sprite } = label;
      sprite.visible = label.ip !== null;
      if (!sprite.visible || !unit) continue;
      sprite.scale.set(LABEL_W * unit, LABEL_H * unit, 1);
      const at = onScreen(sprite.position.x, sprite.position.y, sprite.position.z);
      const fits = (lift) => taken.every((r) => Math.abs(r.x - at.x) * 2 >= r.width + label.width + 4
        || Math.abs(r.y - (at.y - lift)) * 2 >= r.height + LABEL_H);
      const lift = at ? LIFTS.find(fits) ?? (label.ip === selected ? LIFTS[0] : undefined) : undefined;
      sprite.visible = lift !== undefined;
      if (!sprite.visible) continue;
      taken.push({ x: at.x, y: at.y - lift, width: label.width, height: LABEL_H });
      sprite.center.set(0.5, 0.5 - lift / LABEL_H);
    }
  }

  return {
    object3d,
    bounds: () => layout.bounds(),
    update() {
      const moved = viewChanged();
      const changed = dirty;
      if (dirty) {
        dirty = false;
        rebuild();
      }
      // placing labels walks every host: only when the picture, the camera or a caption changed
      const captions = JSON.stringify(captionBoxes());
      if (changed || moved || captions !== seenCaptions) declutter();
      seenCaptions = captions;
    },
    pick(raycaster) {
      const [hit] = raycaster.intersectObjects([inner, outer], false);
      return hit ? { kind: 'host', id: ids.get(hit.object)[hit.instanceId], distance: hit.distance } : null;
    },
    dispose() {
      off();
      for (const mesh of [inner, outer, rings, spikes]) mesh.dispose();
      for (const item of [inner, outer, rings, spikes, marker, cage, stems]) {
        item.geometry.dispose();
        item.material.dispose();
      }
      for (const { texture, sprite } of labels) {
        texture.dispose();
        sprite.material.dispose();
      }
      object3d.clear();
    },
  };
}
