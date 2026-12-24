// Renderer, camera, controls and the single animation loop.
//
// resetView() frames `options.bounds()`, or else the first layer that has a
// bounds() (the host layer does). Until the user moves the camera the view
// follows the bounds as the network grows.
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { PALETTE } from './palette.js';

const FOV = 40, AZIMUTH = 0.22, ELEVATION = 0.82, FILL = 0.96;
const CAPTION_PX = 60; // a sensor's name label keeps this size on screen, whatever the distance
const EASE_RATE = 6, REFRAME_SECONDS = 0.5;
const RATIOS = [2, 1.5, 1.25, 1, 0.75];
const SLOW = 1 / 30, FAST = 1 / 50, SLOW_WINDOWS = 2, FAST_WINDOWS = 5;

/**
 * Pixel ratio for this machine, judged on one-second averages of frame time: down
 * after two slow seconds, back up after five fast ones. A step up that turns out
 * slow doubles the wait before the next, so it cannot swing back and forth.
 */
export function createPixelGovernor(native) {
  const steps = [native, ...RATIOS.filter((r) => r < native)];
  let at = 0, time = 0, count = 0, slow = 0, fast = 0, wait = FAST_WINDOWS, raised = false;
  return {
    get ratio() { return steps[at]; },
    /** Feed one frame's seconds; returns the new ratio when it should change, else null. */
    sample(seconds) {
      if (!(seconds > 0 && seconds < 0.5)) return null;  // a pause or a stall says nothing about speed
      time += seconds;
      count++;
      if (time < 1) return null;
      const mean = time / count;
      time = count = 0;
      slow = mean > SLOW ? slow + 1 : 0;
      fast = mean < FAST ? fast + 1 : 0;
      if (slow >= SLOW_WINDOWS && at < steps.length - 1) {
        if (raised) wait *= 2;
        raised = false;
        slow = 0;
        return steps[++at];
      }
      if (fast >= wait && at > 0) {
        raised = true;
        fast = 0;
        return steps[--at];
      }
      return null;
    },
  };
}

/** Lines every 10 units, cut into 10-unit pieces: a single long line crossing behind the camera can be clipped away. */
function makeGround(half = 240, step = 10) {
  const points = [];
  for (let a = -half; a <= half; a += step) {
    for (let b = -half; b < half; b += step) points.push(a, -0.1, b, a, -0.1, b + step, b, -0.1, a, b + step, -0.1, a);
  }
  return new THREE.LineSegments(
    new THREE.BufferGeometry().setAttribute('position', new THREE.Float32BufferAttribute(points, 3)),
    new THREE.LineBasicMaterial({ color: PALETTE.line, transparent: true, opacity: 0.45, depthWrite: false }));
}

export function createStage(canvas, options = {}) {
  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true });
  } catch (cause) {
    throw new Error('The 3D view needs WebGL, which this browser or graphics driver did not provide. '
      + 'Turn on hardware acceleration or try another browser.', { cause });
  }

  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  const scene = new THREE.Scene();
  scene.background = new THREE.Color(PALETTE.bg);
  const sun = new THREE.DirectionalLight(0xffffff, 1.4);
  sun.position.set(0.4, 1, 0.7);
  scene.add(new THREE.HemisphereLight(0xffffff, PALETTE.panel, 1.8), sun);

  // Quiet ground: sparse hairlines, just enough to read height and distance.
  const ground = makeGround();
  scene.add(ground);

  const camera = new THREE.PerspectiveCamera(FOV, 1, 0.5, 4000);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = !reduced.matches;
  controls.dampingFactor = 0.12;
  controls.screenSpacePanning = false;  // panning slides over the ground, never through it
  controls.minPolarAngle = 0.05;
  controls.maxPolarAngle = Math.PI * 0.46;
  controls.minDistance = 8;
  controls.maxDistance = 600;

  const layers = new Set();
  let frame = 0, frames = 0, last = null, elapsed = 0, sinceFrame = 0;
  let running = false, lost = false, disposed = false;
  let follow = true, framed = '', goal = null, held = false;
  let frozenAt = null; // scene seconds while paused, else null
  let native = 0, governor = null;

  const boundsNow = () => (options.bounds?.() ?? [...layers].find((l) => l.bounds)?.bounds());

  /** Camera position and target that fit the box from the fixed three-quarter angle. */
  function viewOf({ min, max, captions = [], outline = [] }) {
    const back = new THREE.Vector3(
      Math.sin(AZIMUTH) * Math.cos(ELEVATION), Math.sin(ELEVATION), Math.cos(AZIMUTH) * Math.cos(ELEVATION));
    const right = new THREE.Vector3(Math.cos(AZIMUTH), 0, -Math.sin(AZIMUTH));
    const up = new THREE.Vector3().crossVectors(back, right);
    const tanV = Math.tan(THREE.MathUtils.degToRad(FOV / 2)) * FILL;
    const tanH = tanV * camera.aspect;
    const corners = [];
    for (const x of [min.x, max.x]) {
      for (const y of [min.y, max.y]) for (const z of [min.z, max.z]) corners.push(new THREE.Vector3(x, y, z));
    }
    // [point, share of the view its label takes above it, and below it]: raised hosts carry
    // labels above, and a plate's network label hangs under its front edge
    const height = camera.view?.enabled ? camera.view.fullHeight : canvas.clientHeight;
    const label = Math.min(tanV * 0.6, (2 * tanV * CAPTION_PX) / Math.max(1, height));
    const framedPoints = outline.length
      ? outline.map((p) => [new THREE.Vector3(p.x, p.y, p.z), p.y > 0 ? label * 1.1 : 0, p.y > 0 ? 0 : label * 0.75])
      : corners.map((c) => [c, 0, 0]);
    const points = [...framedPoints,
      ...captions.map((c) => [new THREE.Vector3(c.x, c.y, c.z), label, 0])];
    const target = new THREE.Vector3((min.x + max.x) / 2, 0, (min.z + max.z) / 2);
    let distance = 0;
    // Perspective makes the near edge larger, so re-centre on the projected extents.
    for (let pass = 0; pass < 4; pass++) {
      const local = points.map(([c, above, below]) => [c.clone().sub(target), above, below]);
      distance = Math.max(controls.minDistance, ...local.map(([p, above, below]) => p.dot(back)
        + Math.max(Math.abs(p.dot(right)) / tanH, p.dot(up) / (tanV - above), -p.dot(up) / (tanV - below))));
      const onUp = ([p]) => p.dot(up) / (distance - p.dot(back));
      const top = Math.max(...local.map((l) => onUp(l) + l[1]));
      const bottom = Math.min(...local.map((l) => onUp(l) - l[2]));
      const xs = local.map(([p]) => p.dot(right) / (distance - p.dot(back)));
      const midY = ((top + bottom) / 2) * distance;
      const midX = ((Math.min(...xs) + Math.max(...xs)) / 2) * distance;
      target.addScaledVector(right, midX);
      // Shift along the ground, which appears foreshortened by sin(elevation).
      target.x -= (Math.sin(AZIMUTH) * midY) / Math.sin(ELEVATION);
      target.z -= (Math.cos(AZIMUTH) * midY) / Math.sin(ELEVATION);
    }
    return { target, position: target.clone().addScaledVector(back, distance), distance };
  }

  function moveTo(target, position) {
    if (reduced.matches || !running) {
      goal = null;
      controls.target.copy(target);
      camera.position.copy(position);
      controls.update();
    } else {
      goal = { target, position };
    }
  }

  function frameBounds(bounds) {
    const view = viewOf(bounds);
    controls.maxDistance = Math.max(200, view.distance * 2.5);
    moveTo(view.target, view.position);
  }

  function refit() {
    const bounds = boundsNow();
    if (!bounds) return;
    const key = [bounds.min.x, bounds.max.x, bounds.min.z, bounds.max.z].map(Math.round).join() + camera.aspect;
    if (key === framed) return;
    framed = key;
    frameBounds(bounds);
  }

  function resetView() {
    follow = true;
    framed = '';
    // While frames are drawn, frame on the next one: on a reset the new hosts are not placed yet.
    if (frame) sinceFrame = REFRAME_SECONDS;
    else refit();
  }

  function focus(position, distance = 30) {
    follow = false;
    const target = new THREE.Vector3(position.x, position.y, position.z);
    const direction = camera.position.clone().sub(controls.target).normalize();
    moveTo(target, target.clone().addScaledVector(direction, distance));
  }

  /** Move the camera by hand, from a key or a button: it stops following, as after a drag. */
  function steer(change) {
    goal = null;
    follow = false;
    const offset = camera.position.clone().sub(controls.target);
    const sphere = new THREE.Spherical().setFromVector3(offset);
    change(sphere);
    sphere.phi = THREE.MathUtils.clamp(sphere.phi, controls.minPolarAngle, controls.maxPolarAngle);
    sphere.radius = THREE.MathUtils.clamp(sphere.radius, controls.minDistance, controls.maxDistance);
    camera.position.copy(controls.target).add(offset.setFromSpherical(sphere));
    controls.update();
    if (!frame && !lost) renderer.render(scene, camera);
  }

  /** Radians; positive `right` turns the viewpoint right, positive `up` lifts it. */
  const orbit = (right, up = 0) => steer((s) => { s.theta += right; s.phi -= up; });

  /** Below 1 goes closer. */
  const zoom = (factor) => steer((s) => { s.radius *= factor; });

  /** Slide over the ground: -1, 0 or 1 to the right and forward, a step that grows with distance. */
  function pan(right, forward) {
    const step = camera.position.distanceTo(controls.target) * 0.08;
    const across = new THREE.Vector3().setFromMatrixColumn(camera.matrix, 0).setY(0).normalize();
    const ahead = new THREE.Vector3().crossVectors(camera.up, across);
    const move = across.multiplyScalar(right * step).add(ahead.multiplyScalar(forward * step));
    goal = null;
    controls.target.add(move);
    camera.position.add(move);
    steer(() => {});
  }

  const time = () => frozenAt ?? performance.now() / 1000;

  function setPaused(paused) {
    if (paused === (frozenAt !== null)) return;
    frozenAt = paused ? performance.now() / 1000 : null;
  }

  function resize() {
    const width = canvas.clientWidth, height = canvas.clientHeight;
    if (!width || !height) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (dpr !== native) {
      native = dpr;
      governor = createPixelGovernor(dpr);
    }
    renderer.setPixelRatio(reduced.matches ? native : governor.ratio);
    renderer.setSize(width, height, false);
    // A view offset (the UI framing the part no panel covers) fixes the aspect to
    // that part; overwriting it with the canvas aspect would squash the picture.
    const view = camera.view?.enabled ? camera.view : null;
    camera.aspect = view ? view.fullWidth / view.fullHeight : width / height;
    camera.updateProjectionMatrix();
    if (follow) refit();
    if (!running && !lost) renderer.render(scene, camera);
  }

  function tick(now) {
    // Requested first so that a layer that throws cannot end the loop.
    frame = requestAnimationFrame(tick);
    const real = last === null ? 0 : (now - last) / 1000;
    const dt = Math.min(0.1, real);
    last = now;
    // paused: the layers get no time, so packets, sweeps and pulses stand still; the camera still moves
    const step = frozenAt === null ? dt : 0;
    elapsed += step;
    sinceFrame += dt;
    if (follow && !held && sinceFrame >= REFRAME_SECONDS) {
      sinceFrame = 0;
      refit();
    }
    if (goal) {
      const k = 1 - Math.exp(-EASE_RATE * dt);
      controls.target.lerp(goal.target, k);
      camera.position.lerp(goal.position, k);
      if (camera.position.distanceTo(goal.position) < 0.05) goal = null;
    }
    controls.update();
    for (const layer of layers) layer.update(step, elapsed);
    // Changing the ratio clears the canvas, so it happens just before drawing: no blank frame.
    // A step redraws the whole picture at another sharpness, which is a change by itself:
    // none with reduced motion or while paused.
    const ratio = !reduced.matches && frozenAt === null && governor?.sample(real);
    if (ratio) renderer.setPixelRatio(ratio);
    renderer.render(scene, camera);
    frames++;
  }

  function pause() {
    cancelAnimationFrame(frame);
    frame = 0;
    last = null;
  }

  function resume() {
    if (running && !frame && !lost && !document.hidden) frame = requestAnimationFrame(tick);
  }

  const onVisibility = () => (document.hidden ? pause() : resume());
  const onLost = (event) => { event.preventDefault(); lost = true; pause(); };
  const onRestored = () => { lost = false; resize(); resume(); };
  // Only a camera that actually moves under the hand ends the following: a click picking a host does not.
  const onStart = () => { held = true; goal = null; };
  const onEnd = () => { held = false; };
  const onChange = () => { if (held) follow = false; };
  const onMotion = () => { controls.enableDamping = !reduced.matches; resize(); };

  document.addEventListener('visibilitychange', onVisibility);
  canvas.addEventListener('webglcontextlost', onLost);
  canvas.addEventListener('webglcontextrestored', onRestored);
  reduced.addEventListener('change', onMotion);
  controls.addEventListener('start', onStart);
  controls.addEventListener('change', onChange);
  controls.addEventListener('end', onEnd);
  const observer = new ResizeObserver(resize);
  observer.observe(canvas);
  resize();

  return {
    scene,
    camera,
    controls,
    add(layer) {
      layers.add(layer);
      scene.add(layer.object3d);
      if (follow) refit();
    },
    remove(layer) {
      layers.delete(layer);
      scene.remove(layer.object3d);
    },
    focus,
    resetView,
    resize,
    orbit,
    pan,
    zoom,
    setPaused,
    time,
    start() {
      if (disposed) return;
      running = true;
      resume();
    },
    stop() {
      running = false;
      pause();
    },
    info() {
      const { memory, render, programs } = renderer.info;
      return {
        geometries: memory.geometries, textures: memory.textures, programs: programs?.length ?? 0,
        calls: render.calls, triangles: render.triangles, frames, running: frame !== 0,
        contextLost: lost, layers: layers.size, pixelRatio: renderer.getPixelRatio(),
      };
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      running = false;
      pause();
      observer.disconnect();
      document.removeEventListener('visibilitychange', onVisibility);
      canvas.removeEventListener('webglcontextlost', onLost);
      canvas.removeEventListener('webglcontextrestored', onRestored);
      reduced.removeEventListener('change', onMotion);
      controls.dispose();
      for (const layer of layers) {
        scene.remove(layer.object3d);
        layer.dispose();
      }
      layers.clear();
      ground.geometry.dispose();
      ground.material.dispose();
      renderer.dispose();
    },
  };
}
