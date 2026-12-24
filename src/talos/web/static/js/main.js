// Wires the store, the stream, the panels and the 3D view. The panels work
// without the view: the scene modules are imported dynamically for that reason.

import { createStore } from './store.js';
import { connect } from './stream.js';
import { createApi } from './api.js';
import { byId, el, onPause, setText } from './ui/dom.js';
import { createShell } from './ui/shell.js';
import { createTopbar } from './ui/topbar.js';
import { createSensorPanel } from './ui/sensors.js';
import { createAlertPanel } from './ui/alerts.js';
import { createInspector } from './ui/inspector.js';
import { createFlowTable } from './ui/table.js';
import { createPlayback } from './ui/playback.js';
import { noFlowText } from './ui/format.js';

const store = createStore();
window.__talos = { store, stage: null, layout: null };

let paused = false;

const canvas = byId('scene');
const view = byId('view');
const layers = [];
let raycaster = null;
let insets = { left: 0, right: 0, top: 0, bottom: 0 };

/** Keep the camera's framed rectangle in the part of the canvas no panel covers. */
function frameView() {
  const { stage } = window.__talos;
  const width = canvas.clientWidth, height = canvas.clientHeight;
  if (!stage || !width || !height) return;
  const legend = byId('overlay').offsetHeight;
  // on a phone the strip sits above the view, not over it
  const strip = shell.narrow.matches ? 0 : byId('now-playing').offsetHeight;
  const top = insets.top + strip;
  const w = Math.max(width - insets.left - insets.right, 200);
  const h = Math.max(height - top - insets.bottom - legend, 150);
  stage.camera.setViewOffset(w, h, -insets.left, -top, width, height);
}

const shell = createShell({ onInsets: (next) => { insets = next; frameView(); } });

function focus(kind, id) {
  const { stage, layout } = window.__talos;
  if (!stage) return;
  if (kind === 'sensor') {
    const zone = layout.zone(id);
    if (zone) stage.focus(zone.center, Math.max(30, zone.radius * 4));
  } else {
    const at = layout.hostPosition(id);
    if (at) stage.focus(at, 30);
  }
}

function showInTable(ip) {
  store.setFilter({ text: `=${ip}` }); // = means this address, not every one that contains it
  shell.reveal('panel-flows');
}

createTopbar(store);
createSensorPanel(store, { onPick: (id) => { store.select('sensor', id); focus('sensor', id); } });
createAlertPanel(store);
createInspector(store, { onFocus: focus, showInTable });
createFlowTable(store);
createPlayback(store, {
  api: createApi(),
  shell,
  onReset: () => window.__talos.stage?.resetView(),
  onResize: frameView,
});

// Registered before the 3D layers, so the layout has forgotten every slot when
// they rebuild. The camera resets once they have, when there is something to frame.
store.on((type) => {
  if (type !== 'reset') return;
  const { stage, layout } = window.__talos;
  layout?.reset?.();
  queueMicrotask(() => stage?.resetView());
});

// Only live mode has a sensor to start: elsewhere the traffic comes from playback.
function renderEmpty() {
  const { mode, hosts, flows, sensors, lastDataAt, connected } = store.state;
  const live = mode === 'live';
  const box = byId('empty');
  box.hidden = hosts.size > 0 || flows.size > 0;
  if (box.hidden) return;
  const up = [...sensors.values()].some((s) => s.state === 'up');
  setText(byId('empty-title'), lastDataAt == null ? 'No data from talos web yet'
    : up || !live ? 'Waiting for the first flow' : 'No traffic yet');
  setText(byId('empty-text'), lastDataAt == null ? 'The page keeps trying to connect.'
    : !live ? noFlowText(mode, { connected })
      : up ? 'A sensor is running. A flow appears when its connection ends.'
        : 'No sensor is running. Start one, then point talos web at its directory:');
  byId('empty-commands').hidden = lastDataAt == null || !live || up;
  // with a sensor on screen the middle belongs to the view
  box.classList.toggle('aside', sensors.size > 0);
}
store.on(renderEmpty);
renderEmpty();

byId('reset').addEventListener('click', () => window.__talos.stage?.resetView());

const TURN = Math.PI / 16;
const CAMERA = {
  left: (stage) => stage.orbit(-TURN),
  right: (stage) => stage.orbit(TURN),
  in: (stage) => stage.zoom(0.8),
  out: (stage) => stage.zoom(1.25),
};
for (const button of document.querySelectorAll('button[data-camera]')) {
  button.addEventListener('click', () => {
    const { stage } = window.__talos;
    if (stage) CAMERA[button.dataset.camera](stage);
  });
}

// arrows orbit, Shift+arrows pan, + and - zoom; Tab is left alone, so nothing traps the keyboard
const ARROWS = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, 1], ArrowDown: [0, -1] };
canvas.addEventListener('keydown', (event) => {
  const { stage } = window.__talos;
  if (!stage || event.ctrlKey || event.metaKey || event.altKey) return;
  const arrow = ARROWS[event.key];
  if (arrow && event.shiftKey) stage.pan(...arrow);
  else if (arrow) stage.orbit(arrow[0] * TURN, arrow[1] * TURN / 2);
  else if (event.key === '+' || event.key === '=') stage.zoom(0.8);
  else if (event.key === '-' || event.key === '_') stage.zoom(1.25);
  else return;
  event.preventDefault();
});

onPause((next) => {
  paused = next;
  window.__talos.stage?.setPaused(paused);
  store.hold(paused); // every panel and the 3D layers read the same frozen copy
});

// a live sensor has no labels to show, so the legend does not offer them there
function renderLegend() {
  const live = store.state.mode === 'live';
  setText(byId('legend-attack'), live ? 'Attack: alert, drawn thicker' : 'Attack: alert or label, drawn thicker');
  byId('legend-benign').hidden = live;
}
store.on((type) => { if (type === 'snapshot') renderLegend(); });

document.addEventListener('keydown', (event) => {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  // single-key shortcuts only when no control has the focus (WCAG 2.1.4)
  const free = event.target === document.body || event.target === canvas;
  if (event.key === 'Escape') store.select(null);
  else if (!free) return;
  else if (event.key === '/') {
    event.preventDefault();
    shell.reveal('panel-flows');
    byId('f-text').focus();
  } else if (event.key === 'r' || event.key === 'R') window.__talos.stage?.resetView();
});

/** What is under the pointer: a host or sensor beats any flow line crossing it. */
function pickAt(clientX, clientY) {
  const { stage } = window.__talos;
  if (!raycaster) return null;
  const rect = canvas.getBoundingClientRect();
  stage.camera.updateMatrixWorld();
  raycaster.setFromCamera({
    x: ((clientX - rect.left) / rect.width) * 2 - 1,
    y: 1 - ((clientY - rect.top) / rect.height) * 2,
  }, stage.camera);
  const hits = layers.map((layer) => layer.pick?.(raycaster)).filter(Boolean);
  const rank = (hit) => (hit.kind === 'flow' ? 1 : 0);
  return hits.sort((a, b) => rank(a) - rank(b) || a.distance - b.distance)[0] ?? null;
}

// a press that moves is an orbit or a pan, not a pick
let press = null;
canvas.addEventListener('pointerdown', (e) => {
  press = e.isPrimary && e.button === 0 ? { x: e.clientX, y: e.clientY, far: false } : null;
});
canvas.addEventListener('pointermove', (e) => {
  if (press && Math.hypot(e.clientX - press.x, e.clientY - press.y) > 5) press.far = true;
});
canvas.addEventListener('pointercancel', () => { press = null; });
canvas.addEventListener('pointerup', (e) => {
  const { stage } = window.__talos;
  const picked = press && !press.far;
  press = null;
  if (!picked || !stage) return;
  const hit = pickAt(e.clientX, e.clientY);
  store.select(hit?.kind ?? null, hit?.id);
  if (hit) shell.reveal('panel-inspector');
});

function say(message) {
  const box = byId('view-message');
  box.hidden = false;
  box.append(el('span', { text: `${message} ` }));
}

async function startScene() {
  let stage, layout;
  try {
    const [stageModule, layoutModule] = await Promise.all([import('./scene/stage.js'), import('./scene/layout.js')]);
    layout = layoutModule.createLayout();
    stage = stageModule.createStage(canvas, { bounds: () => layout.bounds() });
  } catch (error) {
    console.error(error);
    canvas.hidden = true;
    // no view for the legend or the camera button to act on; "Reset all" still works
    document.querySelector('#overlay .legend').hidden = true;
    byId('reset').hidden = true;
    byId('camera-buttons').hidden = true;
    say(`${error.message} The lists and the flow table still work.`);
    return;
  }
  Object.assign(window.__talos, { stage, layout });
  stage.setPaused(paused);

  raycaster = new (await import('three')).Raycaster();
  // hosts first: it keeps the layout current for the layers after it
  for (const [name, factory] of [['hosts', 'createHostLayer'], ['flows', 'createFlowLayer'], ['sensors', 'createSensorLayer']]) {
    try {
      const module = await import(`./scene/${name}.js`);
      // flows age by the scene clock, which stands still while paused
      const layer = module[factory](store, layout, name === 'flows' ? { now: () => stage.time() } : {});
      stage.add(layer);
      layers.push(layer);
    } catch (error) {
      console.error(error);
      say(`The ${name} could not be drawn in 3D; they are still listed in the panels.`);
    }
  }
  // registered after the stage's own observer, so the offset is applied after its resize
  new ResizeObserver(frameView).observe(canvas);
  shell.insets();
  stage.start();
}

// layers subscribe before the first snapshot can arrive
startScene().finally(() => connect(store));
