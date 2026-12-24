import { askForDetails, byId, el, liveRegion, onPause, reconcile, setText, throttle } from './dom.js';
import { NA, age, clean, noSensorText, number, percent, verdictSourceLine } from './format.js';

const FIELDS = [['where', 'Host, interface'], ['networks', 'Networks'], ['tools', 'Tools'],
  ['beat', 'Heartbeat'], ['flows', 'Flows seen'], ['loss', 'Capture loss']];

const SAY_GAP_MS = 5000; // a flapping sensor is not announced more often than this
const UNWATCHED_MAX = 50;
const CHANGE_WORDS = { up: 'is up again', stale: 'is stale: no recent heartbeat', down: 'is down' };

function stateWords(sensor, connected) {
  const word = {
    up: { demo: 'Simulated, running', replay: 'Replaying' }[sensor.kind] || 'Operating',
    stale: 'Stale, no recent heartbeat',
    down: 'Down, stopped or never started',
  }[sensor.state] || 'State unknown';
  return connected ? word : `Unknown now. Last report: ${word.toLowerCase()}`;
}

function create(onPick) {
  return (sensor) => {
    const facts = FIELDS.map(([name, label]) =>
      el('span', { class: 'fact' }, el('span', { class: 'k', text: label }), el('span', { class: 'v', 'data-f': name })));
    const button = el('button', { type: 'button', class: 'card', onclick: () => onPick(sensor.id) },
      el('span', { class: 'card-name', 'data-f': 'name' }),
      el('span', { class: 'state', 'data-f': 'state' }),
      ...facts,
      el('span', { class: 'note', 'data-f': 'message' }));
    return el('li', {}, button);
  };
}

export function createSensorPanel(store, { onPick }) {
  const list = byId('sensor-list');
  const none = byId('sensor-none');
  let skew = 0; // server clock minus ours

  function update(li, sensor) {
    const { state } = store;
    const f = (name) => li.querySelector(`[data-f="${name}"]`);
    const card = li.firstChild;
    card.dataset.state = state.connected ? sensor.state : 'stale';
    const selected = state.selection?.kind === 'sensor' && state.selection.id === sensor.id;
    card.setAttribute('aria-pressed', String(selected));
    const all = (items, none) => (items?.length ? items.map((x) => clean(x, 80)).join(', ') : none);
    setText(f('name'), clean(sensor.name || sensor.id, 200));
    setText(f('state'), stateWords(sensor, state.connected));
    setText(f('where'), [sensor.host, sensor.interface].filter(Boolean).map((x) => clean(x, 120)).join(', ') || NA);
    setText(f('networks'), all(sensor.networks, 'none declared'));
    setText(f('tools'), all(sensor.tools, 'none'));
    setText(f('beat'), age(sensor.last_seen == null ? null : Date.now() / 1000 + skew - sensor.last_seen));
    setText(f('flows'), number(sensor.flows_total));
    setText(f('loss'), percent(sensor.capture_loss));
    setText(f('message'), clean(sensor.message));
  }

  const live = liveRegion();
  const told = new Map(); // sensor id -> {state, at}: what the person was last told
  let paused = false;

  /** Say each change of a sensor's state once. The first state seen is not a change. */
  function announce() {
    const now = Date.now();
    const words = [];
    for (const sensor of store.state.sensors.values()) {
      const last = told.get(sensor.id);
      if (!last) told.set(sensor.id, { state: sensor.state, at: -Infinity });
      else if (last.state !== sensor.state && now - last.at >= SAY_GAP_MS && CHANGE_WORDS[sensor.state]) {
        const kind = sensor.kind === 'demo' ? 'Simulated sensor' : 'Sensor';
        words.push(`${kind} ${clean(sensor.name || sensor.id, 80)} ${CHANGE_WORDS[sensor.state]}.`);
        told.set(sensor.id, { state: sensor.state, at: now });
      }
    }
    if (words.length) live.textContent = words.join(' ');
  }

  // internal hosts in no sensor's networks: the 3D view shows them, this is the same in words
  const unwatched = el('p', { class: 'unwatched', hidden: '' });
  const unwatchedHosts = el('span', {});
  const more = el('button', { type: 'button', onclick: () => { expanded = !expanded; render(); } });
  unwatched.append(el('span', { class: 'k', text: 'Not watched:' }), unwatchedHosts, more);
  byId('sensor-scroll').insertBefore(unwatched, list); // above the cards, where it is seen
  let expanded = false;

  const hostButton = (ip) => el('button', { type: 'button', onclick: () => { store.select('host', ip); askForDetails(); } });
  function hostUpdate(button, ip) {
    setText(button, clean(ip, 64));
    const picked = store.state.selection?.kind === 'host' && store.state.selection.id === ip;
    button.setAttribute('aria-pressed', String(picked));
  }

  function renderUnwatched() {
    const ips = [...store.state.hosts.values()].filter((h) => h.internal && h.sensor == null).map((h) => h.ip).sort();
    unwatched.hidden = !ips.length;
    const rest = ips.length - 1;
    more.hidden = rest < 1;
    setText(more, expanded ? 'show fewer' : `and ${number(rest)} more`);
    more.setAttribute('aria-expanded', String(expanded));
    const listed = ips.slice(0, expanded ? UNWATCHED_MAX : 1);
    reconcile(unwatchedHosts, byId('sensor-scroll'), listed, (ip) => ip, hostButton, hostUpdate);
  }

  const render = throttle(() => {
    announce();
    renderUnwatched();
    const sensors = [...store.state.sensors.values()];
    none.hidden = sensors.length > 0;
    if (!sensors.length) {
      const { mode } = store.state;
      const key = String(mode);
      if (none.dataset.mode !== key) {
        none.dataset.mode = key;
        none.replaceChildren(noSensorText(mode), ...(mode === 'live'
          ? [' Start one with ', el('code', { text: 'talos sensor --iface IFACE --out DIR' }),
            ', then ', el('code', { text: 'talos web --logs DIR' }), '.'] : []));
      }
    }
    reconcile(list, byId('sensor-scroll'), sensors, (s) => s.id, create(onPick), update);
    setText(byId('sensor-count'), sensors.length ? String(sensors.length) : '');
    setText(byId('verdict-source'), verdictSourceLine(store.state));
    for (const layer of ['l1', 'l2']) {
      const info = store.state.engine?.[layer];
      setText(byId(`engine-${layer}`), !info ? 'unknown' : info.state === 'not_built' ? 'not built yet' : info.state);
      byId(`engine-${layer}-note`).textContent = info?.note || '';
      byId(`engine-${layer}`).title = info?.note || '';
    }
  }, 100);

  onPause((next) => { paused = next; });
  store.on((type, payload) => {
    if (type === 'reset') { // a new run: its sensors' states are news to nobody
      told.clear();
      expanded = false;
      live.textContent = '';
    }
    if (type === 'snapshot' && payload.now != null) skew = payload.now - Date.now() / 1000;
    if (type !== 'filter' && type !== 'stats') render();
  });
  setInterval(() => { if (!paused) render(); }, 1000); // heartbeat age keeps counting when nothing arrives
  render();
}
