import { byId, el, setText, throttle } from './dom.js';
import { NA, bytes, clean, dateTime, endpoint, number, percent, roleOf, seconds, verdictParts } from './format.js';

const WORDS = { host: 'Host', flow: 'Flow', sensor: 'Sensor' };
function hostWhere(host) {
  if (!host.internal) return 'External, outside the internal networks';
  return host.sensor == null ? 'On an internal network that nothing watches' : 'Inside a monitored network';
}
// from the playback setup, so it is worded as given and never as found
const role = (state, ip, sensor) => {
  const given = roleOf(state.roles, ip, sensor);
  return given ? `${given}, set by the playback setup` : null;
};
const list = (items, none) => (items?.length ? items.map((x) => clean(x, 80)).join(', ') : none);
const pair = (a, b, format) => `${format(a)} sent, ${format(b)} received`;

/** {title, rows: [[label, value]], actions: [[label, fn]]} for the current selection. */
function describe(store, { onFocus, showInTable }) {
  const { state } = store;
  const { kind, id } = state.selection;
  if (kind === 'host') {
    const h = state.hosts.get(id);
    if (!h) return null;
    return {
      title: clean(h.ip, 64),
      rows: [...(role(state, h.ip) ? [['Role', role(state, h.ip)]] : []),
        ['Where', hostWhere(h)],
        ...(h.shared ? [['Note', 'Several sources use this address. The counts below are combined.']] : []),
        ['Sensor', clean(state.sensors.get(h.sensor)?.name || h.sensor) || 'none'],
        ['Flows', number(h.flows)], ['Bytes', bytes(h.bytes)], ['Alerts', number(h.alerts)],
        ['First seen', dateTime(h.first_seen)], ['Last seen', dateTime(h.last_seen)]],
      actions: [['Focus in view', () => onFocus('host', id)], ['Show its flows', () => showInTable(h.ip)]],
    };
  }
  if (kind === 'sensor') {
    const s = state.sensors.get(id);
    if (!s) return null;
    return {
      title: clean(s.name || s.id, 200),
      rows: [['Kind', clean(s.kind) || NA], ['State', clean(s.state) || NA], ['Host', clean(s.host) || NA],
        ['Interface', clean(s.interface) || NA],
        ['Networks', list(s.networks, 'none declared')], ['Tools', list(s.tools, 'none')],
        ['Started', dateTime(s.started)], ['Last heartbeat', dateTime(s.last_seen)],
        ['Flows seen', number(s.flows_total)], ['Flows/s', number(s.flows_per_s)],
        ['Alerts', number(s.alerts_total)], ['Capture loss', percent(s.capture_loss)],
        ['Message', clean(s.message, 2000) || 'none']],
      actions: [['Focus in view', () => onFocus('sensor', id)]],
    };
  }
  const f = state.flows.get(id);
  if (!f) return null;
  const v = verdictParts(f.verdict);
  const judged = f.verdict && f.verdict.status !== 'unscored';
  const hostButton = (label, ip) => (state.hosts.has(ip) ? [[label, () => store.select('host', ip)]] : []);
  return {
    title: `${endpoint(f.src, f.sport)} → ${endpoint(f.dst, f.dport)}`,
    tone: v.tone,
    rows: [['Verdict', `${v.mark} ${v.word}`],
      ['Verdict source', v.source || 'nobody has judged this flow'],
      ...(!judged && f.verdict?.detail ? [['Note', clean(f.verdict.detail)]] : []),
      ...(judged ? [['Class', clean(f.verdict.klass) || 'not given'], ['Detail', clean(f.verdict.detail) || 'not given'],
        ['Confidence', clean(f.verdict.confidence, 20) || NA],
        ['Severity', clean(f.verdict.severity, 20) || NA]] : []),
      ...(role(state, f.src, f.sensor) ? [['Source role', role(state, f.src, f.sensor)]] : []),
      ...(role(state, f.dst, f.sensor) ? [['Destination role', role(state, f.dst, f.sensor)]] : []),
      ['Time', dateTime(f.ts)], ['Protocol', clean(f.proto, 40) || NA], ['Service', clean(f.service) || NA],
      ['State', clean(f.state, 80) || NA],
      ['Duration', seconds(f.duration)], ['Bytes', pair(f.orig_bytes, f.resp_bytes, bytes)],
      ['Packets', pair(f.orig_pkts, f.resp_pkts, number)], ['Sensor', clean(f.sensor) || NA], ['Flow id', clean(f.id)]],
    actions: [...hostButton('Source host', f.src), ...hostButton('Destination host', f.dst)],
  };
}

export function createInspector(store, handlers) {
  const body = byId('inspector-body');
  let shown = null; // signature of the built DOM, so updates never steal focus from a button

  // replacing the children drops focus to <body>: put it somewhere that still means something
  function replace(label, ...nodes) {
    const active = document.activeElement;
    const held = active && active !== body && body.contains(active);
    const was = held ? active.textContent : null;
    body.replaceChildren(...nodes);
    if (!held) return;
    const same = label && [...body.querySelectorAll('button')].find((b) => b.textContent === was);
    (same || body.querySelector('h3') || body.querySelector('p'))?.focus();
  }

  const draw = () => {
    const sel = store.state.selection;
    const info = sel && describe(store, handlers);
    if (!info) {
      shown = null;
      replace(false, el('p', { class: 'hint', tabindex: '-1', text: sel
        ? `That ${sel.kind} is no longer held. Press Escape to clear.`
        : 'Select a sensor, a host or a flow, in the view or in a list. Escape clears it.' }));
      return;
    }
    const signature = JSON.stringify([sel.kind, sel.id, info.rows.map((r) => r[0]), info.actions.map((a) => a[0])]);
    if (signature !== shown) {
      const item = JSON.stringify([sel.kind, sel.id]);
      const sameItem = !!shown?.startsWith(item.slice(0, -1) + ',');
      shown = signature;
      replace(sameItem,
        el('p', { class: 'kind', text: WORDS[sel.kind] }),
        el('h3', { dir: 'auto', tabindex: '-1', text: info.title }),
        el('div', { class: 'actions' },
          ...info.actions.map(([label, fn]) => el('button', { type: 'button', text: label, onclick: fn })),
          el('button', { type: 'button', text: 'Clear', onclick: () => store.select(null) })),
        el('dl', {}, ...info.rows.flatMap(([label]) => [el('dt', { text: label }), el('dd', { dir: 'auto' })])));
    }
    setText(body.querySelector('h3'), info.title);
    body.querySelectorAll('dd').forEach((dd, i) => setText(dd, String(info.rows[i][1])));
    body.dataset.tone = info.tone || '';
  };
  const render = throttle(draw, 100);

  store.on((type) => {
    if (type === 'reset') { // at once: nothing from the old run stays readable
      shown = null;
      body.scrollTop = 0;
      body.dataset.tone = '';
      draw();
    } else if (type !== 'filter' && type !== 'stats') render();
  });
  render();
}
