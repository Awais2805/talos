// Pure text formatting. Null is "not measured", never 0.

import { verdictKey } from '../store.js';

export const NA = 'not measured';
// anything that is not a finite number was not measured: null, a string, NaN, Infinity
const missing = (v) => typeof v !== 'number' || !Number.isFinite(v);
const two = (n) => String(n).padStart(2, '0');

// Control and text-direction characters are shown, not obeyed: a signature must not
// be able to reorder the words around it, such as the name of its source.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g;

/** A string from traffic, fit to display: one line, no hidden characters, bounded length. */
export function clean(value, max = 500) {
  if (value == null) return '';
  let text = String(value);
  if (text.length > max) text = `${text.slice(0, max)}…`;
  return text.replace(UNSAFE, (c) => `⟨U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}⟩`);
}

const dateOf = (ts) => {
  const d = missing(ts) ? null : new Date(ts * 1000);
  return d && !Number.isNaN(d.getTime()) ? d : null;
};

export function clock(ts) {
  const d = dateOf(ts);
  if (!d) return NA;
  return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

export function dateTime(ts) {
  const d = dateOf(ts);
  if (!d) return NA;
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${clock(ts)}`;
}

export function number(n) {
  if (missing(n)) return NA;
  if (n >= 1e15) return n.toExponential(1);
  if (n >= 1e12) return `${(n / 1e12).toFixed(1)}T`;
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}G`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e4) return `${(n / 1e3).toFixed(1)}k`;
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

export function bytes(n) {
  if (missing(n)) return NA;
  if (n >= 1e21) return `${n.toExponential(1)} B`;
  const units = ['B', 'kB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let i = 0;
  while (n >= 999.5 && i < units.length - 1) { n /= 1000; i += 1; }
  return `${i === 0 ? Math.round(n) : n.toFixed(n < 99.95 ? 1 : 0)} ${units[i]}`;
}

/** Total of a flow's two directions; "≥" when only one of them was measured. */
export function flowBytes(flow) {
  const sides = [flow.orig_bytes, flow.resp_bytes].filter((v) => !missing(v));
  if (!sides.length) return NA;
  const text = bytes(sides.reduce((a, b) => a + b, 0));
  return sides.length === 2 ? text : `≥ ${text}`;
}

export function age(seconds) {
  if (missing(seconds)) return 'never';
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export const percent = (p) => (missing(p) ? NA : `${p.toFixed(p < 10 ? 2 : 1)}%`);

export const seconds = (s) => (missing(s) ? NA : `${s < 10 ? s.toFixed(2) : s.toFixed(1)} s`);

export function endpoint(ip, port) {
  const host = clean(ip, 64) || 'unknown address';
  if (missing(port)) return host;
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}

export const VERDICT_WORDS = Object.freeze({
  unscored: 'Unscored',
  alert: 'Alert',
  labelled_attack: 'Labelled attack',
  labelled_benign: 'Labelled benign',
});

export const SIMULATION_SOURCE = 'label:simulation';

/** The role the playback setup gives an address (as the given sensor sees it), or null. It is never something detected. */
export function roleOf(roles, ip, sensor) {
  const role = roles?.get(ip, sensor);
  return role === 'attacker' || role === 'victim' || role === 'benign user' ? role : null;
}

/** {tone, mark, word, source, what}: every judged verdict names its source. */
export function verdictParts(verdict) {
  const key = verdictKey(verdict);
  const tone = key === 'unscored' ? 'unscored' : key === 'labelled_benign' ? 'benign' : 'attack';
  const v = verdict || {};
  const source = v.source === SIMULATION_SOURCE ? 'known from the simulation' : clean(v.source, 120) || 'source not given';
  return {
    tone,
    mark: { unscored: '○', attack: '▲', benign: '●' }[tone],
    word: VERDICT_WORDS[key],
    source: key === 'unscored' ? null : source,
    what: key === 'alert' ? clean(v.detail || v.klass) || null
      : key === 'labelled_attack' ? clean(v.klass || v.detail) || null : null,
  };
}

export function modeBadge(mode) {
  return { live: 'LIVE', replay: 'REPLAY', demo: 'SIMULATED', mixed: 'REPLAY + SIMULATED' }[mode] || 'NO DATA';
}

export function connectionText(connected, lastDataAt) {
  if (connected) return 'Connected';
  return lastDataAt == null ? 'Connecting…' : `Disconnected, showing data from ${clock(lastDataAt)}`;
}

/** Why the sensor list is empty, for the mode that is actually running. */
export function noSensorText(mode) {
  if (mode === 'live') return 'No sensor has reported.';
  if (mode === 'replay') return 'The replay has not reported a sensor yet.';
  if (mode === 'demo' || mode === 'mixed') return 'No simulated sensor yet. It appears when playback starts.';
  return 'No data from talos web yet.';
}

/** Why the flow table is empty. Only a live setup is told to start a sensor. */
export function noFlowText(mode, { held = 0, sensorUp = false, connected = true } = {}) {
  if (held) return 'No flow matches these filters.';
  if (mode === 'demo') return 'No simulated flows yet. They appear as the simulation plays.';
  if (mode === 'replay') return 'No flows yet. They appear as the replay reaches them.';
  if (mode === 'mixed') return 'No flows yet. They appear as the replay and the simulation play.';
  if (mode === 'live') {
    return sensorUp ? 'Waiting for the first flow. A flow appears when its connection ends.'
      : 'No flows. Start a sensor: talos sensor --iface IFACE --out DIR, then talos web --logs DIR';
  }
  return connected ? 'No flows.' : 'No data from talos web yet.';
}

/** One line saying where verdicts come from, from what the server has actually sent. */
export function verdictSourceLine({ mode, sensors, flows, alerts }) {
  const sources = new Set();
  for (const alert of alerts) if (alert.source) sources.add(alert.source);
  for (const flow of flows.values()) {
    if (flow.verdict?.status !== 'unscored' && flow.verdict?.source) sources.add(flow.verdict.source);
  }
  // a simulated sensor lists Suricata too, but nothing it says comes from a real one
  for (const sensor of sensors.values()) {
    if (sensor.kind !== 'demo' && sensor.tools?.includes('suricata')) sources.add('suricata');
  }
  const simulated = sources.delete(SIMULATION_SOURCE);
  const names = [...sources].sort().map((s) => {
    if (s === 'suricata') return 'Suricata alerts';
    return s.startsWith('label:') ? `lake labels (${clean(s, 120)})` : clean(s, 120);
  });
  const lead = mode === 'demo' ? 'Simulated data. ' : mode === 'mixed' ? 'Real replay and simulated data together. ' : '';
  const said = [];
  if (names.length) said.push(`Verdicts come from ${names.join(' and ')}.`);
  if (simulated) said.push(`${names.length ? 'Other verdicts' : 'Verdicts'} are known from the simulation.`);
  return lead + (said.join(' ') || 'No verdict source seen, so flows are unscored.');
}
