// Client state. Pure: no DOM, no timers, so node --test and the scene layers share it.

export const CAPS = Object.freeze({ flows: 2000, hosts: 400, alerts: 500 });

/** "unscored" | "alert" | "labelled_attack" | "labelled_benign" */
export function verdictKey(verdict) {
  if (!verdict || verdict.status === 'unscored') return 'unscored';
  if (verdict.status === 'alert') return 'alert';
  return verdict.klass === 'benign' ? 'labelled_benign' : 'labelled_attack';
}

const DEFAULT_FILTER = Object.freeze({ verdict: 'all', proto: 'all', sensor: 'all', text: '' });

/**
 * ip -> its highest role in the playback setup. A role counts only on the sensors of the item that
 * gives it: in a mix, a real host may share its address with a simulated one. Pass the sensor of the
 * flow in hand; without one the host's own sensor is used.
 */
const RANK = { attacker: 3, victim: 2, 'benign user': 1 };
class Roles extends Map {
  constructor(playback, hosts) {
    super();
    this.hosts = hosts;
    this.items = playback?.items || [];
    for (const item of this.items) {
      for (const [ip, role] of Object.entries(item.roles || {})) {
        if (RANK[role] > (RANK[super.get(ip)] || 0)) this.set(ip, role);
      }
    }
  }

  get(ip, sensor) {
    const host = this.hosts.get(ip);
    if (sensor == null && host?.shared) return undefined; // which of its machines is meant is not known
    const on = sensor ?? (host?.internal ? host.sensor : null);
    if (on == null) return super.get(ip);
    let best;
    for (const { roles, sensors } of this.items) {
      if (!sensors?.includes(on) || !Object.hasOwn(roles || {}, ip)) continue;
      if (RANK[roles[ip]] > (RANK[best] || 0)) best = roles[ip];
    }
    return best;
  }
}

function matches(flow, filter, text) {
  if (filter.verdict !== 'all' && verdictKey(flow.verdict) !== filter.verdict) return false;
  if (filter.proto !== 'all' && flow.proto !== filter.proto) return false;
  if (filter.sensor !== 'all' && flow.sensor !== filter.sensor) return false;
  if (!text) return true;
  if (text[0] === '=') return flow.src === text.slice(1).trim() || flow.dst === text.slice(1).trim(); // exactly this address
  const v = flow.verdict || {};
  // the table words this source differently (ui/format.js): search what is on screen too
  const shown = v.source === 'label:simulation' ? 'known from the simulation' : null;
  return [`${flow.src}:${flow.sport}`, `${flow.dst}:${flow.dport}`, flow.proto, flow.service, flow.state,
    flow.sensor, v.klass, v.source, shown, v.detail]
    .some((part) => part != null && String(part).toLowerCase().includes(text));
}

export function createStore(caps = CAPS) {
  const state = {
    mode: null,
    connected: false,
    lastDataAt: null, // epoch seconds of the last server message, for the "data from" line
    sensors: new Map(),
    hosts: new Map(),
    flows: new Map(), // insertion order, newest last
    alerts: [],
    stats: null,
    engine: null,
    epoch: null, // changes when the server drops everything (reset, new playback, restart)
    playback: null, // what is playing; null in live mode
    roles: new Map(), // ip -> "attacker" | "victim" | "benign user"
    selection: null,
    filter: { ...DEFAULT_FILTER },
  };
  // what the page shows: `state`, or while paused a frozen copy of it. `state` itself never stops.
  let shown = state;
  const listeners = new Set();

  function emit(type, payload) {
    for (const fn of [...listeners]) {
      // one broken panel or layer must not stop the others updating
      try { fn(type, payload); } catch (err) { console.error(err); }
    }
  }

  function putFlows(flows) {
    for (const flow of flows) state.flows.set(flow.id, flow);
    for (const id of state.flows.keys()) {
      if (state.flows.size <= caps.flows) break;
      state.flows.delete(id);
    }
  }

  function putHosts(hosts) {
    // least recently updated first, as the server drops them; last_seen is traffic time, years old in a replay
    for (const host of hosts) {
      state.hosts.delete(host.ip);
      state.hosts.set(host.ip, host);
    }
    for (const ip of state.hosts.keys()) {
      if (state.hosts.size <= caps.hosts) break;
      state.hosts.delete(ip);
    }
  }

  function putAlert(alert) {
    const i = state.alerts.findIndex((a) => a.id === alert.id);
    if (i >= 0) state.alerts[i] = alert;
    else state.alerts.push(alert);
    if (state.alerts.length > caps.alerts) state.alerts.splice(0, state.alerts.length - caps.alerts);
  }

  const putSensors = (sensors) => { state.sensors = new Map(sensors.map((s) => [s.id, s])); };

  const has = ({ kind, id }, { hosts, flows, sensors } = state) =>
    ({ host: hosts, flow: flows, sensor: sensors })[kind]?.has(id) ?? false;

  function putPlayback(playback) {
    state.playback = playback || null;
    state.roles = new Roles(state.playback, state.hosts);
  }

  const apply = {
    snapshot(data) {
      state.mode = data.mode;
      state.epoch = data.epoch ?? null;
      putPlayback(data.playback);
      state.flows.clear();
      state.hosts.clear();
      state.alerts = [];
      putSensors(data.sensors || []);
      putHosts(data.hosts || []);
      putFlows(data.flows || []);
      for (const alert of data.alerts || []) putAlert(alert);
      state.stats = data.stats || null;
      state.engine = data.engine || null;
      if (state.selection && !has(state.selection)) state.selection = null;
    },
    flows(data) {
      putFlows(data.flows || []);
      putHosts(data.hosts || []);
    },
    alert: putAlert,
    playback: putPlayback,
    sensors(data) { putSensors(data.sensors || []); },
    stats(data) { state.stats = data; },
    connection(data) {
      state.connected = !!data.connected;
      if (data.lastDataAt !== undefined) state.lastDataAt = data.lastDataAt;
    },
  };

  /** While paused only the connection and a sensor of this run going down or coming back show. */
  function whilePaused(event, data) {
    if (event === 'connection') {
      Object.assign(shown, { connected: state.connected, lastDataAt: state.lastDataAt });
      emit(event, data);
    } else if (event === 'sensors' && state.epoch === shown.epoch) {
      let changed = false;
      for (const [id, sensor] of state.sensors) {
        const old = shown.sensors.get(id);
        if (!old || old.state === sensor.state) continue;
        shown.sensors.set(id, sensor);
        changed = true;
      }
      if (changed) emit(event, { sensors: [...shown.sensors.values()] });
    }
  }

  return {
    get state() { return shown; },
    /** Freeze what the page shows, or let go: then it catches up in one snapshot. */
    hold(on) {
      if (on === (shown !== state)) return;
      if (on) {
        const hosts = new Map(state.hosts);
        shown = { ...state, hosts, sensors: new Map(state.sensors), flows: new Map(state.flows),
          alerts: [...state.alerts], roles: new Roles(state.playback, hosts) };
        return;
      }
      const { epoch, selection } = shown;
      const reset = epoch !== state.epoch;
      const filterChanged = reset && state.filter.sensor !== 'all';
      if (filterChanged) state.filter.sensor = 'all';
      state.selection = !reset && selection && has(selection) ? selection : null;
      shown = state;
      if (reset) emit('reset', state);
      emit('snapshot', state);
      if (filterChanged) emit('filter', state.filter);
    },
    apply(event, data) {
      if (!Object.hasOwn(apply, event)) return;
      if (shown !== state) {
        apply[event](data);
        whilePaused(event, data);
        return;
      }
      // a new epoch means everything held so far is gone, not merely updated
      const reset = event === 'snapshot' && state.epoch !== null && (data.epoch ?? null) !== state.epoch;
      let filterChanged = false;
      if (reset) {
        state.selection = null;
        filterChanged = state.filter.sensor !== 'all';
        state.filter.sensor = 'all';
      }
      apply[event](data);
      if (reset) emit('reset', data);
      emit(event, data);
      if (filterChanged) emit('filter', state.filter);
    },
    on(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    select(kind, id) {
      const next = kind && id != null ? { kind, id } : null;
      if (shown.selection?.kind === next?.kind && shown.selection?.id === next?.id) return;
      shown.selection = next;
      emit('selection', next);
    },
    setFilter(patch) {
      Object.assign(shown.filter, patch);
      emit('filter', shown.filter);
    },
    resetFilter() {
      Object.assign(shown.filter, DEFAULT_FILTER);
      emit('filter', shown.filter);
    },
    /** Flows passing the filter, newest last (same order as shown.flows). */
    visibleFlows() {
      const text = shown.filter.text.trim().toLowerCase();
      const out = [];
      for (const flow of shown.flows.values()) if (matches(flow, shown.filter, text)) out.push(flow);
      return out;
    },
  };
}
