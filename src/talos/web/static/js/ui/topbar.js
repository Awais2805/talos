import { byId, setText } from './dom.js';
import { NA, bytes, connectionText, modeBadge, number } from './format.js';

export function createTopbar(store) {
  const mode = byId('mode');
  const conn = byId('conn');
  function render() {
    const { state } = store;
    setText(mode, modeBadge(state.mode));
    mode.dataset.mode = state.mode || 'none';
    setText(conn, connectionText(state.connected, state.lastDataAt));
    document.body.classList.toggle('stale-data', !state.connected && state.lastDataAt != null);
    conn.dataset.state = state.connected ? 'up' : 'down';
    const s = state.stats;
    setText(byId('stat-flows'), s ? number(s.flows_per_s) : '–');
    setText(byId('stat-bytes'), s ? (s.bytes_per_s == null ? NA : `${bytes(s.bytes_per_s)}/s`) : '–');
    setText(byId('stat-alerts'), s ? number(s.alerts_total) : '–');
  }
  store.on((type) => {
    if (type === 'snapshot' || type === 'stats' || type === 'connection' || type === 'playback') render();
  });
  render();
}
