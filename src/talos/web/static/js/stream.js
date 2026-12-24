// SSE client: one EventSource at a time, with our own backoff so the page can say how stale it is.
import { createApi } from './api.js';

const EVENTS = ['snapshot', 'flows', 'alert', 'sensors', 'stats', 'playback'];
const SILENCE_MS = 10_000; // the hub sends stats every second; silence means a dead link

export function connect(store, url = '/api/stream', deps = {}) {
  const {
    EventSource = globalThis.EventSource,
    setTimeout = globalThis.setTimeout.bind(globalThis),
    clearTimeout = globalThis.clearTimeout.bind(globalThis),
    now = () => Date.now(),
    // EventSource hides the status code, so a lost stream asks an ordinary call:
    // that one notices a 401 and sends the person to sign in again.
    check = () => createApi().scenarios(),
  } = deps;
  let source = null;
  let retry = null;
  let watchdog = null;
  let delay = 1000;
  let lastDataAt = null;

  function drop() {
    source?.close();
    source = null;
    clearTimeout(retry);
    clearTimeout(watchdog);
  }

  function lost() {
    drop();
    store.apply('connection', { connected: false, lastDataAt });
    Promise.resolve().then(check).catch(() => {}); // the stream's own retry reports the outage
    retry = setTimeout(open, delay);
    delay = Math.min(delay * 2, 15_000);
  }

  function arm() {
    clearTimeout(watchdog);
    watchdog = setTimeout(lost, SILENCE_MS);
  }

  function open() {
    const es = new EventSource(url);
    source = es;
    arm();
    es.onerror = () => { if (es === source) lost(); };
    for (const name of EVENTS) {
      es.addEventListener(name, (event) => {
        if (es !== source) return;
        let data;
        try { data = JSON.parse(event.data); } catch { return; }
        arm();
        lastDataAt = now() / 1000;
        store.apply(name, data);
        // only a snapshot makes what is on screen current again
        if (name === 'snapshot') {
          delay = 1000;
          store.apply('connection', { connected: true, lastDataAt });
        }
      });
    }
    es.addEventListener('resync', () => {
      if (es !== source) return;
      drop();
      open();
    });
  }

  open();
  return { close: drop };
}
