import { askForDetails, byId, el, onPause, reconcile, setText, throttle } from './dom.js';
import { SIMULATION_SOURCE, clean, clock, endpoint, number } from './format.js';

const ROWS = 100;
const ANNOUNCE_MS = 6000;
const sourceName = (source) => (source === SIMULATION_SOURCE ? 'the simulation' : clean(source, 120));

export function createAlertPanel(store) {
  const list = byId('alert-list');
  const scroller = byId('alert-scroll');
  const live = byId('announce');

  // the alert each entry shows, which may be older than anything the store still holds
  const shown = new WeakMap();
  let cursor = null; // the one entry in the tab order

  function open(alert) {
    if (!alert) return;
    if (alert.flow_id && store.state.flows.has(alert.flow_id)) store.select('flow', alert.flow_id);
    else {
      const ip = [alert.src, alert.dst].find((x) => store.state.hosts.has(x));
      if (!ip) return;
      store.select('host', ip);
    }
    askForDetails();
  }

  const create = () => {
    const li = el('li', {});
    li.append(el('button', { type: 'button', class: 'alert', tabindex: '-1', onclick: () => open(shown.get(li)) },
      el('span', { class: 'sig' }, el('span', { 'aria-hidden': 'true', text: '▲ ' }), el('span')),
      el('span', { class: 'path' }), el('span', { class: 'meta' })));
    return li;
  };

  function update(li, a) {
    shown.set(li, a);
    const [sig, path, meta] = li.firstChild.children;
    setText(sig.lastChild, clean(a.signature || a.category) || 'Unnamed alert');
    sig.title = sig.lastChild.textContent;
    setText(path, `${endpoint(a.src, a.sport)} → ${endpoint(a.dst, a.dport)}`);
    setText(meta, [clock(a.ts), a.source === SIMULATION_SOURCE ? 'known from the simulation' : `source ${sourceName(a.source) || 'not given'}`,
      a.severity == null ? null : `severity ${clean(a.severity, 20)}`,
      a.flow_id ? null : 'no flow record yet'].filter(Boolean).join(' · '));
  }

  function setCursor(li) {
    for (const item of list.children) item.firstChild.tabIndex = -1;
    const row = li || list.firstElementChild;
    if (!row) return;
    cursor = row.dataset.key;
    row.firstChild.tabIndex = 0;
  }

  const render = throttle(() => {
    const newest = store.state.alerts.slice(-ROWS).reverse();
    // the entry holding focus stays, in place of the oldest, once newer ones would push it out
    const active = document.activeElement;
    if (active && list.contains(active)) {
      const held = shown.get(active.parentElement);
      if (held && !newest.some((a) => a.id === held.id)) {
        if (newest.length >= ROWS) newest.length = ROWS - 1;
        newest.push(held);
      }
    }
    byId('alert-none').hidden = newest.length > 0;
    reconcile(list, scroller, newest, (a) => a.id, create, update);
    setCursor([...list.children].find((li) => li.dataset.key === cursor));
    setText(byId('alert-count'), newest.length ? number(store.state.alerts.length) : '');
  });

  list.setAttribute('aria-label', 'Alerts, newest first. Arrow keys move between them.');
  list.addEventListener('focusin', (e) => setCursor(e.target.closest('li')));
  list.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    const li = e.target.closest('li');
    const next = e.key === 'ArrowDown' ? li.nextElementSibling : li.previousElementSibling;
    if (!next) return;
    e.preventDefault();
    next.firstChild.focus();
  });

  // one announcement per window, however many alerts arrive in it
  let waiting = [];
  let timer = null;
  function announce() {
    timer = null;
    if (!waiting.length) return;
    const last = waiting.at(-1);
    const count = waiting.length === 1 ? 'New alert' : `${waiting.length} new alerts, latest`;
    live.textContent = `${count} from ${sourceName(last.source) || 'unknown source'}: ${clean(last.signature, 120) || 'unnamed'}`;
    waiting = [];
    timer = setTimeout(announce, ANNOUNCE_MS);
  }

  // what was said or about to be said belongs to the run that is gone
  function hush() {
    clearTimeout(timer);
    timer = null;
    waiting = [];
  }

  function reset() {
    hush();
    if (list.contains(document.activeElement)) scroller.focus(); // its entry is about to go
    cursor = null;
    live.textContent = '';
    list.replaceChildren();
    scroller.scrollTop = 0;
    byId('alert-none').hidden = false;
    setText(byId('alert-count'), '');
  }

  store.on((type, payload) => {
    if (type === 'reset') reset();
    if (type === 'alert') {
      waiting.push(payload);
      if (!timer) timer = setTimeout(announce, 500);
    }
    if (type === 'alert' || type === 'snapshot') render();
  });
  onPause((paused) => { if (paused) hush(); }); // no news arrives until Resume
  render();
}
