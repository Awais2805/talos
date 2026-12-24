import { askForDetails, byId, el, liveRegion, onPause, reconcile, setText, throttle } from './dom.js';
import { clean, clock, dateTime, endpoint, flowBytes, noFlowText, number, roleOf, verdictParts } from './format.js';

const ROWS = 100;
const SAY_AFTER_MS = 600; // let typing settle before reading out the result
const COLUMNS = ['time', 'src', 'dst', 'proto', 'service', 'bytes', 'state', 'verdict'];

export function createFlowTable(store) {
  const body = byId('flow-rows');
  const scroller = byId('flow-scroll');
  const newer = byId('newer');
  const empty = byId('flow-empty');
  const filters = { verdict: byId('f-verdict'), proto: byId('f-proto'), sensor: byId('f-sensor'), text: byId('f-text') };

  let pointing = false;
  let refresh = true; // take a new set of rows on the next render even if held
  let shown = []; // the flows on screen, newest first; a held row outlives the store's copy
  let cursor = null; // the one row in the tab order
  const live = liveRegion();
  let sayTimer = null;
  let said = JSON.stringify(store.state.filter); // the filter the last announcement was about

  function create(flow) {
    const pick = () => {
      store.select('flow', flow.id);
      askForDetails();
    };
    const cells = COLUMNS.map((name) => el('td', { class: `c-${name}` }));
    cells[0].append(el('button', { type: 'button', tabindex: '-1' }));
    for (const cell of cells) cell.setAttribute('role', 'cell'); // the phone layout would lose them
    for (const i of [1, 2]) cells[i].append(el('span', { dir: 'ltr' }), el('span', { class: 'role' }));
    cells[7].append(el('span', { class: 'mark', 'aria-hidden': 'true' }), el('span'));
    return el('tr', { role: 'row', onclick: pick }, ...cells);
  }

  // what each row was last drawn from: an unchanged row costs nothing
  const drawn = new WeakMap();

  function update(tr, f) {
    const selected = store.state.selection?.kind === 'flow' && store.state.selection.id === f.id;
    const last = drawn.get(tr);
    const { roles } = store.state;
    if (last && last.flow === f && last.selected === selected && last.roles === roles) return;
    drawn.set(tr, { flow: f, selected, roles });
    const v = verdictParts(f.verdict);
    const [time, src, dst, proto, service, size, state, verdict] = tr.children;
    setText(time.firstChild, clock(f.ts));
    time.firstChild.title = dateTime(f.ts);
    time.firstChild.setAttribute('aria-label', `${clock(f.ts)}, show flow details`);
    host(src, f.src, f.sport, roleOf(roles, f.src, f.sensor));
    host(dst, f.dst, f.dport, roleOf(roles, f.dst, f.sensor));
    setText(proto, clean(f.proto, 40));
    setText(service, clean(f.service, 80) || '–');
    setText(size, flowBytes(f));
    size.classList.toggle('na', f.orig_bytes == null && f.resp_bytes == null);
    setText(state, clean(f.state, 40) || '–');
    setText(verdict.firstChild, v.mark);
    setText(verdict.lastChild, [v.word, v.source, v.what].filter(Boolean).join(' · '));
    verdict.title = verdict.lastChild.textContent;
    tr.dataset.tone = v.tone;
    if (selected) tr.setAttribute('aria-current', 'true');
    else tr.removeAttribute('aria-current');
  }

  function host(cell, ip, port, given) {
    const [address, tag] = cell.children;
    const role = given || '';
    setText(address, endpoint(ip, port));
    setText(tag, role);
    tag.dataset.role = role;
    cell.title = role ? `${address.textContent}, ${role} in the playback setup` : address.textContent;
  }

  function setCursor(tr) {
    for (const b of body.querySelectorAll('button[tabindex="0"]')) b.tabIndex = -1;
    const row = tr || body.firstElementChild;
    if (!row) return;
    cursor = row.dataset.key;
    row.querySelector('button').tabIndex = 0;
  }

  function render() {
    const visible = store.visibleFlows().reverse();
    const byKey = new Map(visible.map((f) => [f.id, f]));
    const fresh = refresh;
    const held = !fresh && (pointing || scroller.scrollTop > 4) && shown.length > 0;
    let rows;
    if (held) {
      rows = shown.map((f) => store.state.flows.get(f.id) || f);
    } else {
      rows = visible.slice(0, ROWS);
      // the row the user selected or is on stays, even once it is older than the newest hundred
      const keep = [store.state.selection?.kind === 'flow' ? store.state.selection.id : null,
        body.contains(document.activeElement) ? document.activeElement.closest('tr').dataset.key : null];
      for (const id of keep) {
        const flow = id && byKey.get(id);
        if (flow && !rows.includes(flow)) rows.push(flow);
      }
    }
    refresh = false;
    shown = rows;
    const onScreen = new Set(rows.map((f) => f.id));
    const newestShown = rows[0] ? visible.findIndex((f) => f.id === rows[0].id) : -1;
    const waiting = held
      ? visible.slice(0, newestShown < 0 ? visible.length : newestShown).filter((f) => !onScreen.has(f.id)).length : 0;

    reconcile(body, scroller, rows, (f) => f.id, create, update);
    setCursor([...body.children].find((tr) => tr.dataset.key === cursor));

    newer.hidden = waiting === 0;
    setText(newer, `${number(waiting)} newer ${waiting === 1 ? 'flow' : 'flows'}, show`);
    setText(byId('flow-count'), `${number(visible.length)} of ${number(store.state.flows.size)}`);

    empty.hidden = rows.length > 0;
    if (!rows.length) {
      const { mode, flows, sensors, connected } = store.state;
      setText(empty, noFlowText(mode, { held: flows.size, connected,
        sensorUp: [...sensors.values()].some((s) => s.state === 'up') }));
    }
  }
  // twice a second: faster is unreadable, and at 200 flows/s costs twice the layout
  const schedule = throttle(render, 500);

  /** After a filter change, once: how much matches. Arriving flows never announce. */
  function sayResult() {
    clearTimeout(sayTimer);
    const filter = JSON.stringify(store.state.filter);
    if (filter === said) return;
    sayTimer = setTimeout(() => {
      said = filter;
      const n = store.visibleFlows().length;
      live.textContent = n ? `${number(n)} ${n === 1 ? 'flow matches' : 'flows match'}.`
        : 'No flow matches these filters.';
    }, SAY_AFTER_MS);
  }

  // a new run: nothing held, scrolled or waiting to be said carries over.
  function reset() {
    if (body.contains(document.activeElement)) scroller.focus(); // its row is about to go
    pointing = false;
    refresh = true;
    shown = [];
    cursor = null;
    clearTimeout(sayTimer);
    said = JSON.stringify(store.state.filter);
    live.textContent = '';
    newer.hidden = true;
    body.replaceChildren();
    scroller.scrollTop = 0;
  }

  function options(select, values) {
    const want = values.map(([v]) => v).join('\n');
    if (select.dataset.values === want) return;
    select.dataset.values = want;
    const current = select.value;
    select.replaceChildren(...values.map(([value, label]) => el('option', { value, text: label })));
    select.value = values.some(([v]) => v === current) ? current : 'all';
  }

  function fillOptions() {
    const { sensors, stats, filter } = store.state;
    const protos = new Set(['tcp', 'udp', 'icmp', ...Object.keys(stats?.by_proto || {})]);
    options(filters.proto, [['all', 'All'], ...[...protos].map((p) => [p, clean(p, 20)])]);
    options(filters.sensor, [['all', 'All'], ...[...sensors.values()].map((s) => [s.id, clean(s.name || s.id, 60)])]);
    if (filter.sensor !== 'all' && sensors.size && !sensors.has(filter.sensor)) store.setFilter({ sensor: 'all' });
  }

  for (const [name, input] of Object.entries(filters)) {
    input.addEventListener('input', () => store.setFilter({ [name]: input.value }));
  }

  onPause((paused) => {
    if (paused) return;
    refresh = true; // Resume shows the newest, wherever the table was scrolled to
    schedule();
  });
  newer.addEventListener('click', () => {
    scroller.scrollTop = 0;
    refresh = true;
    render();
    body.querySelector('button[tabindex="0"]')?.focus();
  });
  // hold still under a mouse, or a fast stream moves the row from under the click
  scroller.addEventListener('pointerenter', (e) => { if (e.pointerType === 'mouse') pointing = true; });
  scroller.addEventListener('pointerleave', () => { pointing = false; schedule(); });
  scroller.addEventListener('scroll', () => { if (scroller.scrollTop <= 4 && !newer.hidden) schedule(); });

  body.addEventListener('focusin', (e) => setCursor(e.target.closest('tr')));
  body.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    const tr = e.target.closest('tr');
    const next = e.key === 'ArrowDown' ? tr.nextElementSibling : tr.previousElementSibling;
    if (!next) return;
    e.preventDefault();
    next.querySelector('button').focus();
  });

  store.on((type) => {
    if (type === 'reset') reset();
    else if (type === 'playback') { // roles changed; also the note below is only for live
      liveNote();
      schedule();
    } else if (type === 'filter') {
      for (const [name, input] of Object.entries(filters)) {
        if (input.value !== store.state.filter[name]) input.value = store.state.filter[name];
      }
      refresh = true;
      scroller.scrollTop = 0;
      render();
      sayResult();
    } else if (type === 'selection') render();
    else if (type === 'stats' || type === 'sensors') fillOptions();
    if (type === 'snapshot') {
      fillOptions();
      liveNote();
    }
    if (type === 'snapshot' || type === 'flows' || type === 'sensors') schedule();
  });
  // "flows appear when a connection ends" is about live capture only
  function liveNote() {
    const note = document.querySelector('#panel-flows .toolbar .note');
    if (note) note.hidden = store.state.mode !== 'live';
  }
  const table = body.parentElement;
  table.setAttribute('role', 'table');
  table.querySelector('thead tr').setAttribute('role', 'row');
  for (const th of table.querySelectorAll('th')) th.setAttribute('role', 'columnheader');
  for (const group of [table.querySelector('thead'), body]) group.setAttribute('role', 'rowgroup');
  fillOptions();
  liveNote();
  render();
}
