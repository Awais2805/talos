// What is playing and how to change it: the playback panel, the now-playing
// strip and both reset buttons. The first half is pure, for node --test.

import { byId, el, onPause, sendPause, setText } from './dom.js';

export const SIM_FIELDS = Object.freeze([
  ['attackers', 'Attackers', 'attackers'],
  ['victims', 'Victims', 'victims'],
  ['benign', 'Benign users', 'benign users'],
  ['rate', 'Flows per second', 'flows per second'],
]);
const GROUPS = [['simulation', 'Simulations'], ['setup', 'Dataset setups (simulated)'], ['dataset', 'Your datasets']];
const RETRY_MS = 5000;
const STORE_KEY = 'talos.collapsed';
// below these heights the left column cannot hold the panel open beside playback
const COLLAPSE_BELOW_PX = { 'panel-engine': 960, 'panel-sensors': 800 };

export const isReplay = (entry) => entry?.group === 'dataset';

function readNumber(text, [min, max], integer) {
  if (String(text).trim() === '') return null;
  const n = Number(text);
  if (!Number.isFinite(n) || n < min || n > max) return null;
  return integer && !Number.isInteger(n) ? null : n;
}

/** The /api/play body for what the form holds: {spec}, or {error, field} naming what to fix. */
export function buildSpec(entry, values, limits) {
  if (!entry) return { error: 'Choose what to play.', field: 'entry' };
  const spec = { id: entry.id };
  const unknown = (name) => ({ error: 'The server sent no limits, so nothing was sent.', field: name });
  if (isReplay(entry)) {
    if (!limits?.speed) return unknown('speed');
    const [low, high] = limits.speed;
    const speed = readNumber(values.speed, [low, high], false);
    if (speed === null) return { error: `Speed needs a number from ${low} to ${high}.`, field: 'speed' };
    const start = readNumber(values.start, [0, 100], false);
    if (start === null) return { error: 'Start position needs a percentage from 0 to 100.', field: 'start' };
    return { spec: { ...spec, speed, start: start / 100 } };
  }
  for (const [name, label] of SIM_FIELDS) {
    const range = limits?.[name];
    if (!range) return unknown(name);
    const n = readNumber(values[name], range, true);
    if (n === null) return { error: `${label} needs a whole number from ${range[0]} to ${range[1]}.`, field: name };
    spec[name] = n;
  }
  if (values.attack) spec.attack = values.attack;
  return { spec };
}

/** Published numbers are text ("4 machines (1 Kali, 3 Windows)"): compare the leading count. */
export function differs(published, chosen) {
  const match = /^\s*(\d+)/.exec(published ?? '');
  if (!match || chosen === null || chosen === undefined || String(chosen).trim() === '') return false;
  return Number(match[1]) !== Number(chosen);
}

export function entryLabel(entry) {
  return entry.group === 'setup' && !/simulated/i.test(entry.name) ? `${entry.name} (simulated)` : entry.name;
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

export function countsText(item) {
  const s = item.setup;
  const replay = item.kind === 'replay';
  const parts = [];
  if (s?.attackers != null) parts.push(plural(s.attackers, 'attacker', 'attackers'));
  if (s?.victims != null) parts.push(plural(s.victims, 'victim', 'victims'));
  if (s?.benign != null) parts.push(plural(s.benign, 'benign user', 'benign users'));
  let text = parts.join(', ');
  if (replay) {
    if (text) text += ' named in the manifest; benign users not listed by address';
    const how = [];
    if (item.speed != null) how.push(`${item.speed}× speed`);
    if (item.start) how.push(`from ${Math.round(item.start * 100)}%`);
    text = [text, how.join(' ')].filter(Boolean).join('; ');
  }
  return text;
}

/**
 * One line of the strip. A simulation is never labelled as anything else, and a
 * replay, whose current attack the server does not name, gets no claim either way.
 */
export function itemLine(item) {
  return {
    name: item.name,
    badge: item.kind === 'replay' ? 'REPLAY' : 'SIMULATED',
    attack: item.phase ? `Attack: ${item.phase}` : item.kind === 'replay' ? '' : 'No attack right now',
    counts: countsText(item),
    basis: item.basis || '',
  };
}

export function randomText(playback, now) {
  if (!playback?.random) return '';
  if (playback.next_at == null) return 'Random mix is on';
  const left = Math.ceil(playback.next_at - now);
  return left > 0 ? `Random mix is on. Next mix in ${left} s` : 'Random mix is on. Next mix due now';
}

/** One request at a time: a second one while the first runs is refused, not queued. */
export function createGate(onChange = () => {}) {
  let busy = null;
  return {
    get busy() { return busy; },
    async run(name, fn) {
      if (busy) return false;
      busy = name;
      onChange(busy);
      try {
        await fn();
      } finally {
        busy = null;
        onChange(busy);
      }
      return true;
    },
  };
}

// ---- DOM ------------------------------------------------------------------

function readStored() {
  try {
    const value = JSON.parse(localStorage.getItem(STORE_KEY));
    return value && typeof value === 'object' ? value : {};
  } catch { return {}; }
}

/** Panels stay as the person left them. Call after createShell, whose handlers do the collapsing. */
function rememberPanels() {
  const stored = readStored();
  const buttons = [...document.querySelectorAll('button[data-collapse]')];
  const idOf = (button) => button.closest('section').id;
  const isOpen = (button) => button.getAttribute('aria-expanded') !== 'false';
  let applying = false;
  function set(button, open) {
    if (isOpen(button) === open) return;
    applying = true;
    button.click();
    applying = false;
  }
  for (const button of buttons) {
    button.addEventListener('click', () => {
      if (applying) return;
      stored[idOf(button)] = isOpen(button);
      try { localStorage.setItem(STORE_KEY, JSON.stringify(stored)); } catch { /* private window */ }
    });
    if (typeof stored[idOf(button)] === 'boolean') set(button, stored[idOf(button)]);
  }
  return {
    /** A default, which what the person chose before overrides. */
    collapseByDefault(...ids) {
      for (const button of buttons) {
        if (ids.includes(idOf(button)) && typeof stored[idOf(button)] !== 'boolean') set(button, false);
      }
    },
  };
}

export function createPlayback(store, { api, shell, onReset, onResize }) {
  const app = byId('app');
  const panel = byId('panel-playback');
  const tab = document.querySelector('#tabs button[data-tab="playback"]');
  const form = byId('pb-form');
  const picker = byId('pb-entry');
  const attack = byId('pb-attack');
  const play = byId('pb-play');
  const random = byId('pb-random');
  const reset = byId('pb-reset');
  const resetAll = byId('reset-all');
  const strip = byId('now-playing');
  const input = (name) => byId(`pb-${name}`);
  const pause = byId('pause');
  const FIELDS = [...SIM_FIELDS.map(([name]) => name), 'speed', 'start'];
  let paused = false;
  const panels = rememberPanels();

  let catalogue = null;
  let loadError = null;
  let loading = false;
  let retry = null;
  let wasConnected = false;
  let listed = '';
  let synced = null; // identity of the playback the form was last filled from
  let edits = 0;
  let dirty = false; // the person has changed the form: incoming events leave it alone
  let sent = null; // last accepted spec, which knows the attack choice that Playback does not carry
  let skew = 0; // server clock minus ours
  let defaulted = false;
  let tabChosen = false;

  const entryById = (id) => catalogue?.entries.find((e) => e.id === id) ?? null;
  const chosen = () => entryById(picker.value);
  const playing = () => store.state.playback;

  function status(text, where = 'pb-status') {
    setText(byId(where), text);
  }

  /** One switch for everything that moves. The server carries on, and the page says so. */
  const setPaused = (on) => { if (on !== paused) sendPause(on); };
  pause.addEventListener('click', () => setPaused(!paused));
  // the button follows the event, whoever sent it
  onPause((on) => {
    paused = on;
    setText(pause, on ? 'Resume' : 'Pause');
    setText(byId('pause-note'), on ? 'Paused, new data keeps arriving' : '');
    renderStrip();
  });

  function renderPlayButton(busy = gate.busy) {
    setText(play, busy === 'play' ? 'Starting…' : playing()?.random ? 'Play this' : 'Play');
    byId('pb-random-note').hidden = !playing()?.random;
    form.classList.toggle('mixing', !!playing()?.random);
  }

  const gate = createGate((busy) => {
    for (const button of [play, random, reset, resetAll]) button.disabled = !!busy;
    renderPlayButton(busy);
    setText(reset, busy === 'reset' ? 'Resetting…' : 'Reset');
    setText(resetAll, busy === 'reset-all' ? 'Resetting…' : 'Reset all');
    renderRandomButton(busy);
  });

  function renderRandomButton(busy = gate.busy) {
    const on = !!playing()?.random;
    random.setAttribute('aria-pressed', String(on));
    setText(random, busy === 'random' ? 'Starting…' : on ? 'Random: on' : 'Random');
  }

  /** Run a request from a button; its failure is shown beside that button. */
  async function act(name, button, fn, where = 'pb-status') {
    setPaused(false); // asking for something new and not seeing it would look broken
    const focused = document.activeElement === button;
    await gate.run(name, async () => {
      status('', 'pb-status');
      status('', 'reset-all-error');
      try {
        await fn();
      } catch (error) {
        status(error.message, where);
      }
    });
    // disabling a button drops keyboard focus; give it back
    if (focused && document.activeElement === document.body) button.focus();
  }

  // -- the form -------------------------------------------------------------

  function fill(entry, values) {
    if (!entry) return;
    const from = { ...entry.defaults, ...values };
    for (const [name] of SIM_FIELDS) input(name).value = from[name] ?? '';
    input('speed').value = from.speed ?? 10;
    input('start').value = Math.round((from.start ?? 0) * 100);
    const names = ['', ...(entry.attacks || [])];
    attack.replaceChildren(...names.map((n) => el('option', { value: n, text: n || 'All of them, in order' })));
    attack.value = names.includes(from.attack) ? from.attack : '';
    clearInvalid();
  }

  /** The field's allowed range is always its description; an error adds the message to it. */
  function describe(name, invalid = false) {
    const node = input(name);
    node.setAttribute('aria-describedby', invalid ? `pb-${name}-range pb-status` : `pb-${name}-range`);
    if (invalid) node.setAttribute('aria-invalid', 'true');
    else node.removeAttribute('aria-invalid');
  }
  const clearInvalid = () => FIELDS.forEach((name) => describe(name));

  function applyLimits() {
    for (const name of FIELDS) {
      const range = name === 'start' ? [0, 100] : catalogue?.limits?.[name];
      setText(byId(`pb-${name}-range`), range ? `${range[0]} to ${range[1]}` : '');
      if (!range) continue;
      input(name).min = range[0];
      input(name).max = range[1];
    }
  }

  function choose(id, values) {
    const entry = entryById(id);
    if (!entry) return;
    picker.value = id;
    fill(entry, values);
    renderEntry();
  }

  /** Follow what is playing, unless the person has started changing the form. */
  function sync(playback = playing()) {
    if (!catalogue || dirty || !playback || playback.random) return;
    const identity = `${playback.id}\n${playback.started}`;
    const entry = entryById(playback.id);
    if (!entry || identity === synced) return;
    synced = identity;
    const item = playback.items?.[0];
    const values = { ...item?.setup };
    if (item?.speed != null) values.speed = item.speed;
    if (item?.start != null) values.start = item.start;
    values.attack = sent?.id === playback.id ? sent.attack ?? ''
      : picker.value === playback.id ? attack.value : entry.defaults?.attack ?? '';
    choose(playback.id, values);
  }

  function renderEntry() {
    const entry = chosen();
    setText(byId('pb-about'), entry?.about || '');
    byId('pb-details').hidden = !entry?.about;
    byId('pb-sim').hidden = !entry || isReplay(entry);
    byId('pb-replay').hidden = !isReplay(entry);
    renderPublished();
  }

  function renderPublished() {
    const entry = chosen();
    const published = entry?.published;
    byId('pb-published').hidden = !published;
    // marked on the field too: on a short screen the table is below the fold
    for (const [name] of SIM_FIELDS.slice(0, 3)) {
      const label = form.querySelector(`label[for="pb-${name}"]`);
      const other = !!published && differs(published[name], input(name).value);
      label.classList.toggle('differs', other);
      label.title = other ? `Published: ${published[name]}` : '';
    }
    if (!published) return;
    const replay = isReplay(entry);
    const item = playing()?.items?.find((i) => i.id === entry.id);
    setText(byId('pb-pub-head'), replay ? 'Named in replay' : 'Chosen');
    const rows = SIM_FIELDS.slice(0, 3).map(([name, label]) => {
      const text = published[name] ?? 'not published';
      const value = replay ? item?.setup?.[name] : input(name).value;
      const other = !replay && differs(published[name], value);
      return el('tr', other ? { class: 'differs' } : {},
        el('th', { scope: 'row', text: label }),
        el('td', { text }),
        el('td', {}, el('span', { text: value === '' || value == null ? '–' : String(value) }),
          other ? el('span', { class: 'mark-differs', text: ' ≠', title: 'differs from the published setup' }) : null,
          other ? el('span', { class: 'sr-only', text: ' differs from the published setup' }) : null));
    });
    byId('pb-pub-rows').replaceChildren(...rows);
    const source = String(published.source ?? '');
    byId('pb-source').replaceChildren(...(source ? ['Source: ', /^https:\/\//.test(source)
      ? el('a', { href: source, rel: 'noreferrer', target: '_blank', text: source }) : source] : []));
  }

  function listEntries() {
    const key = JSON.stringify(catalogue.entries);
    if (key === listed) return;
    listed = key;
    const keep = picker.value;
    picker.replaceChildren(...GROUPS.map(([group, label]) => {
      const entries = catalogue.entries.filter((e) => e.group === group);
      return entries.length
        ? el('optgroup', { label }, ...entries.map((e) => el('option', { value: e.id, text: entryLabel(e) })))
        : null;
    }).filter(Boolean));
    if (entryById(keep)) {
      picker.value = keep;
      renderEntry();
    } else {
      dirty = false;
      synced = null;
      const first = entryById(playing()?.id) ?? catalogue.entries[0];
      if (first) choose(first.id);
    }
    sync();
  }

  // -- showing and hiding ---------------------------------------------------

  function renderVisibility() {
    const off = store.state.mode === 'live' || catalogue?.enabled === false || (!catalogue && !loadError);
    panel.hidden = off;
    tab.hidden = off;
    if (off) {
      if (app.dataset.tab === 'playback') shell.showTab('flows');
      return;
    }
    byId('pb-fields').hidden = !catalogue;
    setText(byId('pb-note'), catalogue?.note || '');
    byId('pb-note').hidden = !catalogue?.note;
    if (catalogue && !defaulted) {
      defaulted = true;
      if (!shell.narrow.matches) {
        panels.collapseByDefault(...Object.keys(COLLAPSE_BELOW_PX).filter((id) => innerHeight <= COLLAPSE_BELOW_PX[id]));
      }
      if (shell.narrow.matches && !tabChosen) shell.showTab('playback');
      shell.insets();
    }
  }

  async function load() {
    clearTimeout(retry);
    if (loading) return;
    loading = true;
    try {
      const data = await api.scenarios();
      if (!Array.isArray(data.entries)) throw new Error('talos web sent a list this page cannot read.');
      catalogue = data;
      if (loadError) status('');
      loadError = null;
      byId('signout').hidden = data.signed_in !== true;
      applyLimits();
      if (data.enabled !== false) listEntries();
    } catch (error) {
      if (!catalogue) {
        loadError = error.message;
        status(`The list of things to play did not load. ${error.message}`);
        retry = setTimeout(load, RETRY_MS);
      }
    } finally {
      loading = false;
      renderVisibility();
    }
  }

  // -- the strip ------------------------------------------------------------

  let drawn = '';
  function renderStrip() {
    if (paused) return; // it moves too: the countdown and the attack name
    const playback = store.state.mode === 'live' ? null : playing();
    strip.hidden = !playback;
    const next = store.state.connected ? randomText(playback, Date.now() / 1000 + skew)
      : playback?.random ? 'Random mix, disconnected' : '';
    setText(byId('np-random'), next);
    byId('np-random').hidden = !next;
    setText(byId('pb-next'), next);
    byId('pb-next').hidden = !next;
    if (!playback) return;
    const lines = (playback.items || []).slice(0, 3).map(itemLine);
    const key = JSON.stringify(lines);
    if (key === drawn) return;
    drawn = key;
    const said = lines.filter((line) => line.basis);
    byId('np-about').hidden = !said.length;
    byId('np-basis').replaceChildren(...said.map((line) =>
      el('li', { text: lines.length > 1 ? `${line.name}: ${line.basis}` : line.basis })));
    byId('np-items').replaceChildren(...lines.map((line) =>
      el('li', {},
        el('strong', { text: line.name }),
        el('span', { class: 'np-badge', 'data-kind': line.badge.toLowerCase(), text: line.badge }),
        line.attack ? el('span', { class: 'np-attack', text: line.attack }) : null,
        line.counts ? el('span', { class: 'np-counts', text: line.counts }) : null)));
  }

  // -- actions ----------------------------------------------------------------

  async function start(spec) {
    const before = edits;
    const { playback } = await api.play(spec);
    if (spec.id !== 'random') sent = spec;
    if (edits !== before) return; // changed while we waited: keep what is being typed
    if (spec.id !== 'random') {
      dirty = false;
      synced = null;
      sync(playback);
    }
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (gate.busy) return;
    clearInvalid();
    const { spec, error, field } = buildSpec(chosen(), {
      ...Object.fromEntries([...SIM_FIELDS.map(([n]) => n), 'speed', 'start'].map((n) => [n, input(n).value])),
      attack: attack.value,
    }, catalogue?.limits);
    if (error) {
      status(error);
      if (FIELDS.includes(field)) describe(field, true);
      input(field)?.focus();
      return;
    }
    act('play', play, () => start(spec));
  });
  random.addEventListener('click', () => act('random', random, () => start({ id: 'random' })));

  async function backToScratch() {
    const before = edits;
    await api.reset();
    store.select(null);
    store.resetFilter();
    onReset();
    if (edits !== before) return; // typed while we waited: keep it
    dirty = false;
    synced = null;
    sync();
  }
  reset.addEventListener('click', () => act('reset', reset, backToScratch));
  resetAll.addEventListener('click', () => act('reset-all', resetAll, backToScratch, 'reset-all-error'));

  function edited() {
    edits += 1;
    dirty = true;
    status('');
    renderPublished();
  }
  form.addEventListener('input', (event) => {
    const name = event.target.id.slice(3);
    if (FIELDS.includes(name)) describe(name);
    if (event.target === picker) {
      fill(chosen());
      renderEntry();
    }
    edited();
  });
  for (const button of form.querySelectorAll('button[data-step]')) {
    button.addEventListener('click', () => {
      const name = button.dataset.for;
      const [min, max] = catalogue?.limits?.[name] ?? [0, Infinity];
      const now = Number(input(name).value) || 0;
      input(name).value = Math.min(max, Math.max(min, now + Number(button.dataset.step)));
      describe(name);
      edited();
    });
  }
  document.querySelector('#tabs').addEventListener('click', () => { tabChosen = true; });

  store.on((type, payload) => {
    if (type === 'snapshot' && payload.now != null) skew = payload.now - Date.now() / 1000;
    if (type === 'connection') {
      // a new connection may be a restarted server with a different list
      if (payload.connected && !wasConnected) {
        status(''); // an "unreachable" left from the outage is no longer true
        status('', 'reset-all-error');
        load();
      }
      wasConnected = !!payload.connected;
      renderStrip();
    }
    if (type === 'snapshot' || type === 'playback') {
      sync();
      renderPublished();
      renderRandomButton();
      renderPlayButton();
      renderStrip();
      renderVisibility();
    }
  });
  setInterval(() => { if (playing()?.random) renderStrip(); }, 1000);
  new ResizeObserver(() => {
    app.style.setProperty('--np-h', `${strip.offsetHeight}px`);
    onResize();
  }).observe(strip);

  renderStrip();
  load();
}
