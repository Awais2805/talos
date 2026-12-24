// Shared harness: a real `talos web` process, a real headless Chrome, and a log directory writer.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { appendFileSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { get as httpGet } from 'node:http';
import { get as httpsGet } from 'node:https';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { chromium } from 'playwright-core';

export { sleep };
export const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PYTHON = process.env.TALOS_PYTHON ?? '/home/ar/.venvs/talos/bin/python';
const CHROME = process.env.CHROME ?? '/usr/bin/google-chrome';
export const SHOTS = process.env.TALOS_SHOTS ?? join(tmpdir(), 'talos-web-shots');
export { PYTHON };
// The repository has a config.yml of its own: without this the catalogue would
// list whatever datasets happen to be on this machine.
const NO_CONFIG = join(tmpdir(), 'talos-e2e-no-config.yml');

// A test run killed from outside (timeout, Ctrl-C) must not leave servers behind.
const children = new Set(), directories = new Set();
process.on('exit', () => {
  for (const c of children) c.kill('SIGKILL');
  for (const d of directories) rmSync(d, { recursive: true, force: true });
});
for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => process.exit(1));

export async function freePort() {
  const s = createServer().listen(0, '127.0.0.1');
  await once(s, 'listening');
  const { port } = s.address();
  s.close();
  await once(s, 'close');
  return port;
}

/** Poll `fn` until it returns something truthy; returns that value. */
export async function until(fn, { timeout = 10000, every = 100, what = 'condition' } = {}) {
  const end = Date.now() + timeout;
  let last;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) { last = e; }
    if (Date.now() > end) throw new Error(`timed out after ${timeout} ms waiting for ${what}${last ? `: ${last.message}` : ''}`);
    await sleep(every);
  }
}

/** GET /healthz, accepting the throwaway certificate of a TLS test. */
function healthy(url) {
  const get = url.startsWith('https:') ? httpsGet : httpGet;
  return new Promise((resolve, reject) => {
    const req = get(`${url}/healthz`, { rejectUnauthorized: false, timeout: 1000, agent: false }, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

export async function startServer(args = [], { port, config = NO_CONFIG, env = {}, scheme = 'http' } = {}) {
  port ??= await freePort();
  const proc = spawn(PYTHON, ['-m', 'talos.cli', 'web', ...args, '--port', String(port)],
    { cwd: REPO, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, TALOS_CONFIG: config, ...env } });
  children.add(proc);
  proc.on('exit', () => children.delete(proc));
  let log = '';
  proc.stdout.on('data', (d) => { log += d; });
  proc.stderr.on('data', (d) => { log += d; });
  const exited = once(proc, 'exit');
  const gone = () => proc.exitCode !== null || proc.signalCode !== null;
  const url = `${scheme}://127.0.0.1:${port}`;
  const stop = async (signal = 'SIGTERM') => {
    if (gone()) return;
    proc.kill(signal);
    const hard = setTimeout(() => proc.kill('SIGKILL'), 4000);
    await exited;
    clearTimeout(hard);
  };
  try {
    await until(async () => {
      if (gone()) throw new Error('server exited');
      return healthy(url);
    }, { timeout: 15000, what: '/healthz' });
  } catch (e) {
    await stop();
    throw new Error(`${e.message}\n--- server output ---\n${log}`);
  }
  return { port, url, proc, stop, log: () => log };
}

export async function snapshot(server) {
  return (await fetch(`${server.url}/api/snapshot`, { signal: AbortSignal.timeout(5000) })).json();
}

export function launch() {
  return chromium.launch({
    executablePath: CHROME, headless: true,
    args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist'],
  });
}

/** POST a playback request the way the page does. Returns {status, body}. */
export async function post(server, path, body = {}, headers = { 'Content-Type': 'application/json' }) {
  const res = await fetch(`${server.url}${path}`, {
    method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body),
    signal: AbortSignal.timeout(20000),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* plain text refusal */ }
  return { status: res.status, body: json ?? text };
}

/** A page that records everything that should never happen. */
export async function openPage(browser, url, { viewport = { width: 1280, height: 720 }, ...options } = {}) {
  const context = await browser.newContext({ viewport, ...options });
  const page = await context.newPage();
  const problems = { console: [], page: [], failed: [], external: [], csp: [], dialogs: [] };
  page.on('console', (m) => { if (m.type() === 'error') problems.console.push(`${m.text()} ${m.location().url ?? ''}`.trim()); });
  page.on('pageerror', (e) => problems.page.push(String(e.stack ?? e)));
  page.on('requestfailed', (r) => problems.failed.push(`${r.url()} ${r.failure()?.errorText}`));
  page.on('response', (r) => { if (r.status() >= 400) problems.failed.push(`${r.url()} HTTP ${r.status()}`); });
  page.on('dialog', (d) => { problems.dialogs.push(d.message()); d.dismiss().catch(() => {}); });
  context.on('request', (r) => {
    const u = new URL(r.url());
    if (/^https?:|^wss?:/.test(u.protocol) && u.hostname !== '127.0.0.1') problems.external.push(r.url());
  });
  await page.exposeFunction('__cspReport', (v) => problems.csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) =>
      window.__cspReport(`${e.violatedDirective} ${e.blockedURI} ${e.sourceFile}:${e.lineNumber}`));
  });
  await page.goto(url, { waitUntil: 'load', timeout: 20000 });
  return { context, page, problems };
}

/** Wait for main.js to wire up and the first snapshot to land. */
export function ready(page) {
  return until(() => page.evaluate(() => !!(window.__talos?.store.state.mode && window.__talos.stage)),
    { timeout: 20000, what: 'window.__talos with a snapshot' });
}

export function shot(page, name, options = {}) {
  mkdirSync(SHOTS, { recursive: true });
  // caret:'initial' stops Playwright injecting a <style>, which the page's CSP would report.
  return page.screenshot({ path: join(SHOTS, `${name}.png`), caret: 'initial', timeout: 20000, ...options });
}

/** Screenshot of the canvas with every panel hidden, decoded to RGBA in a blank page. */
export async function canvasPixels(browser, page) {
  const box = await page.evaluate(() => {
    const canvas = document.querySelector('canvas');
    window.__hidden = [...document.body.querySelectorAll('*')]
      .filter((el) => el !== canvas && !el.contains(canvas))
      .map((el) => { const was = el.style.visibility; el.style.visibility = 'hidden'; return [el, was]; });
    const r = canvas.getBoundingClientRect();
    return { x: r.x, y: r.y, width: r.width, height: r.height };
  });
  let png;
  try {
    png = await page.screenshot({ clip: box, caret: 'initial', timeout: 20000 });
  } finally {
    await page.evaluate(() => { for (const [el, was] of window.__hidden) el.style.visibility = was; });
  }
  const blank = await browser.newPage();
  try {
    return await blank.evaluate(async (b64) => {
      const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      const bmp = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
      const g = new OffscreenCanvas(bmp.width, bmp.height).getContext('2d');
      g.drawImage(bmp, 0, 0);
      const d = g.getImageData(0, 0, bmp.width, bmp.height).data;
      // every 4th pixel each way is plenty to tell a scene from a flat fill
      const px = [];
      for (let y = 0; y < bmp.height; y += 4) {
        for (let x = 0; x < bmp.width; x += 4) {
          const i = (y * bmp.width + x) * 4;
          px.push((d[i] << 16) | (d[i + 1] << 8) | d[i + 2]);
        }
      }
      return px;
    }, png.toString('base64'));
  } finally {
    await blank.close();
  }
}

export function pixelStats(px) {
  const counts = new Map();
  for (const c of px) counts.set(c, (counts.get(c) ?? 0) + 1);
  return { colours: counts.size, nonBackground: 1 - Math.max(...counts.values()) / px.length };
}

/** A log directory as `talos sensor` writes it. */
export function logDir({ id = 'e2e', name = 'E2E sensor', networks = ['10.9.0.0/24'] } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'talos-e2e-'));
  directories.add(dir);
  const started = Date.now() / 1000;
  let timer = null;
  let uid = 0;
  const beat = (state = 'running') => {
    writeFileSync(join(dir, 'sensor.json.tmp'), JSON.stringify({
      id, name, host: 'e2e-host', interface: 'eth-test', networks, tools: ['zeek', 'suricata'],
      state, started, heartbeat: Date.now() / 1000, message: null,
    }));
    renameSync(join(dir, 'sensor.json.tmp'), join(dir, 'sensor.json'));
  };
  const lines = (file, records) =>
    appendFileSync(join(dir, file), records.map((r) => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n');
  return {
    dir, id,
    start() { beat(); timer = setInterval(beat, 1000); },
    stopBeating() { clearInterval(timer); timer = null; },
    stopped() { this.stopBeating(); beat('stopped'); },
    conn(o = {}) {
      return {
        ts: Date.now() / 1000 - 0.5, uid: `C${id}${++uid}`, 'id.orig_h': '10.9.0.10', 'id.orig_p': 40000 + (uid % 20000),
        'id.resp_h': '10.9.0.20', 'id.resp_p': 80, proto: 'tcp', service: 'http', duration: 0.2,
        orig_bytes: 120, resp_bytes: 900, orig_pkts: 4, resp_pkts: 3, conn_state: 'SF', ...o,
      };
    },
    /** A Suricata EVE alert on the same 5-tuple as a conn record. */
    alertFor(c, signature, o = {}) {
      return {
        timestamp: new Date(c.ts * 1000 + 50).toISOString().replace('Z', '+0000'), event_type: 'alert',
        src_ip: c['id.orig_h'], src_port: c['id.orig_p'], dest_ip: c['id.resp_h'], dest_port: c['id.resp_p'],
        proto: c.proto.toUpperCase(),
        alert: { signature, signature_id: 1, category: 'E2E test', severity: 2 }, ...o,
      };
    },
    writeConn(...records) { lines('conn.log', records); },
    writeEve(...records) { lines('eve.json', records); },
  };
}

export const flowId = (dir, c) => `${dir.id}:${c.uid}`;

/** The flow as the browser's store holds it, or null. */
export function pageFlow(page, id) {
  return page.evaluate((id) => window.__talos.store.state.flows.get(id) ?? null, id);
}

// -- playback ---------------------------------------------------------------

/** A server, a browser and one page with a snapshot; close() undoes all three. */
export async function app(args = [], { server: given, ...options } = {}) {
  const server = given ?? await startServer(args);
  let browser;
  try {
    browser = await launch();
    const opened = await openPage(browser, server.url, { viewport: { width: 1440, height: 900 }, ...options });
    await ready(opened.page);
    await until(() => opened.page.locator('#pb-entry option').count(), { what: 'the catalogue in the picker' })
      .catch((e) => { if (!args.includes('--logs')) throw e; });
    return { server, browser, ...opened, close: async () => { await browser.close(); await server.stop(); } };
  } catch (e) {
    await browser?.close();
    await server.stop();
    throw e;
  }
}

export const playing = (page) => page.evaluate(() => window.__talos.store.state.playback);
export const epochOf = (page) => page.evaluate(() => window.__talos.store.state.epoch);

/** Fill the playback form like a person would, without pressing Play. */
export async function fillForm(page, id, values = {}) {
  if (id) await page.selectOption('#pb-entry', id);
  for (const [name, value] of Object.entries(values)) {
    if (name === 'attack') await page.selectOption('#pb-attack', value);
    else await page.fill(`#pb-${name}`, String(value));
  }
}

/** Choose, press Play, and wait until the page shows the new playback. */
export async function play(page, id, values = {}) {
  await fillForm(page, id, values);
  const before = await epochOf(page);
  await page.click('#pb-play');
  return until(async () => {
    const status = (await page.locator('#pb-status').innerText()).trim();
    if (status) throw new Error(`page says: ${status}`);
    // both from one look at the store, or the snapshot can land between them
    return page.evaluate((before) => {
      const { epoch, playback } = window.__talos.store.state;
      return epoch !== before && playback;
    }, before);
  }, { timeout: 15000, what: `playback of ${id}` });
}

/** Keep every address the store receives, from now and across resets (which clear it). */
export function watch(page) {
  return page.evaluate(() => {
    const { store } = window.__talos;
    const drawn = () => {
      const out = { instances: 0, ribbon: 0, labels: 0 };
      window.__talos.stage?.scene.traverseVisible((o) => {
        if (o.isInstancedMesh) out.instances += o.count;
        else if (o.isMesh && o.geometry.index && Number.isFinite(o.geometry.drawRange.count)) out.ribbon += o.geometry.drawRange.count;
        else if (o.isSprite) out.labels++;
      });
      return out;
    };
    const fresh = () => ({ ips: new Set(), flows: [], resets: 0, atReset: null });
    const seen = (window.__seen = fresh());
    const add = (f) => {
      seen.ips.add(f.src);
      seen.ips.add(f.dst);
      if (seen.flows.length < 6000) seen.flows.push(f);
    };
    for (const f of store.state.flows.values()) add(f);
    store.on((type, data) => {
      if (type === 'reset') {
        seen.ips.clear();
        seen.flows.length = 0;
        seen.resets++;
        // the snapshot that ends the old picture, as it came from the server, and
        // what the 3D layers (subscribed before this) still draw at that moment
        seen.atReset = { ...JSON.parse(JSON.stringify(data)), drawn: drawn() };
      }
      if (type === 'flows' || type === 'reset') for (const f of data.flows ?? []) add(f);
    });
  });
}

/** Distinct addresses seen so far, by the role the playback gives them. */
export function castSeen(page) {
  return page.evaluate(() => {
    const { roles } = window.__talos.store.state;
    const out = { attacker: [], victim: [], 'benign user': [], none: [] };
    for (const ip of window.__seen.ips) out[roles.get(ip) ?? 'none'].push(ip);
    for (const list of Object.values(out)) list.sort();
    return out;
  });
}

export const counts = (cast) => ({ attackers: cast.attacker.length, victims: cast.victim.length, benign: cast['benign user'].length });

export const clean = (problems) =>
  assert.deepEqual(problems, { console: [], page: [], failed: [], external: [], csp: [], dialogs: [] });

export const camera = (page) => page.evaluate(() => {
  const { stage } = window.__talos;
  return { at: stage.camera.position.toArray(), to: stage.controls.target.toArray() };
});
export const moved = (a, b) => Math.hypot(...a.at.map((v, i) => v - b.at[i]), ...a.to.map((v, i) => v - b.to[i]));

/** The camera once it has stopped easing and reframing. */
export async function settled(page) {
  let last = await camera(page);
  return until(async () => {
    await sleep(900);
    const now = await camera(page);
    const still = moved(last, now) < 0.05;
    last = now;
    return still && now;
  }, { timeout: 12000, what: 'camera at rest' });
}

export const DEFAULT_FILTER = { verdict: 'all', proto: 'all', sensor: 'all', text: '' };

/** Selection, filters, table pause and camera all moved away from where they start. */
export async function disturb(page) {
  await page.selectOption('#f-verdict', 'labelled_attack');
  await page.selectOption('#f-proto', 'tcp');
  await page.selectOption('#f-sensor', { index: 1 });
  await page.fill('#f-text', '10.');
  await page.evaluate(() => window.__talos.store.select('host', [...window.__talos.store.state.hosts.keys()][0]));
  const box = await page.locator('canvas').boundingBox();
  const x = box.x + box.width / 2, y = box.y + 120;
  await page.mouse.move(x, y);
  await page.mouse.down();
  await page.mouse.move(x + 220, y + 60, { steps: 8 });
  await page.mouse.up();
  await page.mouse.wheel(0, -600);
  await sleep(800);
}

/** Selection and filters are back where they start, in the store and in the controls. */
export async function assertUntouched(page) {
  const got = await page.evaluate(() => ({
    selection: window.__talos.store.state.selection,
    filter: { ...window.__talos.store.state.filter },
    controls: Object.fromEntries(['verdict', 'proto', 'sensor', 'text'].map((n) => [n, document.querySelector(`#f-${n}`).value])),
  }));
  assert.deepEqual(got, { selection: null, filter: DEFAULT_FILTER, controls: DEFAULT_FILTER });
}
