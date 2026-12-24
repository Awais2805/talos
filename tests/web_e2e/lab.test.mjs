// Real packets: agent-built lab (tests/web/lab) -> Zeek + Suricata via `talos sensor` -> `talos web` -> Chrome.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { REPO, launch, openPage, ready, shot, sleep, snapshot, startServer, until } from './helpers.mjs';

const PYTHON = process.env.TALOS_PYTHON ?? '/home/ar/.venvs/talos/bin/python';
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', timeout: 20000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();

function missing() {
  try { docker('info', '--format', '{{.ID}}'); } catch { return 'Docker is not available'; }
  for (const image of ['zeek/zeek:8.2.1']) {
    try { docker('image', 'inspect', '-f', '{{.Id}}', image); } catch { return `image ${image} is not pulled`; }
  }
  return false;
}
const skip = missing();
const labThings = () => [
  ...docker('ps', '-aq', '--filter', 'label=talos-lab=1').split('\n'),
  ...docker('network', 'ls', '-q', '--filter', 'label=talos-lab=1').split('\n'),
].filter(Boolean);

describe('real traffic lab', { skip, timeout: 120000 }, () => {
  let lab, labExit, server, browser, page, problems, existing;
  const root = mkdtempSync(join(tmpdir(), 'talos-lab-e2e-'));
  const out = join(root, 'logs'), logPath = join(root, 'lab.out');
  const labLog = () => readFileSync(logPath, 'utf8');
  // SIGTERM, never SIGKILL: the lab removes its own containers on the way out.
  const killLab = () => lab?.kill('SIGTERM');

  before(async () => {
    existing = new Set(labThings());
    const fd = openSync(logPath, 'w');
    lab = spawn(PYTHON, ['-u', 'tests/web/lab/lab.py', '--out', out, '--suricata', '--every', '8'],
      { cwd: REPO, stdio: ['ignore', fd, fd] });
    closeSync(fd);
    labExit = once(lab, 'exit');
    process.on('exit', killLab);
    await until(() => {
      if (lab.exitCode !== null) throw new Error(labLog());
      return labLog().includes('traffic sent');
    }, { timeout: 70000, every: 500, what: 'the lab to send traffic' });
    server = await startServer(['--logs', out]);
    browser = await launch();
    ({ page, problems } = await openPage(browser, server.url));
    await ready(page);
  });
  after(async () => {
    await browser?.close();
    await server?.stop();
    killLab();
    if (lab) await labExit;
    process.removeListener('exit', killLab);
    const left = labThings().filter((id) => !existing.has(id));
    assert.deepEqual(left, [], `lab left containers or networks behind; lab output:\n${labLog()}`);
    rmSync(root, { recursive: true, force: true });
  });

  it('brings real flows and both LAB alerts to the browser, marked as Suricata', async (t) => {
    const want = ['LAB marker request', 'LAB port sweep'];
    const state = () => page.evaluate(() => {
      const s = window.__talos.store.state;
      return {
        mode: s.mode, flows: [...s.flows.values()], alerts: s.alerts,
        sensors: [...s.sensors.values()], hosts: [...s.hosts.values()],
        placed: [...s.hosts.keys()].every((ip) => window.__talos.layout.hostPosition(ip)),
      };
    });
    const s = await until(async () => {
      const s = await state();
      const marked = (sig) => s.alerts.some((a) => a.signature === sig && s.flows.some((f) => f.id === a.flow_id && f.verdict.status === 'alert'));
      s.pending = want.filter((sig) => !marked(sig));
      t.pending = `flows=${s.flows.length} alerts=${s.alerts.map((a) => `${a.signature}->${a.flow_id}`).slice(0, 6)}`;
      return !s.pending.length && s;
    }, { timeout: 30000, every: 500, what: 'flows marked by both alerts' }).catch(async (e) => {
      const snap = await snapshot(server);
      throw new Error(`${e.message}; ${t.pending}; server flows=${snap.flows.length}; lab: ${labLog().slice(-600)}`);
    });
    assert.equal(s.mode, 'live');
    const [sensor] = s.sensors;
    assert.deepEqual([sensor.id, sensor.kind, sensor.state], ['lab', 'zeek', 'up']);
    assert.ok(sensor.tools.includes('suricata') && sensor.networks.length);
    for (const port of [80, 7000]) assert.ok(s.flows.some((f) => f.dport === port), `no flow to port ${port}`);
    for (const sig of want) {
      const a = s.alerts.find((a) => a.signature === sig && s.flows.some((f) => f.id === a.flow_id));
      const f = s.flows.find((f) => f.id === a.flow_id);
      assert.equal(f.verdict.source, 'suricata', sig);
      assert.equal(a.source, 'suricata');
    }
    assert.ok(s.placed, 'a host has no 3D position');
    assert.ok(s.hosts.filter((h) => h.internal && h.sensor === 'lab').length >= 3, 'lab hosts not on the sensor network');
    t.diagnostic(`flows=${s.flows.length} hosts=${s.hosts.length} alerts=${s.alerts.length} capture_loss=${sensor.capture_loss}`);
    await sleep(2500);
    const text = await page.locator('#alert-list').innerText();
    for (const sig of want) assert.ok(text.includes(sig), `${sig} not listed`);
    await shot(page, 'lab');
    assert.deepEqual(problems, { console: [], page: [], failed: [], external: [], csp: [], dialogs: [] });
  });
});
