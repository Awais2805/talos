// Neighbouring hosts of a 30-host network keep a gap at least as wide as a host,
// measured from the cubes as they are drawn on a 1440x900 screen.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { app, clean, logDir, play, settled, shot, sleep, startServer, until } from './helpers.mjs';

/** For each internal host, the clear screen distance to its nearest neighbour over its own width. */
const measure = (page) => page.evaluate(() => {
  const { stage } = window.__talos;
  const canvas = document.querySelector('canvas').getBoundingClientRect();
  stage.camera.updateMatrixWorld();
  const hosts = [];
  stage.scene.traverseVisible((o) => {
    if (!o.isInstancedMesh || o.geometry.type !== 'BoxGeometry') return;
    const { position } = o.geometry.attributes;
    const m = o.matrixWorld.clone();
    for (let i = 0; i < o.count; i++) {
      o.getMatrixAt(i, m);
      m.premultiply(o.matrixWorld);
      const corners = [];
      for (let k = 0; k < position.count; k++) {
        const v = stage.camera.position.clone().fromBufferAttribute(position, k).applyMatrix4(m).project(stage.camera);
        corners.push([canvas.x + ((v.x + 1) / 2) * canvas.width, canvas.y + ((1 - v.y) / 2) * canvas.height]);
      }
      const centre = [0, 1].map((d) => (Math.min(...corners.map((c) => c[d])) + Math.max(...corners.map((c) => c[d]))) / 2);
      hosts.push({ corners, centre });
    }
  });
  // half the extent of a cube along the unit direction u
  const reach = (h, u) => Math.max(...h.corners.map((c) => (c[0] - h.centre[0]) * u[0] + (c[1] - h.centre[1]) * u[1]));
  const out = hosts.map((a) => {
    let worst = null;
    for (const b of hosts) {
      if (a === b) continue;
      const d = [b.centre[0] - a.centre[0], b.centre[1] - a.centre[1]];
      const length = Math.hypot(...d);
      const u = d.map((x) => x / length);
      const mine = reach(a, u), theirs = reach(b, [-u[0], -u[1]]);
      const ratio = (length - mine - theirs) / (mine + theirs);
      if (!worst || ratio < worst.ratio) worst = { ratio, gap: length - mine - theirs, width: mine + theirs };
    }
    return worst;
  });
  out.sort((a, b) => a.ratio - b.ratio);
  return { hosts: hosts.length, worst: out[0], median: out[out.length >> 1] };
});

function check(t, m, atLeast) {
  t.diagnostic(`${m.hosts} hosts; closest pair: gap ${m.worst.gap.toFixed(1)} px, host ${m.worst.width.toFixed(1)} px; `
    + `median gap/width ${m.median.ratio.toFixed(2)}`);
  assert.ok(m.hosts >= atLeast, `only ${m.hosts} hosts drawn`);
  assert.ok(m.worst.ratio >= 1, `neighbours ${m.worst.gap.toFixed(1)} px apart, host ${m.worst.width.toFixed(1)} px wide`);
}

describe('spacing', { timeout: 60000 }, () => {
  it('a live network of 30 hosts at 1440x900', async (t) => {
    const dir = logDir();
    dir.start();
    dir.writeConn(...Array.from({ length: 29 }, (_, i) => dir.conn({ 'id.orig_h': `10.9.0.${10 + i}`, 'id.resp_h': '10.9.0.200' })));
    const a = await app(['--logs'], { server: await startServer(['--logs', dir.dir]) });
    try {
      await until(() => a.page.evaluate(() => window.__talos.store.state.hosts.size === 30), { what: '30 hosts' });
      await settled(a.page);
      await shot(a.page, 'spacing-live-30');
      check(t, await measure(a.page), 30);
      clean(a.problems);
    } finally {
      dir.stopBeating();
      await a.close();
    }
  });

  it('simulated networks of 30 hosts: one plate with victims set apart, and two plates of users and servers', async (t) => {
    const a = await app();
    try {
      for (const [id, victims, benign] of [['scan', 10, 20], ['office', 30, 30]]) {
        await play(a.page, id, { attackers: 3, victims, benign, rate: 100 });
        await until(() => a.page.evaluate((n) => [...window.__talos.store.state.hosts.values()].filter((h) => h.internal).length === n,
          victims + benign), { timeout: 8000, what: 'every host' });
        await sleep(500);
        await settled(a.page).catch(() => {});
        await shot(a.page, `spacing-${id}`);
        check(t, await measure(a.page), victims + benign);
      }
      clean(a.problems);
    } finally {
      await a.close();
    }
  });
});
