import test from 'node:test';
import assert from 'node:assert/strict';
import { POINTS, SEGMENTS, buildPath, samplePath } from '../../src/talos/web/static/js/scene/paths.js';

const P = (x, y, z) => ({ x, y, z });
const at = (pts, i) => [pts[i * 3], pts[i * 3 + 1], pts[i * 3 + 2]];
const close = (a, b) => a.forEach((v, k) => assert.ok(Math.abs(v - b[k]) < 1e-4, `${a} != ${b}`));
const step = (pts, i) => Math.hypot(...at(pts, i).map((v, k) => v - at(pts, i - 1)[k]));

test('plain arc starts and ends on the hosts and rises between them', () => {
  const pts = new Float32Array(POINTS * 3);
  const built = buildPath(pts, 0, P(0, 0, 0), P(10, 0, 0), null, 0.2);
  close(at(pts, 0), [0, 0, 0]);
  close(at(pts, SEGMENTS), [10, 0, 0]);
  assert.ok(pts[(SEGMENTS / 2) * 3 + 1] > 1);
  assert.ok(built.length > 10 && built.first > 0 && built.first < built.length);
});

test('maxHeight keeps an arc low', () => {
  const pts = new Float32Array(POINTS * 3);
  buildPath(pts, 0, P(0, 0, 0), P(100, 0, 0), null, 0.5, 2);
  for (let i = 0; i < POINTS; i++) assert.ok(pts[i * 3 + 1] <= 2.2 + 1e-4);
});

test('via path passes exactly through the sensor, without a kink', () => {
  const pts = new Float32Array(POINTS * 3 + 6);
  const sensor = P(3, 1, -7);
  buildPath(pts, 6, P(0, 0, 0), P(12, 0, -20), sensor, 0.2);
  const path = pts.subarray(6);
  const mid = SEGMENTS / 2;
  close(at(path, mid), [3, 1, -7]);
  const before = at(path, mid).map((v, k) => (v - at(path, mid - 1)[k]) / step(path, mid));
  const after = at(path, mid + 1).map((v, k) => (v - at(path, mid)[k]) / step(path, mid + 1));
  assert.ok(before.reduce((sum, v, k) => sum + v * after[k], 0) > 0.85);
});

test('sampling moves at even speed and returns unit tangents', () => {
  const pts = new Float32Array(POINTS * 3);
  const { length, first } = buildPath(pts, 0, P(0, 0, 0), P(30, 0, 0), P(5, 0, 2), 0.2);
  const out = new Float64Array(6);
  let prev = [...samplePath(pts, 0, length, first, 0, out)];
  for (let i = 1; i <= 50; i++) {
    const now = [...samplePath(pts, 0, length, first, (length * i) / 50, out)];
    const d = Math.hypot(now[0] - prev[0], now[1] - prev[1], now[2] - prev[2]);
    assert.ok(d > (length / 50) * 0.7 && d < (length / 50) * 1.1, `step ${d}`);
    assert.ok(Math.abs(Math.hypot(now[3], now[4], now[5]) - 1) < 1e-6);
    prev = now;
  }
  close(prev.slice(0, 3), [30, 0, 0]);
});

test('missing or bad ends give null; coincident ends and a bad sensor give no NaN', () => {
  const pts = new Float32Array(POINTS * 3);
  assert.equal(buildPath(pts, 0, null, P(1, 0, 0), null, 0.2), null);
  assert.equal(buildPath(pts, 0, P(1, 0, 0), P(NaN, 0, 0), null, 0.2), null);
  const out = new Float64Array(6);
  for (const via of [null, P(1, 0, 1), P(NaN, 0, 0)]) {
    const { length, first } = buildPath(pts, 0, P(1, 0, 1), P(1, 0, 1), via, 0.2);
    assert.ok([...pts].every(Number.isFinite));
    assert.ok([...samplePath(pts, 0, length, first, length / 3, out)].every(Number.isFinite));
  }
  assert.ok([...samplePath(pts, 0, 0, 0, 0, out)].every(Number.isFinite));
});
