// Pure curve maths for the flow arcs: no three.js, no allocation when sampling.
export const SEGMENTS = 32;
export const POINTS = SEGMENTS + 1;

const FINE = 24;
const fine = new Float64Array((FINE + 1) * 3);
const lengths = new Float64Array(FINE + 1);

const finite = (p) => !!p && Number.isFinite(p.x) && Number.isFinite(p.y) && Number.isFinite(p.z);

// Cubic Bezier p0..p3 (arrays of 3) written to out as `count`+1 points equally spaced by arc length.
function cubic(p0, p1, p2, p3, out, start, count) {
  let total = 0;
  for (let i = 0; i <= FINE; i++) {
    const t = i / FINE, s = 1 - t;
    const a = s * s * s, b = 3 * s * s * t, c = 3 * s * t * t, d = t * t * t;
    for (let k = 0; k < 3; k++) fine[i * 3 + k] = a * p0[k] + b * p1[k] + c * p2[k] + d * p3[k];
    if (i) {
      const j = i * 3;
      total += Math.hypot(fine[j] - fine[j - 3], fine[j + 1] - fine[j - 2], fine[j + 2] - fine[j - 1]);
    }
    lengths[i] = total;
  }
  let i = 1;
  for (let n = 0; n <= count; n++) {
    const want = (total * n) / count;
    while (i < FINE && lengths[i] < want) i++;
    const span = lengths[i] - lengths[i - 1];
    const f = span > 0 ? Math.min(1, (want - lengths[i - 1]) / span) : 0;
    for (let k = 0; k < 3; k++) {
      const lo = fine[(i - 1) * 3 + k];
      out[start + n * 3 + k] = lo + (fine[i * 3 + k] - lo) * f;
    }
  }
  return total;
}

/**
 * Fill out[offset .. offset + POINTS*3) with the arc from a to b. With `via`, the arc passes
 * exactly through it at point index SEGMENTS/2.
 * @param {number} lift arc height as a fraction of the leg length
 * @param {number} maxHeight cap on that height
 * @returns {{length:number, first:number}|null} total length and the length up to point SEGMENTS/2;
 *   null if an end is missing or not a number
 */
export function buildPath(out, offset, a, b, via, lift, maxHeight = Infinity) {
  if (!finite(a) || !finite(b)) return null;
  const A = [a.x, a.y, a.z], B = [b.x, b.y, b.z];
  const up = (from, to, f, h) => [
    from[0] + (to[0] - from[0]) * f, from[1] + (to[1] - from[1]) * f + h, from[2] + (to[2] - from[2]) * f,
  ];
  const height = (from, to) => Math.min(maxHeight, lift * Math.hypot(to[0] - from[0], to[2] - from[2])) + 0.2;
  const half = SEGMENTS / 2;

  if (!finite(via)) {
    const h = height(A, B) / 0.75; // a cubic reaches 3/4 of its control height
    cubic(A, up(A, B, 1 / 3, h), up(A, B, 2 / 3, h), B, out, offset, SEGMENTS);
    let length = 0, first = 0;
    for (let i = 1; i <= SEGMENTS; i++) {
      const j = offset + i * 3;
      length += Math.hypot(out[j] - out[j - 3], out[j + 1] - out[j - 2], out[j + 2] - out[j - 1]);
      if (i === half) first = length;
    }
    return { length, first };
  }

  const S = [via.x, via.y, via.z];
  // shared horizontal tangent at the sensor, so the two legs join without a kink
  let tx = B[0] - A[0], tz = B[2] - A[2];
  const n = Math.hypot(tx, tz) || 1;
  tx /= n; tz /= n;
  const k1 = Math.hypot(S[0] - A[0], S[2] - A[2]) / 3;
  const k2 = Math.hypot(B[0] - S[0], B[2] - S[2]) / 3;
  const first = cubic(A, up(A, S, 1 / 3, height(A, S)), [S[0] - tx * k1, S[1], S[2] - tz * k1], S,
    out, offset, half);
  const second = cubic(S, [S[0] + tx * k2, S[1], S[2] + tz * k2], up(S, B, 2 / 3, height(S, B)), B,
    out, offset + half * 3, half);
  return { length: first + second, first };
}

/** Point and unit tangent at distance `dist` along a built path; writes [x,y,z,tx,ty,tz] to out. */
export function samplePath(points, offset, length, first, dist, out) {
  const half = SEGMENTS / 2;
  const d = Math.min(Math.max(dist, 0), length);
  let u = d < first || length <= first
    ? (first > 0 ? (d / first) * half : 0)
    : half + ((d - first) / (length - first)) * half;
  u = Math.min(Math.max(u, 0), SEGMENTS);
  const i = Math.min(SEGMENTS - 1, Math.floor(u));
  const f = u - i;
  const j = offset + i * 3;
  const dx = points[j + 3] - points[j], dy = points[j + 4] - points[j + 1], dz = points[j + 5] - points[j + 2];
  const n = Math.hypot(dx, dy, dz);
  out[0] = points[j] + dx * f;
  out[1] = points[j + 1] + dy * f;
  out[2] = points[j + 2] + dz * f;
  out[3] = n > 0 ? dx / n : 1;
  out[4] = n > 0 ? dy / n : 0;
  out[5] = n > 0 ? dz / n : 0;
  return out;
}
