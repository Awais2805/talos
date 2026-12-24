// WCAG 2.2 contrast over the colour pairs app.css actually puts together.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const css = readFileSync(new URL('../../src/talos/web/static/css/app.css', import.meta.url), 'utf8');
const tokens = Object.fromEntries([...css.match(/:root\s*{[^}]*}/)[0].matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})\b/g)]
  .map((m) => [m[1], m[2]]));

function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function ratio(a, b) {
  assert.ok(tokens[a] && tokens[b], `token --${a} or --${b} is missing`);
  const [hi, lo] = [luminance(tokens[a]), luminance(tokens[b])].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
const check = (fore, backs, min) => {
  for (const f of fore) for (const b of backs) {
    assert.ok(ratio(f, b) >= min, `--${f} on --${b} is ${ratio(f, b).toFixed(2)}, needs ${min}`);
  }
};

test('text is at least 4.5:1 on every surface and state it appears on', () => {
  // selected covers table rows; raised covers hover, pressed cards and every button
  check(['text', 'muted', 'attack', 'benign', 'unscored', 'sensor'], ['bg', 'panel', 'raised', 'selected'], 4.5);
  check(['bg'], ['sensor'], 4.5); // SIMULATED and REPLAY + SIMULATED badges
});

test('control borders and the focus ring are at least 3:1', () => {
  check(['edge', 'muted'], ['bg', 'panel', 'raised'], 3);
  check(['focus'], ['bg', 'panel', 'raised', 'selected'], 3);
});

test('controls use the visible border token and text is never dimmed with opacity', () => {
  assert.match(css, /button, select[^{]*{[^}]*border: 1px solid var\(--edge\)/);
  // `opacity: 1` is allowed: it undoes another sheet's dimming
  assert.doesNotMatch(css, /[^-]opacity:\s*0?\./);
});
