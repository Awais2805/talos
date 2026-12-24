import test from 'node:test';
import assert from 'node:assert/strict';
import * as f from '../../src/talos/web/static/js/ui/format.js';

test('null is "not measured", never 0', () => {
  for (const format of [f.bytes, f.number, f.percent, f.seconds, f.clock, f.dateTime]) {
    assert.equal(format(null), 'not measured');
    assert.equal(format(undefined), 'not measured');
  }
  assert.equal(f.flowBytes({ orig_bytes: null, resp_bytes: null }), 'not measured');
  assert.equal(f.flowBytes({ orig_bytes: 100, resp_bytes: null }), '≥ 100 B');
  assert.equal(f.flowBytes({ orig_bytes: 0, resp_bytes: 0 }), '0 B');
});

test('sizes, counts, ages and endpoints', () => {
  assert.equal(f.bytes(999), '999 B');
  assert.equal(f.bytes(999_999), '1.0 MB');
  assert.equal(f.bytes(1234), '1.2 kB');
  assert.equal(f.number(12_345), '12.3k');
  assert.equal(f.number(0.25), '0.3');
  assert.equal(f.age(null), 'never');
  assert.equal(f.age(-2), '0 s ago');
  assert.equal(f.age(125), '2 min ago');
  assert.equal(f.endpoint('10.0.0.1', 80), '10.0.0.1:80');
  assert.equal(f.endpoint('fe80::1', 80), '[fe80::1]:80');
  assert.equal(f.endpoint('10.0.0.1', null), '10.0.0.1');
});

test('every judged verdict names its source, and unscored is not benign', () => {
  const unscored = f.verdictParts({ status: 'unscored' });
  assert.deepEqual([unscored.tone, unscored.word, unscored.source], ['unscored', 'Unscored', null]);
  const alert = f.verdictParts({ status: 'alert', source: 'suricata', detail: 'ET SCAN' });
  assert.deepEqual([alert.tone, alert.source, alert.what], ['attack', 'suricata', 'ET SCAN']);
  assert.equal(f.verdictParts({ status: 'labelled', klass: 'benign', source: 'label:schedule' }).tone, 'benign');
  assert.equal(f.verdictParts({ status: 'labelled', klass: 'dos' }).source, 'source not given');
});

test('mode and connection wording', () => {
  assert.equal(f.modeBadge('demo'), 'SIMULATED');
  assert.equal(f.modeBadge('replay'), 'REPLAY');
  assert.equal(f.modeBadge(null), 'NO DATA');
  assert.equal(f.connectionText(false, null), 'Connecting…');
  assert.match(f.connectionText(false, 0), /^Disconnected, showing data from \d\d:\d\d:\d\d$/);
});

test('the verdict source line reports only sources actually seen', () => {
  const state = { mode: 'live', sensors: new Map(), flows: new Map(), alerts: [] };
  assert.equal(f.verdictSourceLine(state), 'No verdict source seen, so flows are unscored.');
  state.sensors.set('s', { tools: ['zeek', 'suricata'] });
  assert.equal(f.verdictSourceLine(state), 'Verdicts come from Suricata alerts.');
  const replay = { mode: 'replay', sensors: new Map(), alerts: [],
    flows: new Map([['a', { verdict: { status: 'labelled', source: 'label:schedule' } }]]) };
  assert.equal(f.verdictSourceLine(replay), 'Verdicts come from lake labels (label:schedule).');
});
