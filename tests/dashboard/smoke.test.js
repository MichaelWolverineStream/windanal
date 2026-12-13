// Smoke test for the pure parts of dashboard/js/core.js. Run: node tests/dashboard/smoke.test.js
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..', '..');
const ctx = { console };
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(root, 'dashboard', 'js', 'core.js'), 'utf8'), ctx, { filename: 'core.js' });
const WA = ctx.WA;
assert.ok(WA, 'WA namespace defined');

let passed = 0;
function test(name, fn) { fn(); passed++; console.log('ok - ' + name); }

// ---- sample data (generated fresh into tests/_out, which is gitignored)
const outDir = path.join(root, 'tests', '_out', 'dashboard-sample');
const pyCandidates = [
  process.env.PYTHON,
  path.join(root, '.venv', 'Scripts', 'python.exe'),
  path.join(root, '.venv', 'bin', 'python'),
].filter((p) => p && fs.existsSync(p));
const py = pyCandidates[0] || (process.platform === 'win32' ? 'python' : 'python3');
const gen = spawnSync(py, [path.join(root, 'tests', 'fixtures', 'make_dashboard_sample.py'), '--out', outDir], { encoding: 'utf8' });
assert.strictEqual(gen.status, 0, 'sample generator failed: ' + gen.stderr);
const jsonText = fs.readFileSync(path.join(outDir, 'dashboard_data.json'), 'utf8');
const jsText = fs.readFileSync(path.join(outDir, 'dashboard_data.js'), 'utf8');

test('WA.esc escapes HTML metacharacters and tolerates null', () => {
  assert.strictEqual(WA.esc('<img src=x onerror=alert(1)>'), '&lt;img src=x onerror=alert(1)&gt;');
  assert.strictEqual(WA.esc('a"b\'c&d`'), 'a&quot;b&#39;c&amp;d&#96;');
  assert.strictEqual(WA.esc(null), '');
  assert.strictEqual(WA.esc(undefined), '');
  assert.strictEqual(WA.esc(42), '42');
});

test('WA.attackUrl only builds links for valid technique ids', () => {
  assert.strictEqual(WA.attackUrl('T1059.001'), 'https://attack.mitre.org/techniques/T1059/001/');
  assert.strictEqual(WA.attackUrl('T1059'), 'https://attack.mitre.org/techniques/T1059/');
  assert.strictEqual(WA.attackUrl('T1059/../x'), null);
  assert.strictEqual(WA.attackUrl('javascript:alert(1)'), null);
});

test('time: host-local formatting across an offset change (DST)', () => {
  WA.time.setOffsets([{ from_utc: '2026-01-01T00:00:00Z', offset_minutes: 60 }, { from_utc: '2026-03-29T01:00:00Z', offset_minutes: 120 }], 'Test Zone');
  const before = WA.time.parse('2026-03-29T00:59:59Z'), at = WA.time.parse('2026-03-29T01:00:00Z');
  assert.strictEqual(WA.time.fmt(before, 'dts'), '2026-03-29 01:59:59');
  assert.strictEqual(WA.time.fmt(at, 'dts'), '2026-03-29 03:00:00');
  assert.strictEqual(WA.time.fmt(WA.time.parse('2025-06-01T12:00:00Z')), '2025-06-01 13:00'); // earlier than first entry uses first offset
  assert.strictEqual(WA.time.fmtOffset(WA.time.offsetAt(at)), '+02:00');
  assert.strictEqual(WA.time.fmtOffset(-330), '-05:30');
  assert.strictEqual(WA.time.parts(WA.time.parse('2026-12-13T12:00:00Z')).dow, 6); // Sunday
  assert.strictEqual(WA.time.parse('2026-12-01T08:15:02.1234567Z'), Date.parse('2026-12-01T08:15:02.123Z'));
  assert.strictEqual(WA.time.parse('not a date'), null);
  assert.strictEqual(WA.time.fmt(null), '');
  // local midnight on the DST day starts at 23:00Z the day before; the next midnight is 22:00Z
  assert.strictEqual(new Date(WA.time.localDayStart('2026-03-29')).toISOString(), '2026-03-28T23:00:00.000Z');
  assert.strictEqual(new Date(WA.time.localDayStart('2026-03-30')).toISOString(), '2026-03-29T22:00:00.000Z');
  assert.ok(WA.time.zoneLabel(at).indexOf('Test Zone (UTC+02:00)') === 0);
});

test('parseDataText accepts .json and the .js variant; validate checks schema_version', () => {
  const a = WA.parseDataText(jsonText), b = WA.parseDataText(jsText);
  assert.strictEqual(a.host.name, 'DEMO-PC');
  assert.strictEqual(b.host.name, 'DEMO-PC');
  assert.strictEqual(a.schema_version, 2);
  assert.strictEqual(WA.validate(a).ok, true);
  assert.strictEqual(WA.validate(Object.assign({}, a, { schema_version: 1 })).ok, true, 'files from before the summary page still load');
  const bad = WA.validate(Object.assign({}, a, { schema_version: 3 }));
  assert.strictEqual(bad.ok, false);
  assert.ok(/schema_version/.test(bad.error));
  assert.strictEqual(WA.validate({ schema_version: 2 }).ok, false);
  assert.strictEqual(WA.validate(null).ok, false);
  assert.strictEqual(WA.load(Object.assign({}, a, { schema_version: 9 })).ok, false);
});

const data = WA.parseDataText(jsonText);
assert.strictEqual(WA.load(data).ok, true);

test('events: lazy columnar decode and key lookup', () => {
  const E = WA.events;
  assert.strictEqual(E.count(), data.events.included);
  assert.ok(E.count() >= 4500);
  const r = E.get(0);
  assert.strictEqual(r.channel, data.events.dicts.channel[data.events.rows.channel[0]]);
  assert.strictEqual(r.category, data.events.dicts.category[data.events.rows.category[0]]);
  assert.strictEqual(r.key, r.channel + '#' + r.record_id);
  assert.strictEqual(E.indexOfKey(r.key), 0);
  assert.strictEqual(E.indexOfKey('Nope#1'), -1);
  assert.strictEqual(E.get(-1), null);
  assert.strictEqual(WA.time.fmt(r.t) >= '2026-11-29', true);
  // all event evidence resolves
  let n = 0;
  data.findings.forEach(f => f.evidence.forEach(e => { if (e.type === 'event') { assert.ok(E.indexOfKey(e.key) >= 0, 'evidence ' + e.key); n++; } }));
  assert.ok(n > 30);
  // rows are time-sorted
  for (let i = 1; i < E.count(); i++) assert.ok(E.value('t', i) >= E.value('t', i - 1));
});

test('events.filter: time range, categories, severities, explorer filter', () => {
  const E = WA.events, all = E.filter({});
  assert.strictEqual(all.length, E.count());
  const t0 = WA.time.parse('2026-12-12T00:00:00Z'), t1 = WA.time.parse('2026-12-13T00:00:00Z');
  const inRange = E.filter({ timeRange: [t0, t1] });
  assert.ok(inRange.length > 0 && inRange.length < all.length);
  inRange.forEach(i => assert.ok(E.value('t', i) >= t0 && E.value('t', i) < t1));
  const auth = E.filter({ categories: ['auth'] });
  assert.ok(auth.length > 0);
  auth.forEach(i => assert.strictEqual(E.value('category', i), 'auth'));
  const high = E.filter({ severities: ['high'] });
  assert.ok(high.length > 0 && high.length < 100);
  high.forEach(i => assert.strictEqual(E.severityOf(i), 'high'));
  const f1 = data.findings.find(f => f.id === 'F0001' || f.severity === 'high');
  const keys = f1.evidence.filter(e => e.type === 'event').map(e => e.key);
  const byKeys = E.filter({}, { keys });
  assert.strictEqual(byKeys.length, keys.length);
  assert.strictEqual(E.filter({}, { keys: ['Nope#1'] }).length, 0);
  const txt = E.filter({}, { text: 'ADMINISTRATOR' });
  assert.ok(txt.length > 0);
  assert.strictEqual(E.filter({}, { text: 'zzzz-no-such-text' }).length, 0);
  const both = E.filter({ categories: ['auth'] }, { text: 'failed logon' });
  both.forEach(i => assert.ok(/failed logon/i.test(E.value('summary', i))));
  assert.strictEqual(E.filter({}, { channel: 'Security', category: 'auth' }).every(i => E.value('channel', i) === 'Security' && E.value('category', i) === 'auth'), true);
});

test('filterFindings: severity, category, time overlap', () => {
  const fs_ = data.findings;
  assert.strictEqual(WA.filterFindings(fs_, {}).length, fs_.length);
  const hi = WA.filterFindings(fs_, { severities: ['high'] });
  assert.ok(hi.length > 0 && hi.every(f => f.severity === 'high'));
  const both = WA.filterFindings(fs_, { severities: ['high', 'low'] });
  assert.strictEqual(both.length, fs_.filter(f => f.severity === 'high' || f.severity === 'low').length);
  const svc = WA.filterFindings(fs_, { categories: ['service'] });
  assert.ok(svc.every(f => f.category === 'service'));
  const night = WA.filterFindings(fs_, { timeRange: [WA.time.parse('2026-12-12T00:00:00Z'), WA.time.parse('2026-12-12T06:00:00Z')] });
  assert.ok(night.length >= 10);
  assert.ok(night.length < fs_.length);
});

test('new optional sections are present in the sample, and data without them still loads', () => {
  assert.ok(data.rules && data.rules.brute_force && data.rules.brute_force.next_steps.length);
  assert.ok(data.rules.brute_force.plain && data.rules.brute_force.plain.check.length);
  assert.ok(data.summary && data.summary.items.length && data.summary.usual_use.sentences.length);
  assert.ok(Object.keys(data.glossary).length >= 5);
  assert.ok(Object.keys(data.event_details).length >= 30);
  assert.ok(Object.keys(data.process_trees).length >= 1);
  assert.ok(data.findings.every((f) => f.score_parts));
  ['attack.js', 'investigate.js', 'views/summary.js'].forEach((f) => vm.runInContext(fs.readFileSync(path.join(root, 'dashboard', 'js', f), 'utf8'), ctx, { filename: f }));
  assert.strictEqual(WA.defaultView(), 'summary', 'the plain summary is the start page');
  const legacy = JSON.parse(jsonText);
  delete legacy.event_details; delete legacy.rules; delete legacy.process_trees; delete legacy.summary; delete legacy.glossary;
  legacy.schema_version = 1;
  legacy.activity.active_hours = { start: 8, end: 18, coverage: 0.95, source: 'learned' };
  delete legacy.activity.usual_hours;
  legacy.findings.forEach((f) => { delete f.score_parts; delete f.indicators; delete f.occurrences; });
  assert.strictEqual(WA.load(legacy).ok, true);
  assert.strictEqual(WA.defaultView(), 'overview', 'older files without a summary start on the overview');
  assert.strictEqual(WA.inv.hourClass(3, legacy.activity), 'rare');
  const f = legacy.findings.find((x) => x.evidence.filter((e) => e.type === 'event').length > 1);
  const times = f.evidence.filter((e) => e.type === 'event').map((e) => WA.events.value('t', WA.events.indexOfKey(e.key)));
  const w = WA.windowMs(), s = WA.inv.occurrenceSeries(f, times, w.start, w.end - 1);
  assert.strictEqual(s.source, 'evidence');
  assert.strictEqual(s.days.reduce((a, d) => a + d.n, 0), times.length);
  assert.strictEqual(WA.load(data).ok, true);
});

test('state bus: setState emits once per real change; on() unsubscribes', () => {
  let n = 0, last = null;
  const off = WA.on('state', (st, patch) => { n++; last = patch; });
  WA.setState({ severities: ['high'] });
  WA.setState({ severities: ['high'] }); // no change
  assert.strictEqual(n, 1);
  assert.strictEqual(JSON.stringify(last), '{"severities":["high"]}');
  WA.resetFilters();
  assert.strictEqual(n, 2);
  assert.strictEqual(JSON.stringify(WA.state.severities), '[]');
  off();
  WA.setState({ categories: ['auth'] });
  assert.strictEqual(n, 2);
  WA.resetFilters();
});

console.log(passed + ' tests passed');
