// Tests for the pure parts of dashboard/js/views/explorer.js (facets, combined filters, CSV). Run: node tests/dashboard/explorer.test.js
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.resolve(__dirname, '..', '..');
const ctx = { console };
ctx.window = ctx;
vm.createContext(ctx);
['core.js', path.join('views', 'explorer.js')].forEach((f) =>
  vm.runInContext(fs.readFileSync(path.join(root, 'dashboard', 'js', f), 'utf8'), ctx, { filename: f }));
const WA = ctx.WA, X = WA.explorer;
assert.ok(X, 'WA.explorer defined');

let passed = 0;
function same(a, b) { assert.strictEqual(JSON.stringify(a), JSON.stringify(b)); }
function test(name, fn) { fn(); passed++; console.log('ok - ' + name); }

// ---- small synthetic dataset (columnar, dictionary encoded)
const T0 = Date.parse('2026-12-01T00:00:00Z');
const dicts = { channel: ['System', 'Security', 'Application'], provider: ['Kernel', 'Auditing', 'AppErr'], category: ['system', 'auth', 'health'], subcategory: ['x'] };
const R = [ // channel, provider, event_id, level, category, summary, user, src, detail, findings
  [0, 0, 41, 1, 0, 'Kernel power loss', null, null, null, null],
  [1, 1, 4624, 4, 1, 'Logon type 2 alice', 'CORP\\alice', '10.0.0.5', 'interactive', ['F1']],
  [1, 1, 4625, 4, 1, 'Failed logon bob', 'CORP\\bob', '203.0.113.9', 'bad password', ['F1']],
  [1, 1, 4624, 4, 1, 'Logon type 3 bob', 'CORP\\bob', '10.0.0.7', null, null],
  [2, 2, 1000, 2, 2, 'Faulting app OUTLOOK.EXE', null, null, 'mso.dll', null],
  [2, 2, 1000, 2, 2, '=HYPERLINK("http://x")', null, null, null, null],
  [0, 0, 41, 1, 0, 'Kernel power loss again', null, null, null, null]
];
function col(fn) { return R.map(fn); }
const events = {
  total: 100, included: R.length, cap: 30000, selection: 'notable', dicts,
  columns: ['t', 'channel', 'provider', 'event_id', 'level', 'category', 'subcategory', 'record_id', 'summary', 'user', 'image', 'src', 'dst', 'detail', 'findings'],
  rows: {
    t: col((r, i) => T0 + i * 3600000), channel: col((r) => r[0]), provider: col((r) => r[1]), event_id: col((r) => r[2]), level: col((r) => r[3]),
    category: col((r) => r[4]), subcategory: col(() => 0), record_id: col((r, i) => 100 + i), summary: col((r) => r[5]), user: col((r) => r[6]),
    image: col(() => null), src: col((r) => r[7]), dst: col(() => null), detail: col((r) => r[8]), findings: col((r) => r[9])
  }
};
WA.events.init(events, [{ id: 'F1', severity: 'high' }]);
const ui = () => X.emptyUi();
const NOSTATE = { timeRange: null, categories: [], severities: [] };

test('compute with no filters returns every row and full facet counts', () => {
  const r = X.compute(NOSTATE, null, ui());
  same(r.rows, [0, 1, 2, 3, 4, 5, 6]);
  assert.strictEqual(r.counts.channel.get('Security'), 3);
  assert.strictEqual(r.counts.channel.get('System'), 2);
  assert.strictEqual(r.counts.event_id.get('4624'), 2);
  assert.strictEqual(r.counts.level.get('4'), 3);
  assert.strictEqual(r.counts.category.get('auth'), 3);
});

test('facet selection ORs within a facet and ANDs across facets; counts ignore the facet own selection', () => {
  const u = ui();
  u.sel.channel.add('Security'); u.sel.channel.add('System');
  let r = X.compute(NOSTATE, null, u);
  same(r.rows, [0, 1, 2, 3, 6]);
  assert.strictEqual(r.counts.channel.get('Application'), 2, 'other channels still countable');
  u.sel.event_id.add('4624');
  r = X.compute(NOSTATE, null, u);
  same(r.rows, [1, 3]);
  assert.strictEqual(r.counts.channel.get('Security'), 2, 'channel counts honour the event id facet');
  assert.strictEqual(r.counts.channel.get('System') || 0, 0);
  assert.strictEqual(r.counts.event_id.get('4625'), 1, 'event id counts ignore own selection');
});

test('facet + text + explorerFilter + global filters combine', () => {
  const u = ui();
  u.sel.channel.add('Security'); u.text = 'BOB';
  let r = X.compute(NOSTATE, null, u);
  same(r.rows, [2, 3]);
  r = X.compute(NOSTATE, { keys: ['Security#101', 'Security#102', 'Application#104'] }, u);
  same(r.rows, [2]);                       // keys OR-ed, then AND bob AND Security
  r = X.compute(NOSTATE, { category: 'auth', text: 'logon' }, ui());
  same(r.rows, [1, 2, 3]);
  r = X.compute({ timeRange: [T0 + 2 * 3600000, T0 + 4 * 3600000], categories: [], severities: [] }, null, ui());
  same(r.rows, [2, 3]);
  r = X.compute({ timeRange: null, categories: [], severities: ['high'] }, null, ui());
  same(r.rows, [1, 2]);                    // events cited by a high finding

  r = X.compute({ timeRange: null, categories: ['__proto__', 'constructor'], severities: [] }, null, ui());
  same(r.rows, []);                        // prototype-ish names select nothing (no Object.prototype hits)
});

test('drawer-style key filter yields exactly the named events', () => {
  const r = X.compute(NOSTATE, { keys: ['System#100', 'System#106'] }, ui());
  same(r.rows, [0, 6]);
});

test('exChips / dropExKey remove one part of the explorerFilter', () => {
  const ex = { keys: ['a#1'], channel: 'Security' };
  assert.strictEqual(X.exChips(ex).length, 2);
  same(X.dropExKey(ex, 'keys'), { channel: 'Security' });
  assert.strictEqual(X.dropExKey({ channel: 'Security' }, 'channel'), null);
  assert.strictEqual(X.dropExKey(null, 'x'), null);
});

test('csvCell neutralises formulas and quotes properly', () => {
  assert.strictEqual(X.csvCell('=1+1'), '"\'=1+1"');
  assert.strictEqual(X.csvCell('+cmd'), '"\'+cmd"');
  assert.strictEqual(X.csvCell('-2'), '"\'-2"');
  assert.strictEqual(X.csvCell('@SUM(A1)'), '"\'@SUM(A1)"');
  assert.strictEqual(X.csvCell('\tx'), '"\'\tx"');
  assert.strictEqual(X.csvCell('\rx'), '"\'\rx"');
  assert.strictEqual(X.csvCell('a,b'), '"a,b"');
  assert.strictEqual(X.csvCell('say "hi"'), '"say ""hi"""');
  assert.strictEqual(X.csvCell('line1\nline2'), '"line1\nline2"');
  assert.strictEqual(X.csvCell('plain'), 'plain');
  assert.strictEqual(X.csvCell('a=b'), 'a=b');
  assert.strictEqual(X.csvCell(null), '');
  assert.strictEqual(X.csvCell(4624), '4624');
});

test('buildCsv: header, CRLF, formula-neutralised summary, one line per row', () => {
  const csv = X.buildCsv([1, 5]);
  const lines = csv.split('\r\n');
  assert.strictEqual(lines[0], X.CSV_COLUMNS.join(','));
  assert.strictEqual(lines.length, 4);                       // header + 2 rows + trailing empty
  assert.ok(lines[1].indexOf('2026-12-01T01:00:00.000Z') === 0);
  assert.ok(lines[1].indexOf('F1') > 0);
  assert.ok(lines[2].indexOf('"\'=HYPERLINK(""http://x"")"') > 0, lines[2]);
  // no cell (outside quotes) may start a formula
  assert.ok(!/(^|,)[=+@-]/.test(lines[2].replace(/"(?:[^"]|"")*"/g, '""')));
});

console.log(passed + ' tests passed');
