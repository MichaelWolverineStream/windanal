/* Shared helpers for the programs / network / services views (WA.viewUtil).
 * Classic script; loaded before programs.js. All DOM is built with WA.h (textContent only) and every tooltip
 * string goes through WA.charts.tip (which escapes). Nothing here touches innerHTML. */
(function (global) {
  'use strict';
  var WA = global.WA, X = WA.viewUtil = {}, DAY = 86400000;

  // ---------------------------------------------------------------- time filter helpers
  /** t in [tr0, tr1) or no range. */
  X.inRange = function (ms, tr) { return !tr || ms === null || ms === undefined || (ms >= tr[0] && ms < tr[1]); };
  /** [first,last] ISO strings overlap the global time range (unparseable ends are treated as the other end). */
  X.overlap = function (firstIso, lastIso, tr) {
    if (!tr) return true;
    var a = WA.time.parse(firstIso), b = WA.time.parse(lastIso);
    if (a === null) a = b; if (b === null) b = a;
    if (a === null) return true;
    return !(b < tr[0] || a >= tr[1]);
  };
  X.rangeNote = function (tr) {
    return tr ? 'Time filter active: ' + WA.time.fmt(tr[0], 'dt') + ' to ' + WA.time.fmt(tr[1], 'dt') + ' (host local).' : '';
  };

  // ---------------------------------------------------------------- small DOM bits
  /** kind: bad | warn | new | info. Always glyph + text (never colour alone). */
  X.flag = function (kind, glyph, text, title) {
    return WA.h('span', { class: 'chip vx-flag vx-' + kind, title: title || text }, glyph + ' ' + text);
  };
  X.FLAG = {
    unsigned: function () { return X.flag('bad', '✕', 'unsigned', 'Binary is not signed'); },
    unknownSig: function () { return X.flag('info', '?', 'signature unknown', 'Signature status was not collected'); },
    writable: function () { return X.flag('warn', '⚠', 'user-writable path', 'Located in a path that a standard user can write to'); },
    isnew: function () { return X.flag('new', '★', 'NEW', 'First seen inside the detection window (not in the baseline)'); },
    running: function () { return X.flag('info', '▶', 'running', 'Running at collection time'); },
    hidden: function () { return X.flag('warn', '⚠', 'hidden', 'Hidden scheduled task'); },
    changed: function () { return X.flag('warn', 'Δ', 'changed', 'Changed inside the analysis window'); },
    exposed: function () { return X.flag('bad', '▲', 'exposed', 'Listening on a non-loopback address'); }
  };
  X.card = function (title, sub) {
    var kids = Array.prototype.slice.call(arguments, 2);
    return WA.h('section', { class: 'card' }, WA.h('h3', { text: title }), sub ? WA.h('div', { class: 'sub', text: sub }) : null, kids);
  };
  X.empty = function (msg, detail) {
    return WA.h('div', { class: 'vt-empty vx-empty', role: 'note' }, WA.h('div', { text: msg }), detail ? WA.h('div', { class: 'vx-empty-detail', text: detail }) : null);
  };
  X.tile = function (k, v, s) {
    return WA.h('div', { class: 'tile' }, WA.h('div', { class: 'k', text: k }), WA.h('div', { class: 'v', text: v }), WA.h('div', { class: 's', text: s || ' ' }));
  };
  X.chartBox = function (h, label) { return WA.h('div', { class: 'chart', style: { height: h + 'px' }, role: 'img', 'aria-label': label }); };

  /** Pressed-state toggle buttons. defs: [{id, label}]; returns {el, active: fn -> {id:true}}. onChange fires after each click. */
  X.toggles = function (defs, onChange) {
    var on = {}, box = WA.h('span', { class: 'vx-toggles', role: 'group', 'aria-label': 'Show only' }, WA.h('span', { class: 'vt-count', text: 'Show only:' }));
    defs.forEach(function (d) {
      var b = WA.h('button', { type: 'button', class: 'btn small vx-fbtn', 'aria-pressed': 'false', text: d.label, onclick: function () {
        on[d.id] = !on[d.id]; b.setAttribute('aria-pressed', String(!!on[d.id])); onChange();
      } });
      box.appendChild(b);
    });
    return { el: box, active: function () { return on; } };
  };

  // ---------------------------------------------------------------- formatting
  X.num = function (n) { return n === null || n === undefined ? '—' : WA.fmt.num(n); };
  X.bytes = function (n) { return n === null || n === undefined ? '—' : WA.fmt.bytes(n); };
  X.dur = function (s) { return s === null || s === undefined ? '—' : WA.fmt.duration(s); };
  X.list = function (a) { return a && a.length ? a.join(', ') : ''; };
  var WRITABLE = /\\(users|documents and settings)\\|\\appdata\\|\\temp\\|\\programdata\\|\\downloads\\|\\\$recycle\.bin\\|\\windows\\tasks\\|\\windows\\debug\\|^\s*"?%(temp|appdata|localappdata|userprofile|public)%/i;
  /** Heuristic for "a standard user can write here" (user profile, temp, ProgramData, downloads...). */
  X.isWritable = function (p) { return typeof p === 'string' && WRITABLE.test(p); };

  // ---------------------------------------------------------------- columns
  /** Time column from an ISO field. */
  X.timeCol = function (key, title, field, width) {
    return { key: key, title: title, width: width || 132, get: function (r) { return WA.time.parse(r[field]); },
      text: function (r) { var m = WA.time.parse(r[field]); return m === null ? '' : WA.time.fmt(m, 'dt'); } };
  };
  /** Signature cell: glyph + word, coloured by state. */
  X.signCell = function (cell, signed, signer) {
    if (signed === true) cell.appendChild(WA.h('span', { class: 'vx-ok', text: '✓ ' + (signer || 'signed'), title: signer ? 'Signed by ' + signer : 'Signed' }));
    else if (signed === false) cell.appendChild(WA.h('span', { class: 'vx-bad', text: '✕ unsigned', title: 'Not signed' }));
    else cell.appendChild(WA.h('span', { class: 'vx-unk', text: '? unknown', title: 'Signature status not collected' }));
  };
  X.signText = function (signed, signer) { return signed === true ? (signer || 'signed') : signed === false ? 'unsigned' : 'unknown'; };
  X.signGet = function (signed) { return signed === false ? 0 : signed === null || signed === undefined ? 1 : 2; };

  // ---------------------------------------------------------------- findings lookup
  function baseName(s) { var i = s.lastIndexOf('\\'); return i >= 0 ? s.slice(i + 1) : s; }
  function findingIndex() {
    if (X._fiFor === WA.data && X._fi) return X._fi;
    var m = Object.create(null);
    function add(k, f) { if (typeof k !== 'string' || !k) return; k = k.toLowerCase(); (m[k] = m[k] || []); if (m[k].indexOf(f) < 0) m[k].push(f); }
    ((WA.data && WA.data.findings) || []).forEach(function (f) {
      add(f.entity, f);
      if (typeof f.entity === 'string' && f.entity.indexOf('\\') >= 0) add(baseName(f.entity), f);
      (f.evidence || []).forEach(function (e) { if (e.type !== 'event') add(e.key, f); });
    });
    X._fi = m; X._fiFor = WA.data;
    return m;
  }
  /** Findings (highest score first) whose entity or non-event evidence key equals any of keys (case-insensitive). */
  X.findingsFor = function (keys) {
    var m = findingIndex(), out = [];
    keys.forEach(function (k) {
      if (typeof k !== 'string' || !k) return;
      (m[k.toLowerCase()] || []).forEach(function (f) { if (out.indexOf(f) < 0) out.push(f); });
    });
    return out.sort(function (a, b) { return b.score - a.score; });
  };
  /** Open the best matching finding in the drawer, else jump to the Event explorer filtered by text. */
  X.openFor = function (keys, text) {
    var fs = X.findingsFor(keys);
    if (fs.length) { WA.drawer.openFinding(fs[0]); return; }
    WA.setState({ explorerFilter: { text: String(text) } });
    WA.navigate('explorer');
  };
  X.clickHint = 'Click a row to open the related finding, or (if none) the Event explorer filtered to it.';

  // ---------------------------------------------------------------- charts
  /** Value axis carrying epoch ms, labelled in host-local time (ECharts' time axis would use the browser zone). */
  X.timeAxis = function (t, min, max, extra) {
    var span = max - min, ax = WA.charts.axisStyle(t);
    var a = { type: 'value', min: min, max: max, axisLine: ax.axisLine, axisTick: ax.axisTick, splitLine: ax.splitLine,
      axisLabel: { color: t.ink2, hideOverlap: true, formatter: function (v) { return WA.time.fmt(v, span < 3 * DAY ? 'mdt' : 'md'); } } };
    if (span >= 3 * DAY && span <= 40 * DAY) a.interval = Math.max(1, Math.ceil(span / DAY / 14)) * DAY;
    return Object.assign(a, extra || {});
  };
  X.dataRange = function (tr) {
    if (tr) return [tr[0], tr[1]];
    var w = WA.windowMs();
    return [w.start, w.end];
  };
  /**
   * Category timeline of discrete events. spec() -> {cats:[names], groups:[{name, color, symbol, hollow?, points:[{t, cat, tip}]}], range:[min,max]}
   * tip is escaped HTML built with WA.charts.tip. Returns the WA.charts handle.
   */
  X.scatterTimeline = function (el, spec) {
    return WA.charts.mount(el, function (t) {
      var s = spec(), base = WA.charts.base(t), ax = WA.charts.axisStyle(t), multi = s.groups.length > 1;
      return Object.assign(base, {
        grid: { left: 96, right: 24, top: multi ? 34 : 14, bottom: 30 },
        legend: { show: multi, top: 2, left: 96, textStyle: { color: t.ink }, itemWidth: 12, itemHeight: 12, icon: 'circle' },
        xAxis: X.timeAxis(t, s.range[0], s.range[1]),
        yAxis: { type: 'category', data: s.cats, inverse: true, axisLine: ax.axisLine, axisTick: { show: false }, axisLabel: { color: t.ink, width: 84, overflow: 'truncate' },
          splitLine: { show: true, lineStyle: { color: t.grid } } },
        tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) { return (p.data && p.data.tip) || ''; } }),
        series: s.groups.map(function (g) {
          return { type: 'scatter', name: g.name, symbol: g.symbol || 'circle', symbolSize: g.size || 11, z: 3,
            itemStyle: g.hollow ? { color: t.surface, borderColor: g.color, borderWidth: 2 } : { color: g.color, borderColor: t.surface, borderWidth: 1.5, opacity: 0.92 },
            data: g.points.map(function (p) { return { value: [p.t, s.cats.indexOf(p.cat)], tip: p.tip }; }) };
        })
      });
    });
  };
  /** Severity -> {color, symbol, hollow} (glyph shape + colour, matching WA.SEVERITY_GLYPH). */
  X.sevStyle = function (t, sev) {
    return { high: { color: t.critical, symbol: 'triangle' }, medium: { color: t.serious, symbol: 'diamond' },
      low: { color: t.warning, symbol: 'circle' }, info: { color: t.ink2, symbol: 'circle', hollow: true } }[sev] || { color: t.ink2, symbol: 'circle', hollow: true };
  };
})(window);
