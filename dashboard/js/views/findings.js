/* Findings: the triage queue. Search, rule / status / tactic filters, grouping (by rule or by near-identical entity) with
 * bulk status, sorting, a swimlane chart (time x rule, brushing sets the global time range), an ATT&CK tactic strip and
 * triage progress. Keyboard: j/k (or arrows) move, Enter opens, 1-5 set the status of the selected finding or group.
 * The global time range, category and severity filters apply. Triage state lives in WA.triage (browser only). */
(function (global) {
  'use strict';
  var WA = global.WA, I = WA.inv, V = WA.viewUtil;
  var SEV_RANK = { high: 3, medium: 2, low: 1, info: 0 }, LIMIT = 500;
  var ui = null, els = null, chart = null, rows = [], sel = -1, keyHandler = null, offTriage = null, syncing = false, brushTimer = 0, cleanups = [];
  function runCleanups() { cleanups.forEach(function (fn) { fn(); }); cleanups = []; }

  function freshUi() { return { text: '', rules: {}, statuses: {}, tactic: null, group: 'none', sort: 'score', open: {} }; }

  /** Pure-ish: findings passing global state + view filters. */
  function filtered() {
    var q = ui.text.trim().toLowerCase(), anyRule = Object.keys(ui.rules).length, anySt = Object.keys(ui.statuses).length;
    var list = WA.filterFindings(WA.data.findings, WA.state).filter(function (f) {
      if (anyRule && !ui.rules[f.rule]) return false;
      if (anySt && !ui.statuses[WA.triage.get(f).status]) return false;
      if (ui.tactic && WA.attack.tacticsOf(f.attack).indexOf(ui.tactic) < 0) return false;
      if (q) {
        var tr = WA.triage.get(f);
        var hay = [f.id, f.title, f.rule, f.entity, f.why, (f.attack || []).join(' '), tr.note].join('\u0001').toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
    var by = {
      score: function (a, b) { return b.score - a.score; },
      time: function (a, b) { return (WA.time.parse(b.t_start) || 0) - (WA.time.parse(a.t_start) || 0); },
      oldest: function (a, b) { return (WA.time.parse(a.t_start) || 0) - (WA.time.parse(b.t_start) || 0); },
      count: function (a, b) { return b.count - a.count || b.score - a.score; },
      severity: function (a, b) { return SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.score - a.score; }
    }[ui.sort];
    return list.sort(by);
  }

  // ---------------------------------------------------------------- toolbar pieces
  function ruleTitle(r) { var d = WA.data.rules && WA.data.rules[r]; return d ? d.title : r; }
  function rulePopover() {
    var counts = {};
    WA.filterFindings(WA.data.findings, WA.state).forEach(function (f) { counts[f.rule] = (counts[f.rule] || 0) + 1; });
    var btn = WA.h('button', { class: 'btn small', type: 'button', 'aria-haspopup': 'true', 'aria-expanded': 'false' });
    var pop = WA.h('div', { class: 'popover facet-pop', hidden: true, role: 'group', 'aria-label': 'Rules' });
    function label() { var n = Object.keys(ui.rules).length; btn.textContent = 'Rules: ' + (n ? n + ' selected' : 'all') + ' ▾'; btn.classList.toggle('active', n > 0); }
    Object.keys(counts).sort(function (a, b) { return counts[b] - counts[a] || (a < b ? -1 : 1); }).forEach(function (r) {
      var cb = WA.h('input', { type: 'checkbox' });
      cb.checked = !!ui.rules[r];
      cb.addEventListener('change', function () { if (cb.checked) ui.rules[r] = 1; else delete ui.rules[r]; label(); refresh(); });
      pop.appendChild(WA.h('label', { class: 'facet-opt', title: r }, cb, WA.h('span', { class: 'nm', text: ruleTitle(r) + ' (' + r + ')' }), WA.h('span', { class: 'cnt', text: String(counts[r]) })));
    });
    pop.appendChild(WA.h('button', { class: 'btn small', type: 'button', text: 'Clear rules', onclick: function () { ui.rules = {}; render(); } }));
    btn.addEventListener('click', function (e) { e.stopPropagation(); pop.hidden = !pop.hidden; btn.setAttribute('aria-expanded', String(!pop.hidden)); });
    pop.addEventListener('click', function (e) { e.stopPropagation(); });
    var hide = function (e) { if (!pop.hidden && (e.type === 'click' || e.key === 'Escape')) { pop.hidden = true; btn.setAttribute('aria-expanded', 'false'); } };
    document.addEventListener('click', hide);
    document.addEventListener('keydown', hide);
    cleanups.push(function () { document.removeEventListener('click', hide); document.removeEventListener('keydown', hide); });
    label();
    return WA.h('span', { class: 'pop-wrap' }, btn, pop);
  }
  function statusChips() {
    var box = WA.h('span', { class: 'vx-toggles', role: 'group', 'aria-label': 'Triage status filter' }, WA.h('span', { class: 'vt-count', text: 'Status:' }));
    WA.triage.STATUSES.forEach(function (s) {
      box.appendChild(WA.h('button', { type: 'button', class: 'btn small vx-fbtn', 'aria-pressed': String(!!ui.statuses[s.id]), text: s.glyph + ' ' + s.label, onclick: function () {
        if (ui.statuses[s.id]) delete ui.statuses[s.id]; else ui.statuses[s.id] = 1;
        this.setAttribute('aria-pressed', String(!!ui.statuses[s.id])); refresh();
      } }));
    });
    return box;
  }
  function seg(label, opts, cur, onPick) {
    var box = WA.h('span', { class: 'seg-toggle', role: 'group', 'aria-label': label });
    opts.forEach(function (o) {
      box.appendChild(WA.h('button', { type: 'button', 'aria-pressed': String(cur === o[0]), text: o[1], onclick: function () {
        Array.prototype.forEach.call(box.children, function (b, k) { b.setAttribute('aria-pressed', String(opts[k][0] === o[0])); });
        onPick(o[0]);
      } }));
    });
    return box;
  }
  function triageIo() {
    var input = WA.h('input', { type: 'file', accept: '.json,application/json', hidden: true });
    input.addEventListener('change', function () {
      var file = input.files && input.files[0];
      if (!file) return;
      var fr = new FileReader();
      fr.onload = function () {
        var r = WA.triage.importText(String(fr.result));
        els.msg.textContent = r.ok ? 'Imported triage: ' + r.added + ' new, ' + r.updated + ' updated' + (r.host && r.host !== WA.data.host.name ? ' (file is from host ' + r.host + ')' : '') + '.' : 'Import failed: ' + r.error;
        input.value = '';
      };
      fr.readAsText(file);
    });
    return WA.h('span', { class: 'vx-toggles' },
      WA.h('button', { class: 'btn small', type: 'button', text: 'Export triage', title: 'Save statuses and notes as JSON (stays on this machine unless you move the file)', onclick: function () {
        var blob = new Blob([WA.triage.exportText()], { type: 'application/json' }), url = URL.createObjectURL(blob), a = document.createElement('a');
        a.href = url; a.download = 'windanal-triage-' + String(WA.data.host.name || 'host').replace(/[^A-Za-z0-9._-]+/g, '_') + '.json';
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
      } }),
      WA.h('button', { class: 'btn small', type: 'button', text: 'Import triage…', onclick: function () { input.click(); } }), input);
  }

  // ---------------------------------------------------------------- progress + tactic strip
  function progress(list) {
    var c = WA.triage.counts(list), total = list.length || 1;
    WA.clear(els.progress);
    var bar = WA.h('div', { class: 'tri-bar', role: 'img', 'aria-label': c.reviewed + ' of ' + list.length + ' reviewed' });
    ['malicious', 'suspicious', 'benign', 'investigating'].forEach(function (s) {
      if (c[s]) bar.appendChild(WA.h('div', { class: 'tri-' + s, style: { width: (c[s] / total * 100) + '%' }, title: WA.triage.label(s) + ': ' + c[s] }));
    });
    els.progress.appendChild(WA.h('div', { class: 'tri-head' }, WA.h('b', { text: c.reviewed + ' of ' + list.length + ' reviewed' }),
      WA.h('span', { class: 'vt-count', text: WA.triage.STATUSES.map(function (s) { return s.glyph + ' ' + s.label.toLowerCase() + ' ' + c[s.id]; }).join(' · ') })));
    els.progress.appendChild(bar);
  }
  function tacticStrip(list) {
    var counts = {};
    list.forEach(function (f) { WA.attack.tacticsOf(f.attack).forEach(function (t) { counts[t] = (counts[t] || 0) + 1; }); });
    var unmapped = list.filter(function (f) { return !WA.attack.tacticsOf(f.attack).length; }).length;
    WA.clear(els.tactics);
    WA.attack.tactics.forEach(function (t) {
      var n = counts[t.id] || 0;
      var b = WA.h('button', { type: 'button', class: 'tac' + (n ? '' : ' none') + (ui.tactic === t.id ? ' on' : ''), 'aria-pressed': String(ui.tactic === t.id),
        title: n ? 'Show only findings mapped to ' + t.name : 'No findings mapped to ' + t.name, onclick: function () { ui.tactic = ui.tactic === t.id ? null : t.id; refresh(); } },
        WA.h('span', { class: 'tac-n', text: String(n) }), WA.h('span', { class: 'tac-name', text: t.name }));
      b.disabled = !n && ui.tactic !== t.id;
      els.tactics.appendChild(b);
    });
    els.tactics.appendChild(WA.h('span', { class: 'vt-count', text: unmapped + ' without ATT&CK mapping · ATT&CK v' + WA.attack.version }));
  }

  // ---------------------------------------------------------------- swimlane chart
  function buildChart(t) {
    var list = rows.filter(function (r) { return r.f; }).map(function (r) { return r.f; });
    var rules = {};
    list.forEach(function (f) { var k = f.rule; if (!rules[k] || f.score > rules[k]) rules[k] = f.score; });
    var cats = Object.keys(rules).sort(function (a, b) { return rules[b] - rules[a]; });
    var w = WA.windowMs(), base = WA.charts.base(t), ax = WA.charts.axisStyle(t);
    var bySev = { high: [], medium: [], low: [], info: [] }, spans = [];
    list.forEach(function (f) {
      var a = WA.time.parse(f.t_start), b = WA.time.parse(f.t_end);
      if (a === null) return;
      if (b === null) b = a;
      var y = cats.indexOf(f.rule);
      bySev[f.severity].push({ value: [a, y], f: f, symbolSize: 8 + Math.min(10, Math.log(f.count + 1) * 2.5) });
      if (b - a > 60000) spans.push({ value: [a, b, y], f: f });
    });
    var sevSeries = WA.SEVERITIES.map(function (s) {
      var st = V.sevStyle(t, s);
      return { type: 'scatter', name: s, data: bySev[s], symbol: st.symbol, z: 4,
        itemStyle: st.hollow ? { color: t.surface, borderColor: st.color, borderWidth: 2 } : { color: st.color, borderColor: t.surface, borderWidth: 1 } };
    });
    var spanSeries = { type: 'custom', name: 'span', data: spans, z: 2, silent: true, renderItem: function (params, api) {
      var s = api.coord([api.value(0), api.value(2)]), e = api.coord([api.value(1), api.value(2)]);
      return { type: 'line', shape: { x1: s[0], y1: s[1], x2: Math.max(e[0], s[0] + 2), y2: e[1] }, style: { stroke: t.axis, lineWidth: 4, opacity: 0.8 } };
    } };
    var be = w.baselineEnd;
    return Object.assign(base, {
      grid: { left: 170, right: 24, top: 26, bottom: 64 },
      legend: { show: true, top: 0, left: 170, data: WA.SEVERITIES, textStyle: { color: t.ink2 }, itemWidth: 12, itemHeight: 12 },
      xAxis: V.timeAxis(t, w.start, w.end),
      yAxis: { type: 'category', data: cats, inverse: true, axisLine: ax.axisLine, axisTick: { show: false }, splitLine: { show: true, lineStyle: { color: t.grid } },
        axisLabel: { color: t.ink, width: 160, overflow: 'truncate', formatter: function (v) { return ruleTitle(v); } } },
      dataZoom: [{ type: 'slider', xAxisIndex: 0, bottom: 8, height: 22, filterMode: 'none', borderColor: t.axis, fillerColor: t.band, textStyle: { color: t.ink2 },
        handleStyle: { color: t.accent }, labelFormatter: function (v) { return WA.time.fmt(v, 'mdt'); },
        startValue: WA.state.timeRange ? WA.state.timeRange[0] : w.start, endValue: WA.state.timeRange ? WA.state.timeRange[1] : w.end }],
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) {
        var f = p.data && p.data.f;
        if (!f) return '';
        return WA.charts.tip(f.title, [{ label: 'Severity', value: f.severity + ' (score ' + Math.round(f.score) + ')' }, { label: 'Time', value: WA.time.fmtIso(f.t_start, 'dts') },
          { label: 'Occurrences', value: String(f.count) }, { label: 'Triage', value: WA.triage.label(WA.triage.get(f).status) }], f.id + ' · click to open');
      } }),
      series: [spanSeries].concat(sevSeries).concat([{ type: 'line', data: [], silent: true, markArea: { silent: true, itemStyle: { color: t.band },
        label: { show: true, position: 'insideTopRight', color: t.ink2, formatter: 'Detection window' }, data: [[{ xAxis: be }, { xAxis: w.end }]] } }])
    });
  }
  function onZoom() {
    if (syncing || !chart) return;
    clearTimeout(brushTimer);
    brushTimer = setTimeout(function () {
      var dz = chart.chart.getOption().dataZoom[0], w = WA.windowMs(), span = w.end - w.start;
      var a = w.start + dz.start / 100 * span, b = w.start + dz.end / 100 * span;
      var tr = (dz.start <= 0.01 && dz.end >= 99.99) ? null : [Math.floor(a), Math.ceil(b)];
      syncing = true; WA.setState({ timeRange: tr }); syncing = false;
    }, 150);
  }

  // ---------------------------------------------------------------- list
  function statusButtons(targets) {
    return WA.h('span', { class: 'row-status', role: 'group', 'aria-label': 'Set status' }, WA.triage.STATUSES.map(function (s) {
      return WA.h('button', { type: 'button', class: 'mini tri-' + s.id, title: 'Set ' + s.label + ' (' + s.key + ')', text: s.glyph, onclick: function (e) {
        e.stopPropagation(); WA.triage.set(targets, { status: s.id });
      } });
    }));
  }
  function findingRow(f, idx, nested) {
    var tr = WA.triage.get(f), a = WA.time.parse(f.t_start), tac = WA.attack.tacticsOf(f.attack).map(WA.attack.tacticName);
    var meta = [f.id, f.rule, f.entity && f.entity.length > 90 ? f.entity.slice(0, 87) + '…' : f.entity, a === null ? 'state at collection' : WA.time.fmt(a, 'dt'),
      f.count > 1 ? f.count + ' occurrences' : null, tac.length ? tac.join(', ') : null].filter(Boolean).join(' · ');
    var li = WA.h('li', { class: 'fq-row' + (nested ? ' nested' : '') + (idx === sel ? ' sel' : ''), dataset: { idx: String(idx) } },
      WA.h('button', { class: 'frow', type: 'button', onclick: function () { sel = idx; markSel(); WA.drawer.openFinding(f); } },
        WA.h('span', { class: 'chip tri-chip tri-' + tr.status, title: 'Triage: ' + WA.triage.label(tr.status) + (tr.note ? ' – ' + tr.note : ''), text: WA.triage.glyph(tr.status) }),
        WA.h('div', null, WA.h('div', { class: 'ttl' }, WA.sevChip(f.severity), ' ', f.title), WA.h('div', { class: 'meta', text: meta }),
          tr.note ? WA.h('div', { class: 'fq-note', text: '✎ ' + tr.note }) : null),
        WA.h('div', { class: 'score', text: 'score ' + Math.round(f.score) })),
      statusButtons([f]));
    return li;
  }
  function groupRow(g, idx) {
    var open = !!ui.open[g.key], c = WA.triage.counts(g.findings), label = ui.group === 'rule' ? ruleTitle(g.rule) + ' (' + g.rule + ')' : g.label;
    var range = g.t0 === null ? '' : WA.time.fmt(g.t0, 'mdt') + (g.t1 !== null && g.t1 !== g.t0 ? ' → ' + WA.time.fmt(g.t1, 'mdt') : '');
    return WA.h('li', { class: 'fq-row fq-group' + (idx === sel ? ' sel' : ''), dataset: { idx: String(idx) } },
      WA.h('button', { class: 'frow', type: 'button', 'aria-expanded': String(open), onclick: function () { sel = idx; ui.open[g.key] = !open; refresh(); } },
        WA.h('span', { class: 'fq-caret', text: open ? '▾' : '▸' }),
        WA.h('div', null, WA.h('div', { class: 'ttl' }, WA.sevChip(g.severity), ' ', label),
          WA.h('div', { class: 'meta', text: [g.findings.length + ' finding' + (g.findings.length === 1 ? '' : 's'), WA.fmt.num(g.count) + ' occurrences', range,
            c.reviewed + ' reviewed'].filter(Boolean).join(' · ') })),
        WA.h('div', { class: 'score', text: 'max ' + Math.round(g.score) })),
      statusButtons(g.findings));
  }
  function markSel(focus) {
    Array.prototype.forEach.call(els.list.querySelectorAll('.fq-row'), function (li) { li.classList.toggle('sel', li.dataset.idx === String(sel)); });
    var cur = els.list.querySelector('.fq-row.sel');
    if (!cur) return;
    if (focus) { var b = cur.querySelector('.frow'); if (b) b.focus({ preventScroll: true }); }
    if (cur.scrollIntoView) cur.scrollIntoView({ block: 'nearest' });
  }
  function renderList(list) {
    rows = [];
    WA.clear(els.list);
    if (!list.length) { els.list.appendChild(WA.h('li', { class: 'vt-empty', text: WA.data.findings.length ? 'No findings match the current filters.' : 'No findings were produced for this window.' })); return; }
    if (ui.group === 'none') list.slice(0, LIMIT).forEach(function (f) { rows.push({ f: f }); });
    else I.groupFindings(list, ui.group === 'rule' ? 'rule' : 'shape').forEach(function (g) {
      if (rows.length >= LIMIT) return;
      if (g.findings.length === 1) { rows.push({ f: g.findings[0] }); return; }
      rows.push({ g: g });
      if (ui.open[g.key]) g.findings.forEach(function (f) { rows.push({ f: f, nested: true }); });
    });
    if (sel >= rows.length) sel = rows.length - 1;
    rows.forEach(function (r, i) { els.list.appendChild(r.g ? groupRow(r.g, i) : findingRow(r.f, i, r.nested)); });
    if (list.length > LIMIT && ui.group === 'none') els.list.appendChild(WA.h('li', { class: 'vt-empty', text: 'Showing the first ' + LIMIT + '. Narrow the filters or group the list.' }));
  }

  function refresh() {
    if (!els) return;
    var list = filtered(), hadFocus = els.list.contains(document.activeElement);
    els.count.textContent = list.length + ' of ' + WA.data.findings.length + ' findings' + (V.rangeNote(WA.state.timeRange) ? ' · ' + V.rangeNote(WA.state.timeRange) : '');
    progress(list);
    tacticStrip(WA.filterFindings(WA.data.findings, WA.state));
    renderList(list);
    if (hadFocus && sel >= 0) markSel(true);  // re-rendered rows: keep keyboard focus on the selected one
    if (chart) chart.update();
  }

  function render() {
    var c = els.host;
    runCleanups();
    if (chart) { chart.dispose(); chart = null; }
    WA.clear(c);
    c.appendChild(WA.h('p', { class: 'view-note', text: 'The triage queue. Group near-identical findings, mark each one (statuses and notes stay in this browser), and open a finding for its evidence, context, process tree and related findings. Keys: j / k to move, Enter to open, 1–5 to set the status (1 new · 2 investigating · 3 benign · 4 suspicious · 5 malicious).' }));
    els.progress = WA.h('div', { class: 'tri-progress' });
    els.tactics = WA.h('div', { class: 'tac-strip', role: 'group', 'aria-label': 'ATT&CK tactics' });
    c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Progress and ATT&CK coverage' }), els.progress, els.tactics));
    var el = WA.h('div', { class: 'chart', style: { height: '340px' }, role: 'img', 'aria-label': 'Findings over time by rule' });
    c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Findings over time' }),
      WA.h('div', { class: 'sub', text: 'One lane per rule (highest score on top); symbol = severity, size = occurrences, grey bar = time span. Drag the slider to set the time range for every view. Click a symbol to open the finding.' }), el));
    els.search = WA.h('input', { type: 'search', class: 'xp-search', placeholder: 'Search title, entity, why, rule, ATT&CK id, notes…', 'aria-label': 'Search findings' });
    els.search.value = ui.text;
    var t = 0;
    els.search.addEventListener('input', function () { clearTimeout(t); t = setTimeout(function () { ui.text = els.search.value; sel = -1; refresh(); }, 150); });
    els.count = WA.h('span', { class: 'vt-count', 'aria-live': 'polite' });
    els.msg = WA.h('span', { class: 'vt-count', 'aria-live': 'polite' });
    els.list = WA.h('ul', { class: 'flist fq-list' });
    var tb1 = WA.h('div', { class: 'toolbar' }, els.search, rulePopover(), statusChips());
    var tb2 = WA.h('div', { class: 'toolbar' },
      WA.h('span', { class: 'vt-count', text: 'Group:' }), seg('Group findings', [['none', 'None'], ['rule', 'By rule'], ['shape', 'Near-identical']], ui.group, function (v) { ui.group = v; sel = -1; refresh(); }),
      WA.h('span', { class: 'vt-count', text: 'Sort:' }), seg('Sort findings', [['score', 'Score'], ['severity', 'Severity'], ['time', 'Newest'], ['oldest', 'Oldest'], ['count', 'Occurrences']], ui.sort, function (v) { ui.sort = v; refresh(); }),
      WA.h('span', { class: 'spacer' }), triageIo());
    c.appendChild(WA.h('section', { class: 'card', 'aria-label': 'Findings' }, WA.h('h3', { text: 'Findings' }), tb1, tb2, WA.h('div', { class: 'toolbar' }, els.count, els.msg), els.list));
    chart = WA.charts.mount(el, buildChart);
    chart.chart.on('click', function (p) { if (p.data && p.data.f) WA.drawer.openFinding(p.data.f); });
    chart.chart.on('datazoom', onZoom);
    refresh();
  }

  function onKey(e) {
    if (!els || WA.drawer.isOpen || e.ctrlKey || e.metaKey || e.altKey) return;
    var tg = e.target && e.target.tagName;
    if (tg === 'INPUT' || tg === 'TEXTAREA' || tg === 'SELECT' || (e.target && e.target.isContentEditable)) return;
    var k = e.key, onControl = tg === 'BUTTON' || tg === 'A';
    if (k === 'j' || k === 'ArrowDown') { sel = Math.min(rows.length - 1, sel + 1); markSel(true); e.preventDefault(); }
    else if (k === 'k' || k === 'ArrowUp') { sel = Math.max(0, sel - 1); markSel(true); e.preventDefault(); }
    else if (k === 'Enter' && rows[sel] && !onControl) {  // on a focused button/link Enter keeps its own meaning
      if (rows[sel].f) WA.drawer.openFinding(rows[sel].f); else { ui.open[rows[sel].g.key] = !ui.open[rows[sel].g.key]; refresh(); }
      e.preventDefault();
    } else if (/^[1-5]$/.test(k) && rows[sel]) {
      WA.triage.set(rows[sel].f ? [rows[sel].f] : rows[sel].g.findings, { status: WA.triage.STATUSES[+k - 1].id });
      e.preventDefault();
    }
  }

  WA.registerView({
    id: 'findings', title: 'All findings',
    render: function (c) {
      if (!ui) ui = freshUi();
      els = { host: c };
      sel = -1;
      render();
      keyHandler = onKey;
      document.addEventListener('keydown', keyHandler);
      offTriage = WA.on('triage', function () { if (els) refresh(); });
    },
    onState: function (st, patch) {
      if (!els) return;
      if ('timeRange' in patch && chart && !syncing) {
        var w = WA.windowMs(), tr = st.timeRange;
        syncing = true;
        chart.chart.dispatchAction({ type: 'dataZoom', dataZoomIndex: 0, startValue: tr ? tr[0] : w.start, endValue: tr ? tr[1] : w.end });
        setTimeout(function () { syncing = false; }, 0);
      }
      refresh();
    },
    dispose: function () {
      if (keyHandler) document.removeEventListener('keydown', keyHandler);
      if (offTriage) offTriage();
      runCleanups();
      keyHandler = null; offTriage = null; els = null; chart = null; rows = [];
      clearTimeout(brushTimer);
    }
  });
  WA.on('data', function () { ui = freshUi(); });
})(window);
