/* Programs: virtual table of every program seen (flags: unsigned, user-writable path, new, running) and a
 * parent -> child process graph. Edges can contain cycles, so this is a force-directed ECharts graph (not a sankey),
 * limited to the top 60 edges by count; the full edge list is always available in the table below it.
 * Uses data.programs.items / .edges. Honors the global time range (overlap of first/last seen) for programs;
 * edges only carry first_seen_utc so the time range, severity and category filters do not apply to them. */
(function (global) {
  'use strict';
  var WA = global.WA, X = WA.viewUtil, TOP_EDGES = 60;
  var mounts = [], progTable = null, edgeTable = null, rows = [], tog = null, countEl = null, host = null, chartH = null;

  function buildRows(d) {
    return d.programs.items.map(function (p) {
      return { p: p, w: X.isWritable(p.image), nf: X.findingsFor([p.image, p.name]).length,
        first: WA.time.parse(p.first_seen_utc), last: WA.time.parse(p.last_seen_utc) };
    });
  }

  function visibleRows() {
    var on = tog ? tog.active() : {}, tr = WA.state.timeRange;
    return rows.filter(function (r) {
      var p = r.p;
      if (!X.overlap(p.first_seen_utc, p.last_seen_utc, tr)) return false;
      if (on.unsigned && p.signed !== false) return false;
      if (on.writable && !r.w) return false;
      if (on.isnew && !p.new_in_detection) return false;
      if (on.running && !p.running_now) return false;
      return true;
    });
  }

  function columns() {
    return [
      { key: 'name', title: 'Program', width: 190, get: function (r) { return r.p.name; },
        render: function (cell, r) { cell.appendChild(WA.h('span', { text: r.p.name, title: r.p.image, class: 'vx-strong' })); } },
      { key: 'flags', title: 'Flags', width: 350, get: function (r) { return (r.p.signed === false ? 4 : 0) + (r.w ? 2 : 0) + (r.p.new_in_detection ? 1 : 0); },
        text: function (r) { return [r.p.signed === false ? 'unsigned' : '', r.w ? 'user-writable path' : '', r.p.new_in_detection ? 'new' : '', r.p.running_now ? 'running' : ''].join(' '); },
        render: function (cell, r) {
          if (r.p.signed === false) cell.appendChild(X.FLAG.unsigned());
          if (r.w) cell.appendChild(X.FLAG.writable());
          if (r.p.new_in_detection) cell.appendChild(X.FLAG.isnew());
          if (r.p.running_now) cell.appendChild(X.FLAG.running());
        } },
      { key: 'image', title: 'Path', width: 360, get: function (r) { return r.p.image; } },
      { key: 'count', title: 'Count', width: 70, align: 'right', get: function (r) { return r.p.count; }, text: function (r) { return X.num(r.p.count); } },
      { key: 'first', title: 'First seen', width: 132, get: function (r) { return r.first; }, text: function (r) { return r.first === null ? '' : WA.time.fmt(r.first, 'dt'); } },
      { key: 'last', title: 'Last seen', width: 132, get: function (r) { return r.last; }, text: function (r) { return r.last === null ? '' : WA.time.fmt(r.last, 'dt'); } },
      { key: 'users', title: 'Users', width: 160, get: function (r) { return X.list(r.p.users); } },
      { key: 'signed', title: 'Signed / signer', width: 190, get: function (r) { return X.signGet(r.p.signed) + ' ' + (r.p.signer || ''); },
        text: function (r) { return X.signText(r.p.signed, r.p.signer); },
        render: function (cell, r) { X.signCell(cell, r.p.signed, r.p.signer); } },
      { key: 'rarity', title: 'Rarity', width: 64, align: 'right', get: function (r) { return r.p.rarity; }, text: function (r) { return r.p.rarity === null || r.p.rarity === undefined ? '—' : r.p.rarity.toFixed(2); } },
      { key: 'fg', title: 'Foreground', width: 100, align: 'right', get: function (r) { return r.p.foreground_seconds; }, text: function (r) { return X.dur(r.p.foreground_seconds); } },
      { key: 'sent', title: 'Sent', width: 84, align: 'right', get: function (r) { return r.p.bytes_sent; }, text: function (r) { return X.bytes(r.p.bytes_sent); } },
      { key: 'recv', title: 'Received', width: 84, align: 'right', get: function (r) { return r.p.bytes_recv; }, text: function (r) { return X.bytes(r.p.bytes_recv); } },
      { key: 'nf', title: 'Findings', width: 70, align: 'right', get: function (r) { return r.nf; }, text: function (r) { return r.nf ? String(r.nf) : ''; } }
    ];
  }

  function refresh() {
    if (!progTable) return;
    var v = visibleRows();
    progTable.setRows(v);
    if (countEl) countEl.textContent = X.rangeNote(WA.state.timeRange);
  }

  // ------------------------------------------------------------ graph
  function topEdges(edges) { return edges.slice().sort(function (a, b) { return b.count - a.count; }).slice(0, TOP_EDGES); }

  function graphOption(t, edges, progByName) {
    var nodes = Object.create(null), i;
    edges.forEach(function (e) {
      [e.parent, e.child].forEach(function (n) { nodes[n] = nodes[n] || { name: n, count: 0, isnew: false, deg: 0 }; nodes[n].deg++; });
      nodes[e.parent].count += e.count; nodes[e.child].count += e.count;
      if (e.new_in_detection) { nodes[e.child].isnew = true; }
    });
    var list = Object.keys(nodes).map(function (k) { return nodes[k]; });
    var maxc = Math.max.apply(null, list.map(function (n) { return n.count; }).concat([1]));
    var labelled = list.slice().sort(function (a, b) { return b.count - a.count; }).slice(0, 22).reduce(function (m, n) { m[n.name] = 1; return m; }, Object.create(null));
    var base = WA.charts.base(t);
    var gnodes = list.map(function (n) {
      var p = progByName[n.name], uns = p && p.signed === false, isnew = n.isnew || (p && p.new_in_detection);
      var color = isnew ? t.series[7] : t.series[0];
      return { name: n.name, value: n.count, symbol: uns ? 'diamond' : 'circle', symbolSize: 9 + Math.sqrt(n.count / maxc) * 24,
        itemStyle: { color: color, borderColor: t.surface, borderWidth: 2 },
        label: { show: !!(labelled[n.name] || isnew), formatter: (isnew ? '★ ' : '') + n.name },
        _tip: WA.charts.tip(n.name, [{ label: 'Edge executions', value: WA.fmt.num(n.count) }, { label: 'Connections', value: String(n.deg) },
          { label: 'Signature', value: p ? X.signText(p.signed, p.signer) : 'not in program list' }, { label: 'New in detection', value: isnew ? 'yes' : 'no' }]) };
    });
    var glinks = edges.map(function (e) {
      return { source: e.parent, target: e.child, value: e.count,
        lineStyle: e.new_in_detection ? { color: t.series[7], width: 2.5, opacity: 0.95, curveness: 0.12 } : { color: t.axis, width: 1 + Math.min(2, Math.log10(e.count + 1) / 1.5), opacity: 0.8, curveness: 0.12 },
        _tip: WA.charts.tip(e.parent + ' → ' + e.child, [{ label: 'Count', value: WA.fmt.num(e.count) },
          { label: 'First seen', value: WA.time.fmtIso(e.first_seen_utc) }, { label: 'New in detection', value: e.new_in_detection ? 'yes' : 'no' }]) };
    });
    return Object.assign(base, {
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) { return p.data && p.data._tip || ''; } }),
      series: [{ type: 'graph', layout: 'force', roam: true, top: 20, bottom: 20, left: 20, right: 90, draggable: true, data: gnodes, links: glinks, edgeSymbol: ['none', 'arrow'], edgeSymbolSize: [0, 7],
        force: { repulsion: 160, edgeLength: [32, 90], gravity: 0.3, friction: 0.12, layoutAnimation: false },
        label: { position: 'right', color: t.ink, fontSize: 11, distance: 4 }, labelLayout: { hideOverlap: true },
        emphasis: { focus: 'adjacency', label: { show: true }, lineStyle: { width: 3 } }, scaleLimit: { min: 0.4, max: 4 } }]
    });
  }

  function graphCard(d) {
    var edges = topEdges(d.programs.edges), total = d.programs.edges.length;
    var card = X.card('Parent → child process graph',
      edges.length ? 'Top ' + edges.length + ' of ' + WA.fmt.num(total) + ' parent/child pairs by count. Arrows point parent → child; cycles are drawn as they are. Drag nodes, scroll to zoom. The full list is in the table below.' : 'No parent/child relationships were recorded.');
    if (!edges.length) { card.appendChild(X.empty('No process parent/child edges in this export.', 'Edges come from process-creation auditing (Security 4688) or Sysmon. Without them there is nothing to graph.')); return card; }
    var progByName = Object.create(null);
    d.programs.items.forEach(function (p) { if (!progByName[p.name] || p.signed === false) progByName[p.name] = p; });
    card.appendChild(WA.h('div', { class: 'legend vx-legend' },
      WA.h('span', null, WA.h('span', { class: 'vx-key vx-key-new', 'aria-hidden': 'true' }), ' ★ new in detection (red node, thick red edge)'),
      WA.h('span', null, WA.h('span', { class: 'vx-key vx-key-norm', 'aria-hidden': 'true' }), ' established'),
      WA.h('span', null, WA.h('span', { class: 'vx-key vx-key-uns', 'aria-hidden': 'true' }), ' unsigned program (diamond)'),
      WA.h('span', { text: 'Node size = total edge count' })));
    var el = X.chartBox(540, 'Force-directed graph of parent to child process relationships');
    card.appendChild(el);
    mounts.push(function () { chartH = WA.charts.mount(el, function (t) { return graphOption(t, edges, progByName); }); });
    return card;
  }

  function edgeCard(d) {
    var items = d.programs.edges.slice();
    edgeTable = WA.table.create({ label: 'Parent child edges', counterLabel: 'edges', maxHeight: 360, rows: items, defaultSort: { key: 'count', dir: 'desc' },
      emptyText: 'No edges.', onRowClick: function (e) { X.openFor([e.child, e.parent], e.child); },
      columns: [
        { key: 'parent', title: 'Parent', width: 220, get: function (e) { return e.parent; } },
        { key: 'child', title: 'Child', width: 220, get: function (e) { return e.child; } },
        { key: 'count', title: 'Count', width: 80, align: 'right', get: function (e) { return e.count; }, text: function (e) { return X.num(e.count); } },
        X.timeCol('first', 'First seen', 'first_seen_utc'),
        { key: 'new', title: 'New', width: 90, get: function (e) { return e.new_in_detection ? 1 : 0; }, text: function (e) { return e.new_in_detection ? 'new' : ''; },
          render: function (cell, e) { if (e.new_in_detection) cell.appendChild(X.FLAG.isnew()); } }] });
    return X.card('All parent/child pairs', 'Sort or filter every edge. ' + X.clickHint, edgeTable.el);
  }

  WA.registerView({
    id: 'programs', title: 'Programs',
    render: function (c, d) {
      host = c;
      var P = d.programs, it = P.items;
      c.appendChild(WA.h('p', { class: 'view-note', text: 'Every program seen in the window with its signature, rarity and first/last seen. Unsigned programs and programs in user-writable paths (user profile, Temp, ProgramData, Downloads) are flagged with a label as well as colour. The global time filter keeps programs whose first/last-seen span overlaps it; severity and category filters do not apply here.' }));
      if (!it.length) {
        c.appendChild(X.card('Programs', null, X.empty('No program data in this export.', 'Program inventory needs process-creation auditing (Security 4688), SRUM or Prefetch. See the Coverage view for which of those sources were available.')));
        c.appendChild(graphCard(d)); mounts.forEach(function (m) { m(); }); mounts = []; return;
      }
      rows = buildRows(d);
      var uns = rows.filter(function (r) { return r.p.signed === false; }).length, wr = rows.filter(function (r) { return r.w; }).length;
      var nw = it.filter(function (p) { return p.new_in_detection; }).length, run = it.filter(function (p) { return p.running_now; }).length;
      c.appendChild(WA.h('div', { class: 'kpis' }, X.tile('Programs', WA.fmt.num(it.length), run + ' running now'), X.tile('New in detection', WA.fmt.num(nw), 'not seen in the baseline'),
        X.tile('Unsigned', WA.fmt.num(uns), 'no valid signature'), X.tile('User-writable path', WA.fmt.num(wr), 'profile, Temp, ProgramData, Downloads')));
      tog = X.toggles([{ id: 'unsigned', label: 'Unsigned' }, { id: 'writable', label: 'User-writable path' }, { id: 'isnew', label: 'New' }, { id: 'running', label: 'Running' }], refresh);
      countEl = WA.h('span', { class: 'vt-count', 'aria-live': 'polite' });
      progTable = WA.table.create({ label: 'Programs', counterLabel: 'programs', maxHeight: 520, rows: visibleRows(), defaultSort: { key: 'flags', dir: 'desc' },
        columns: columns(), emptyText: 'No programs match the filters.',
        onRowClick: function (r) { X.openFor([r.p.image, r.p.name], r.p.name); } });
      c.appendChild(X.card('Program inventory', X.clickHint + ' The Findings column counts findings that name the program.', WA.h('div', { class: 'toolbar' }, tog.el, countEl), progTable.el));
      c.appendChild(graphCard(d));
      c.appendChild(edgeCard(d));
      mounts.forEach(function (m) { m(); }); mounts = [];   // charts need an attached, sized element
      refresh();
    },
    onState: function (st, patch) { if (patch && 'timeRange' in patch && host && host.isConnected) refresh(); },
    dispose: function () {
      if (progTable) progTable.destroy(); if (edgeTable) edgeTable.destroy();
      progTable = edgeTable = tog = countEl = host = chartH = null; rows = [];
    }
  });
})(window);
