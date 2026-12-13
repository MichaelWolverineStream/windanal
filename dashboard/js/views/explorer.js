/* Event explorer: every event included in the export, with faceted filtering, free-text search, removable filter chips,
 * a virtual table and a CSV download. Honours WA.state.explorerFilter, so the drawer <-> explorer contract is unchanged:
 *
 *   WA.state.explorerFilter = null | { keys?: string[], text?: string, channel?: string, category?: string }
 *     keys     event keys "<channel>#<record_id>" (OR-ed; rows must be one of them)
 *     text     case-insensitive substring over summary/user/image/src/dst/detail/provider/channel/event id
 *     channel, category   exact match
 *   Fields are AND-ed. Global filters (timeRange, categories, severities) apply on top.
 *   Set it with WA.setState({explorerFilter: {...}}); WA.navigate('explorer').
 *
 * The explorer's own controls (facets channel / provider / category / level / event id, and the search box) are ANDed on
 * top of that. Within one facet the selected values are ORed. Facet counts show how many rows each value would give with
 * every OTHER filter applied. The explorer's own controls reset whenever the view is opened (so a drawer link shows exactly
 * the events it names); removing a chip for the explorerFilter clears that part of WA.state.explorerFilter.
 *
 * Pure helpers (no DOM) live on WA.explorer for tests: facetValue, compute (filter + facet counts), csvCell, buildCsv. */
(function (global) {
  'use strict';
  var WA = global.WA, E = WA.events, X = WA.explorer = {};

  var FACETS = [{ key: 'channel', label: 'Channel' }, { key: 'provider', label: 'Provider' }, { key: 'category', label: 'Category' },
    { key: 'level', label: 'Level' }, { key: 'event_id', label: 'Event ID' }];
  var NONE = '(none)';
  var LEVEL_LABEL = { 0: 'always (0)', 1: 'critical', 2: 'error', 3: 'warning', 4: 'information', 5: 'verbose' };
  X.FACETS = FACETS;

  // ---------------------------------------------------------------- pure: facets and filtering
  /** Facet value of row i as a string (missing -> "(none)"). */
  X.facetValue = function (key, i) {
    var v = E.value(key, i);
    return v === null || v === undefined ? NONE : String(v);
  };
  /** Display label of a facet value. */
  X.facetLabel = function (key, v) {
    if (key === 'category') return WA.CATEGORY_LABELS[v] || v;
    if (key === 'level') return LEVEL_LABEL[v] || v;
    return v;
  };
  /** New empty explorer UI state: {text, sel: {facet: Set}}. */
  X.emptyUi = function () {
    var sel = {}; FACETS.forEach(function (f) { sel[f.key] = new Set(); });
    return { text: '', sel: sel };
  };
  /**
   * Pure. Rows (indices) passing the global state + explorerFilter `ex` + the UI text + the UI facets, plus facet counts.
   * counts[facet] is a Map value -> n computed over rows passing every filter EXCEPT that facet's own selection.
   * Returns {scope, base, rows, counts}; scope = rows passing only the global + explorerFilter; base = rows before the UI facets are applied (after text).
   */
  X.compute = function (state, ex, ui) {
    var base = E.filter(state, ex), scope = base.length, text = ui && ui.text ? String(ui.text).trim().toLowerCase() : '';
    if (text) base = base.filter(function (i) { return E.matchText(i, text); });
    var sel = (ui && ui.sel) || X.emptyUi().sel, n = FACETS.length, counts = {}, rows = [], k, j;
    for (k = 0; k < n; k++) counts[FACETS[k].key] = new Map();
    var vals = new Array(n), act = FACETS.map(function (f) { return sel[f.key] && sel[f.key].size > 0; });
    for (var b = 0; b < base.length; b++) {
      var i = base[b], fails = 0, failAt = -1;
      for (k = 0; k < n; k++) {
        vals[k] = X.facetValue(FACETS[k].key, i);
        if (act[k] && !sel[FACETS[k].key].has(vals[k])) { fails++; failAt = k; }
      }
      if (fails === 0) {
        rows.push(i);
        for (j = 0; j < n; j++) { var m = counts[FACETS[j].key]; m.set(vals[j], (m.get(vals[j]) || 0) + 1); }
      } else if (fails === 1) {
        var m2 = counts[FACETS[failAt].key]; m2.set(vals[failAt], (m2.get(vals[failAt]) || 0) + 1);
      }
    }
    return { scope: scope, base: base, rows: rows, counts: counts };
  };

  // ---------------------------------------------------------------- pure: CSV (formula-injection safe)
  /** One CSV cell. Cells starting with = + - @ TAB or CR get a leading apostrophe (spreadsheets would run them as formulas);
   *  cells with comma, quote, CR/LF, edge whitespace (or that were neutralised) are quoted with "" escaping. */
  X.csvCell = function (v) {
    if (v === null || v === undefined) return '';
    var s = String(v), neutralised = false;
    if (/^[=+\-@\t\r]/.test(s)) { s = "'" + s; neutralised = true; }
    if (neutralised || /[",\r\n]/.test(s) || /^\s|\s$/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  };
  X.CSV_COLUMNS = ['time_utc', 'time_local', 'channel', 'provider', 'event_id', 'level', 'level_name', 'category', 'subcategory', 'record_id',
    'summary', 'user', 'image', 'src', 'dst', 'detail', 'findings'];
  /** CSV text (CRLF lines) for row indices, reading the columns directly (no per-row objects). */
  X.buildCsv = function (rows) {
    var out = [X.CSV_COLUMNS.join(',')], cell = X.csvCell;
    for (var r = 0; r < rows.length; r++) {
      var i = rows[r], t = E.value('t', i), lv = E.value('level', i), fi = E.value('findings', i);
      out.push([
        t === null || t === undefined ? '' : new Date(t).toISOString(), t === null || t === undefined ? '' : WA.time.fmt(t, 'dts'),
        E.value('channel', i), E.value('provider', i), E.value('event_id', i), lv, WA.LEVEL_NAMES[lv] || '', E.value('category', i), E.value('subcategory', i),
        E.value('record_id', i), E.value('summary', i), E.value('user', i), E.value('image', i), E.value('src', i), E.value('dst', i), E.value('detail', i),
        fi && fi.length ? fi.join(';') : ''
      ].map(cell).join(','));
    }
    return out.join('\r\n') + '\r\n';
  };

  /** Chips for the contract filter: [{label, key}] (key = property of explorerFilter to drop). */
  X.exChips = function (ex) {
    var c = [];
    if (!ex) return c;
    if (ex.keys && ex.keys.length) c.push({ key: 'keys', label: ex.keys.length === 1 ? 'Specific event: ' + ex.keys[0] : ex.keys.length + ' specific events' });
    if (ex.text) c.push({ key: 'text', label: 'Link search: "' + ex.text + '"' });
    if (ex.channel) c.push({ key: 'channel', label: 'Channel: ' + ex.channel });
    if (ex.category) c.push({ key: 'category', label: 'Category: ' + (WA.CATEGORY_LABELS[ex.category] || ex.category) });
    return c;
  };
  /** explorerFilter without property `key` (null when nothing is left). */
  X.dropExKey = function (ex, key) {
    var o = {}, any = false;
    Object.keys(ex || {}).forEach(function (k) { if (k !== key && ex[k] !== undefined && ex[k] !== null && !(Array.isArray(ex[k]) && !ex[k].length) && ex[k] !== '') { o[k] = ex[k]; any = true; } });
    return any ? o : null;
  };

  // ---------------------------------------------------------------- DOM
  var host = null, table = null, ui = null, cur = null, facets = [], els = null, timer = 0, docClick = null, docKey = null;

  function closePops(except) {
    facets.forEach(function (f) { if (f !== except && !f.pop.hidden) { f.pop.hidden = true; f.btn.setAttribute('aria-expanded', 'false'); } });
  }

  function renderList(f) {
    var q = f.search.value.trim().toLowerCase(), counts = cur ? cur.counts[f.key] : new Map(), entries = [], keep = f.list.scrollTop;
    counts.forEach(function (n, v) { entries.push([v, n]); });
    ui.sel[f.key].forEach(function (v) { if (!counts.has(v)) entries.push([v, 0]); });
    entries = entries.filter(function (e) { return !q || X.facetLabel(f.key, e[0]).toLowerCase().indexOf(q) >= 0 || e[0].toLowerCase().indexOf(q) >= 0; });
    entries.sort(function (a, b) { return b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0); });
    var total = entries.length;
    entries = entries.slice(0, 200);
    WA.clear(f.list);
    entries.forEach(function (e) {
      var cb = WA.h('input', { type: 'checkbox' });
      cb.checked = ui.sel[f.key].has(e[0]);
      cb.addEventListener('change', function () {
        if (cb.checked) ui.sel[f.key].add(e[0]); else ui.sel[f.key].delete(e[0]);
        refresh();
      });
      var label = X.facetLabel(f.key, e[0]);
      f.list.appendChild(WA.h('label', { class: 'facet-opt' }, cb, WA.h('span', { class: 'nm', text: label, title: label }), WA.h('span', { class: 'cnt', text: WA.fmt.num(e[1]) })));
    });
    if (!entries.length) f.list.appendChild(WA.h('div', { class: 'facet-none', text: q ? 'No values match.' : 'No values.' }));
    if (total > entries.length) f.list.appendChild(WA.h('div', { class: 'facet-none', text: 'Showing the first ' + entries.length + ' of ' + WA.fmt.num(total) + ' values. Type above to narrow.' }));
    f.list.scrollTop = keep;
  }

  function buildFacet(def) {
    var f = { key: def.key, label: def.label };
    f.btn = WA.h('button', { class: 'btn small', type: 'button', 'aria-haspopup': 'true', 'aria-expanded': 'false' });
    f.search = WA.h('input', { type: 'search', placeholder: 'Search ' + def.label.toLowerCase() + ' values…', 'aria-label': 'Search ' + def.label + ' values' });
    f.list = WA.h('div', { class: 'facet-list' });
    f.clear = WA.h('button', { class: 'btn small', type: 'button', text: 'Clear ' + def.label.toLowerCase(), onclick: function () { ui.sel[f.key].clear(); refresh(); } });
    f.pop = WA.h('div', { class: 'popover facet-pop', hidden: true, role: 'group', 'aria-label': def.label + ' filter' }, f.search, f.list, f.clear);
    f.search.addEventListener('input', function () { renderList(f); });
    f.btn.addEventListener('click', function (e) {
      e.stopPropagation();
      var open = f.pop.hidden;
      closePops(f);
      f.pop.hidden = !open;
      f.btn.setAttribute('aria-expanded', String(open));
      if (open) { renderList(f); f.search.focus(); }
    });
    f.pop.addEventListener('click', function (e) { e.stopPropagation(); });
    f.wrap = WA.h('span', { class: 'pop-wrap' }, f.btn, f.pop);
    return f;
  }

  function chipBtn(label, onRemove) {
    return WA.h('button', { class: 'fchip', type: 'button', title: 'Remove this filter', 'aria-label': 'Remove filter: ' + label, onclick: onRemove },
      WA.h('span', { class: 'fc-txt', text: label }), WA.h('span', { class: 'fc-x', 'aria-hidden': 'true', text: '×' }));
  }

  function globalNote() {
    var s = WA.state, p = [];
    if (s.timeRange) p.push('time range ' + WA.time.fmt(s.timeRange[0], 'mdt') + ' – ' + WA.time.fmt(s.timeRange[1], 'mdt'));
    if (s.categories.length) p.push(s.categories.length + ' categor' + (s.categories.length === 1 ? 'y' : 'ies'));
    if (s.severities.length) p.push('severity: ' + s.severities.join(', '));
    return p;
  }

  function refresh() {
    if (!host || !els) return;
    cur = X.compute(WA.state, WA.state.explorerFilter, ui);
    var d = WA.data, ex = WA.state.explorerFilter;
    // chips
    WA.clear(els.chips);
    var n = 0;
    X.exChips(ex).forEach(function (c) { n++; els.chips.appendChild(chipBtn(c.label, function () { WA.setState({ explorerFilter: X.dropExKey(WA.state.explorerFilter, c.key) }); })); });
    if (ui.text) { n++; els.chips.appendChild(chipBtn('Search: "' + ui.text + '"', function () { ui.text = ''; els.search.value = ''; refresh(); })); }
    FACETS.forEach(function (fd) {
      ui.sel[fd.key].forEach(function (v) {
        n++;
        els.chips.appendChild(chipBtn(fd.label + ': ' + X.facetLabel(fd.key, v), function () { ui.sel[fd.key].delete(v); refresh(); }));
      });
    });
    if (n) els.chips.appendChild(WA.h('button', { class: 'btn small', type: 'button', text: 'Clear all', onclick: clearAll }));
    else els.chips.appendChild(WA.h('span', { class: 'vt-count', text: 'No explorer filters active.' }));
    var g = globalNote();
    WA.clear(els.global);
    if (g.length) {
      els.global.appendChild(document.createTextNode('Global filters also apply: ' + g.join('; ') + '. '));
      els.global.appendChild(WA.h('button', { class: 'btn small', type: 'button', text: 'Reset global filters', onclick: function () { WA.resetFilters(); } }));
    }
    // facet buttons + open lists
    facets.forEach(function (f) {
      var k = ui.sel[f.key].size;
      f.btn.textContent = f.label + (k ? ' (' + k + ')' : '') + ' ▾';
      f.btn.classList.toggle('active', k > 0);
      if (!f.pop.hidden) renderList(f);
    });
    // count + table
    els.count.textContent = WA.fmt.num(cur.rows.length) + ' of ' + WA.fmt.num(cur.scope) + ' events (export holds ' + WA.fmt.num(d.events.included) + ' of ' +
      WA.fmt.num(d.events.total) + ' total; selection: ' + d.events.selection + ')';
    els.csv.disabled = cur.rows.length === 0;
    table.setRows(cur.rows);
  }

  function clearAll() {
    ui = X.emptyUi(); els.search.value = '';
    var had = !!WA.state.explorerFilter;
    WA.setState({ explorerFilter: null });
    if (!had) refresh();
  }

  function download() {
    if (!cur || !cur.rows.length) return;
    var csv = '\ufeff' + X.buildCsv(cur.rows);   // BOM so Excel reads UTF-8
    var blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var host0 = String(WA.data.host.name || 'host').replace(/[^A-Za-z0-9._-]+/g, '_');
    var a = document.createElement('a');
    a.href = url; a.download = 'windanal-events-' + host0 + '-' + cur.rows.length + '.csv';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }

  function columns() {
    var cols = WA.table.eventColumns(), at = -1;
    cols.forEach(function (c, i) { if (c.key === 'channel') at = i; });
    cols.splice(at + 1, 0, { key: 'provider', title: 'Provider', width: 200, get: function (i) { return E.value('provider', i); } });
    return cols;
  }

  WA.registerView({
    id: 'explorer', title: 'Event explorer',
    render: function (c, d) {
      host = c; ui = X.emptyUi(); cur = null; facets = [];
      c.classList.add('explorer');
      c.appendChild(WA.h('p', { class: 'view-note', text: 'Every event included in the export. Narrow it with the facets (values within one facet are OR-ed, facets are AND-ed) and the search box, which looks in the summary, user, image, source, destination and detail. The global time range, category and severity filters also apply. Click a row for details.' }));
      if (!E.count()) {
        c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'No events in this export' }),
          WA.h('div', { class: 'empty-note', text: 'The data file holds no event rows (' + WA.fmt.num(d.events.total) + ' events in total). Nothing to explore.' })));
        host = null; return;
      }
      els = {};
      els.search = WA.h('input', { type: 'search', placeholder: 'Search summary, user, image, source, destination, detail…', 'aria-label': 'Search events', class: 'xp-search' });
      els.search.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () { ui.text = els.search.value.trim(); refresh(); }, 150);
      });
      els.csv = WA.h('button', { class: 'btn', type: 'button', text: 'Download CSV', title: 'Download the events listed below as a CSV file', onclick: download });
      els.chips = WA.h('div', { class: 'chips-row', 'aria-live': 'polite', role: 'group', 'aria-label': 'Active filters' });
      els.global = WA.h('div', { class: 'vt-count xp-global' });
      els.count = WA.h('div', { class: 'xp-count', role: 'status' });
      FACETS.forEach(function (fd) { facets.push(buildFacet(fd)); });
      var frow = WA.h('div', { class: 'toolbar xp-facets' }, els.search, facets.map(function (f) { return f.wrap; }), WA.h('span', { class: 'spacer' }), els.csv);
      table = WA.table.create({ columns: columns(), rows: [], counterLabel: 'events', label: 'Events', filter: false, maxHeight: 620,
        emptyText: 'No events match the current filters.', defaultSort: { key: 't', dir: 'asc' }, onRowClick: function (i) { WA.drawer.openEvent(i); } });
      c.appendChild(WA.h('section', { class: 'card' }, frow, els.chips, els.global, els.count, WA.h('div', { class: 'xp-table' }, table.el)));
      docClick = function () { closePops(null); };
      docKey = function (e) { if (e.key === 'Escape') closePops(null); };
      document.addEventListener('click', docClick);
      document.addEventListener('keydown', docKey);
      refresh();
    },
    onState: function (st, patch) {
      if (host && host.isConnected && els && ('explorerFilter' in patch || 'timeRange' in patch || 'categories' in patch || 'severities' in patch)) refresh();
    },
    dispose: function () {
      if (table) table.destroy();
      table = null; host = null; els = null; cur = null; facets = [];
      clearTimeout(timer);
      if (docClick) document.removeEventListener('click', docClick);
      if (docKey) document.removeEventListener('keydown', docKey);
      docClick = docKey = null;
    }
  });
})(window);
