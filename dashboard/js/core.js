/* windanal dashboard core.
 *
 * Global namespace: window.WA. Classic script (no modules, no fetch) so the dashboard works from file://.
 *
 * Everything in this file that is not marked "DOM" is PURE (no document/window access) so that it can be
 * tested in Node (tests/dashboard/smoke.test.js loads this file in a vm context).
 *
 * Public API (see dashboard/README-style notes at the bottom of this header):
 *   WA.esc(s)                       HTML-escape any value. Use for EVERY data string that reaches an HTML sink.
 *   WA.h(tag, props, ...children)   DOM builder (textContent only; never innerHTML).            [DOM]
 *   WA.time.*                       host-local time formatting from data.timezone.offsets.
 *   WA.fmt.*                        number/bytes/duration formatting.
 *   WA.load(obj) / WA.parseDataText(text) / WA.validate(obj)    data loading.
 *   WA.events.*                     decoded, lazy accessor over data.events (columnar, dictionary encoded).
 *   WA.state, WA.setState(patch), WA.on(name, fn), WA.emit(name, ...args)    state + event bus.
 *   WA.filterFindings(list, state)  pure finding filter.
 *   WA.registerView({id, title, render(container, data), onState(state, patch), dispose()})
 *   WA.navigate(id, param?), WA.startRouter()   hash routing: #overview, #findings/F0003 (view/param), ...
 *   WA.parseHash(hash), WA.currentParam(), WA.setParam(param, replace)   the param is the finding the drawer shows.
 *
 * State (WA.state):
 *   timeRange:      null | [startMs, endMs)   epoch ms UTC, synced with the timeline brush.
 *   categories:     string[]  selected categories; empty = all.
 *   severities:     string[]  selected severities (high|medium|low|info); empty = all.
 *   explorerFilter: null | {keys?: string[], text?: string, channel?: string, category?: string}
 *                   Set by the drawer ("Show in Event explorer") and read by the `explorer` view.
 *                   keys are event keys "<channel>#<record_id>"; other fields are ANDed; keys are ORed.
 *
 * Events bus names: 'data' (new data loaded), 'state' (state, patch), 'theme', 'route' (viewId),
 *   'route:param' (param or null, after every mount and on param-only hash changes), 'triage' (fingerprints).
 */
(function (global) {
  'use strict';
  var WA = global.WA = global.WA || {};

  // ------------------------------------------------------------------ escaping
  var ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
  WA.esc = function (s) {
    if (s === null || s === undefined) return '';
    return String(s).replace(/[&<>"'`]/g, function (c) { return ESC[c]; });
  };

  // ------------------------------------------------------------------ constants
  WA.CATEGORIES = ['auth', 'process', 'service', 'persistence', 'network', 'firewall', 'security_product',
    'scripting', 'software', 'device', 'system', 'health', 'integrity', 'other'];
  WA.CATEGORY_LABELS = { auth: 'Sign-ins', process: 'Programs', service: 'Services', persistence: 'Autostart', network: 'Network',
    firewall: 'Firewall', security_product: 'Antivirus', scripting: 'Scripts', software: 'Software', device: 'Devices',
    system: 'System', health: 'Errors & crashes', integrity: 'Logging & clock', other: 'Other' };
  // Fixed category -> categorical slot (color follows the entity, not its rank). Categories without a slot
  // share the neutral "other" gray (CSS var --series-other).
  WA.CATEGORY_SLOT = { auth: 1, process: 2, network: 3, service: 4, persistence: 5, scripting: 6, security_product: 7, health: 8 };
  WA.catVar = function (cat) { var s = WA.CATEGORY_SLOT[cat]; return s ? 'var(--series-' + s + ')' : 'var(--series-other)'; };
  WA.SEVERITIES = ['high', 'medium', 'low', 'info'];
  WA.SEVERITY_RANK = { high: 3, medium: 2, low: 1, info: 0 };
  WA.SEVERITY_GLYPH = { high: '▲', medium: '◆', low: '●', info: '○' };
  /** Severities in plain words (the data keeps high/medium/low/info). */
  WA.SEVERITY_WORDS = { high: 'Check this', medium: 'Worth a look', low: 'Likely routine', info: 'For reference' };
  WA.LEVEL_NAMES = { 0: 'info', 1: 'critical', 2: 'error', 3: 'warning', 4: 'info', 5: 'verbose' };
  var TECH_RE = /^T\d{4}(\.\d{3})?$/;
  WA.attackUrl = function (id) {
    if (typeof id !== 'string' || !TECH_RE.test(id)) return null;
    return 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/';
  };

  // ------------------------------------------------------------------ time (host local, from timezone.offsets)
  var T = WA.time = { _offs: [{ from: -Infinity, min: 0 }], zoneId: 'UTC' };
  var ISO_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?Z$/;
  /** Parse an ISO-8601 UTC string (7 fractional digits allowed) to epoch ms; null/invalid -> null. */
  T.parse = function (iso) {
    if (typeof iso !== 'string') return null;
    var m = ISO_RE.exec(iso);
    if (!m) return null;
    var ms = Date.parse(m[1] + 'Z');
    if (m[2]) ms += Math.floor(parseFloat('0' + m[2]) * 1000);
    return isNaN(ms) ? null : ms;
  };
  /** offsets: [{from_utc, offset_minutes}]; zoneId: string. The first entry also applies to earlier instants. */
  T.setOffsets = function (offsets, zoneId) {
    var list = (offsets || []).map(function (o) { return { from: T.parse(o.from_utc), min: o.offset_minutes | 0 }; })
      .filter(function (o) { return o.from !== null; }).sort(function (a, b) { return a.from - b.from; });
    if (!list.length) list = [{ from: -Infinity, min: 0 }]; else list[0].from = -Infinity;
    T._offs = list;
    T.zoneId = zoneId || 'UTC';
  };
  T.offsetAt = function (ms) {
    var o = T._offs, m = o[0].min;
    for (var i = 0; i < o.length; i++) { if (o[i].from <= ms) m = o[i].min; else break; }
    return m;
  };
  function p2(n) { return n < 10 ? '0' + n : '' + n; }
  /** Local wall-clock parts of an instant: {y, mo, d, h, mi, s, dow (0=Mon), offset}. */
  T.parts = function (ms) {
    var off = T.offsetAt(ms), d = new Date(ms + off * 60000);
    return { y: d.getUTCFullYear(), mo: d.getUTCMonth() + 1, d: d.getUTCDate(), h: d.getUTCHours(), mi: d.getUTCMinutes(),
      s: d.getUTCSeconds(), dow: (d.getUTCDay() + 6) % 7, offset: off };
  };
  T.fmtOffset = function (min) {
    var a = Math.abs(min);
    return (min < 0 ? '-' : '+') + p2(Math.floor(a / 60)) + ':' + p2(a % 60);
  };
  /** fmt(ms, style): style = 'dt' (default 'YYYY-MM-DD HH:mm'), 'dts' (with seconds), 'date', 'time', 'md' (MM-DD), 'mdt' (MM-DD HH:mm). */
  T.fmt = function (ms, style) {
    if (ms === null || ms === undefined || isNaN(ms)) return '';
    var p = T.parts(ms), date = p.y + '-' + p2(p.mo) + '-' + p2(p.d), hm = p2(p.h) + ':' + p2(p.mi);
    switch (style) {
      case 'date': return date;
      case 'time': return hm;
      case 'md': return p2(p.mo) + '-' + p2(p.d);
      case 'mdt': return p2(p.mo) + '-' + p2(p.d) + ' ' + hm;
      case 'dts': return date + ' ' + hm + ':' + p2(p.s);
      default: return date + ' ' + hm;
    }
  };
  T.fmtIso = function (iso, style) { return T.fmt(T.parse(iso), style); };
  /** Epoch ms of local midnight for a 'YYYY-MM-DD' host-local date. */
  T.localDayStart = function (dateStr) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dateStr);
    if (!m) return null;
    var wall = Date.UTC(+m[1], +m[2] - 1, +m[3]), guess = wall - T.offsetAt(wall) * 60000;
    return wall - T.offsetAt(guess) * 60000;
  };
  T.zoneLabel = function (atMs) {
    return T.zoneId + ' (UTC' + T.fmtOffset(T.offsetAt(atMs === undefined ? Date.now() : atMs)) + ')';
  };

  // ------------------------------------------------------------------ number formatting
  WA.fmt = {
    num: function (n) { return (n === null || n === undefined || isNaN(n)) ? '–' : Math.round(n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ','); },
    bytes: function (n) {
      if (n === null || n === undefined) return '–';
      var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0, v = n;
      while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
      return (i === 0 ? v.toString() : v.toFixed(v >= 100 ? 0 : 1)) + ' ' + u[i];
    },
    duration: function (sec) {
      if (sec === null || sec === undefined) return '–';
      var h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60);
      return h ? h + ' h ' + m + ' min' : m + ' min';
    },
    hours: function (ms) { return (ms / 3600000).toFixed(1) + ' h'; },
    /** [8,9,10,20,21,22,23,0] -> [[8,11],[20,1]]: contiguous [start,end) runs of local hours, wrapping at midnight. */
    hourRanges: function (hours) {
      var hs = (hours || []).map(function (h) { return ((h % 24) + 24) % 24; }).filter(function (h, i, a) { return a.indexOf(h) === i; })
        .sort(function (a, b) { return a - b; });
      if (!hs.length) return [];
      if (hs.length === 24) return [[0, 24]];
      var runs = [];
      hs.forEach(function (h) { var r = runs[runs.length - 1]; if (r && r[1] === h) r[1] = h + 1; else runs.push([h, h + 1]); });
      if (runs.length > 1 && runs[0][0] === 0 && runs[runs.length - 1][1] === 24) runs[0][0] = runs.pop()[0];
      return runs.map(function (r) { return [r[0], r[1] % 24]; }).sort(function (a, b) { return a[0] - b[0]; });
    },
    /** [8..17] -> '08:00–18:00'; several runs joined with ' and '. */
    hourRangeText: function (hours) {
      var p = function (h) { return (h < 10 ? '0' : '') + h + ':00'; };
      return WA.fmt.hourRanges(hours).map(function (r) { return r[1] === 24 ? 'all day' : p(r[0]) + '–' + p(r[1]); }).join(' and ');
    }
  };

  // ------------------------------------------------------------------ event bus + state
  var handlers = {};
  WA.on = function (name, fn) {
    (handlers[name] = handlers[name] || []).push(fn);
    return function () { var a = handlers[name]; var i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); };
  };
  WA.emit = function (name) {
    var args = Array.prototype.slice.call(arguments, 1), list = (handlers[name] || []).slice();
    list.forEach(function (fn) { try { fn.apply(null, args); } catch (e) { WA.reportError(e); } });
  };
  WA.reportError = function (e) {
    var msg = (e && (e.stack || e.message)) || String(e);
    if (typeof console !== 'undefined') console.error(e);
    if (typeof document !== 'undefined') {
      var box = document.getElementById('error-overlay');
      if (box) { var d = document.createElement('div'); d.className = 'errbox'; d.textContent = 'Error: ' + msg; box.appendChild(d); }
    }
  };
  WA.state = { timeRange: null, categories: [], severities: [], explorerFilter: null };
  WA.setState = function (patch) {
    var changed = false, k;
    for (k in patch) {
      if (Object.prototype.hasOwnProperty.call(patch, k) && JSON.stringify(WA.state[k]) !== JSON.stringify(patch[k])) {
        WA.state[k] = patch[k]; changed = true;
      }
    }
    if (changed) WA.emit('state', WA.state, patch);
  };
  WA.resetFilters = function () { WA.setState({ timeRange: null, categories: [], severities: [] }); };

  // ------------------------------------------------------------------ data loading / validation
  WA.data = null;
  WA.SUPPORTED_SCHEMAS = [1, 2];  // 1: before the summary page (no summary, activity.active_hours)
  var REQUIRED = ['host', 'timezone', 'window', 'capabilities', 'kpis', 'timeline', 'activity', 'programs', 'network',
    'services', 'persistence', 'auth', 'health', 'coverage', 'findings', 'events'];
  /** Returns {ok:true} or {ok:false, error}. */
  WA.validate = function (obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { ok: false, error: 'The file is not a JSON object.' };
    if (WA.SUPPORTED_SCHEMAS.indexOf(obj.schema_version) < 0)
      return { ok: false, error: 'Unsupported schema_version ' + JSON.stringify(obj.schema_version) + ' (this dashboard understands ' + WA.SUPPORTED_SCHEMAS.join(' and ') + ').' };
    for (var i = 0; i < REQUIRED.length; i++)
      if (obj[REQUIRED[i]] === undefined) return { ok: false, error: 'Missing required section "' + REQUIRED[i] + '".' };
    return { ok: true };
  };
  /** Accepts dashboard_data.json text or the .js variant ("window.WINDANAL_DATA = {...};"). Throws on bad JSON. */
  WA.parseDataText = function (text) {
    var t = String(text).replace(/^﻿/, '').trim();
    var m = /^window\s*\.\s*WINDANAL_DATA\s*=\s*/.exec(t);
    if (m) { t = t.slice(m[0].length).replace(/;\s*$/, ''); }
    return JSON.parse(t);
  };
  /** Validates and installs data; resets filters; emits 'data'. Returns {ok, error?}. */
  WA.load = function (obj) {
    var v = WA.validate(obj);
    if (!v.ok) return v;
    WA.data = obj;
    T.setOffsets(obj.timezone.offsets, obj.timezone.id);
    WA.events.init(obj.events, obj.findings);
    WA.findingsById = {};
    obj.findings.forEach(function (f) { WA.findingsById[f.id] = f; });
    WA.state.timeRange = null; WA.state.categories = []; WA.state.severities = []; WA.state.explorerFilter = null;
    WA.emit('data', obj);
    return { ok: true };
  };
  /** Window helpers (ms). */
  WA.windowMs = function () {
    var w = WA.data && WA.data.window;
    return w ? { start: T.parse(w.start_utc), end: T.parse(w.end_utc), baselineEnd: T.parse(w.baseline_end_utc) } : null;
  };

  // ------------------------------------------------------------------ events accessor (columnar, lazy)
  var E = WA.events = { _d: null, _n: 0, _keyIdx: null, _blob: null, _sev: null, _findings: null };
  var DICT_COLS = { channel: 1, provider: 1, category: 1, subcategory: 1 };
  E.init = function (events, findings) {
    E._d = events; E._n = events.included | 0; E._keyIdx = null; E._blob = null; E._sev = null; E._findings = findings || [];
  };
  E.count = function () { return E._n; };
  E.total = function () { return E._d ? E._d.total : 0; };
  /** Decoded value of one column for row i (dictionary columns -> string). */
  E.value = function (col, i) {
    var v = E._d.rows[col][i];
    if (DICT_COLS[col] && v !== null && v !== undefined) return E._d.dicts[col][v];
    return v;
  };
  E.key = function (i) { return E.value('channel', i) + '#' + E._d.rows.record_id[i]; };
  /** Full decoded row as an object (all columns + key + levelName). */
  E.get = function (i) {
    if (!E._d || i < 0 || i >= E._n) return null;
    var o = { i: i }, cols = E._d.columns;
    for (var c = 0; c < cols.length; c++) o[cols[c]] = E.value(cols[c], i);
    o.key = E.key(i);
    o.levelName = WA.LEVEL_NAMES[o.level] || String(o.level);
    return o;
  };
  /** Row index for key "<channel>#<record_id>", or -1. */
  E.indexOfKey = function (key) {
    if (!E._keyIdx) {
      var m = new Map(), n = E._n;
      for (var i = 0; i < n; i++) m.set(E.key(i), i);
      E._keyIdx = m;
    }
    var r = E._keyIdx.get(key);
    return r === undefined ? -1 : r;
  };
  /** Highest severity of the findings linked to row i, or null. */
  E.severityOf = function (i) {
    if (!E._sev) {
      var by = Object.create(null), n = E._n, s = new Array(n), f = E._d.rows.findings;
      E._findings.forEach(function (x) { by[x.id] = WA.SEVERITY_RANK[x.severity]; });
      for (var j = 0; j < n; j++) {
        var best = -1, l = f[j];
        if (l) for (var k = 0; k < l.length; k++) if (by[l[k]] !== undefined && by[l[k]] > best) best = by[l[k]];
        s[j] = best;
      }
      E._sev = s;
    }
    var r = E._sev[i];
    return r < 0 ? null : WA.SEVERITIES[3 - r];
  };
  function blob(i) {
    if (!E._blob) E._blob = new Array(E._n);
    var b = E._blob[i];
    if (b === undefined) {
      var r = E._d.rows;
      b = E._blob[i] = [r.summary[i], r.user[i], r.image[i], r.src[i], r.dst[i], r.detail[i], E.value('provider', i), E.value('channel', i), r.event_id[i]]
        .filter(function (x) { return x !== null && x !== undefined; }).join('\u0001').toLowerCase();
    }
    return b;
  }
  /** True when the lower-cased search text occurs in row i's text blob (same blob E.filter uses for `text`). */
  E.matchText = function (i, lowerText) { return !lowerText || blob(i).indexOf(lowerText) >= 0; };
  /**
   * Indices of rows passing the global state filters (timeRange, categories, severities) and, optionally, an
   * explorer-style filter {keys?, text?, channel?, category?}. Pure; result is in row order (time ascending).
   */
  E.filter = function (state, ex) {
    var n = E._n, out = [], r = E._d.rows, st = state || {};
    var tr = st.timeRange, cats = st.categories && st.categories.length ? st.categories : null;
    var sevs = st.severities && st.severities.length ? st.severities : null;
    var keySet = null;
    if (ex && ex.keys && ex.keys.length) {
      keySet = new Set();
      ex.keys.forEach(function (k) { var ix = E.indexOfKey(k); if (ix >= 0) keySet.add(ix); });
    }
    var text = ex && ex.text ? String(ex.text).toLowerCase() : null;
    var catIdx = null;
    if (cats) { catIdx = Object.create(null); cats.forEach(function (c) { catIdx[c] = 1; }); }
    for (var i = 0; i < n; i++) {
      if (tr && (r.t[i] < tr[0] || r.t[i] >= tr[1])) continue;
      if (keySet && !keySet.has(i)) continue;
      if (catIdx && !catIdx[E.value('category', i)]) continue;
      if (ex && ex.category && E.value('category', i) !== ex.category) continue;
      if (ex && ex.channel && E.value('channel', i) !== ex.channel) continue;
      if (sevs) {
        var sv = E.severityOf(i);
        if (!(sv ? sevs.indexOf(sv) >= 0 : sevs.indexOf('info') >= 0)) continue;
      }
      if (text && blob(i).indexOf(text) < 0) continue;
      out.push(i);
    }
    return out;
  };

  /** Pure finding filter: severity, category, and overlap with timeRange. */
  WA.filterFindings = function (list, state) {
    var sevs = state.severities && state.severities.length ? state.severities : null;
    var cats = state.categories && state.categories.length ? state.categories : null;
    var tr = state.timeRange;
    return list.filter(function (f) {
      if (sevs && sevs.indexOf(f.severity) < 0) return false;
      if (cats && cats.indexOf(f.category) < 0) return false;
      if (tr) {
        var a = T.parse(f.t_start), b = T.parse(f.t_end);
        if (a === null) a = b; if (b === null) b = a;
        if (a !== null && (b < tr[0] || a >= tr[1])) return false;
      }
      return true;
    });
  };

  // ------------------------------------------------------------------ DOM helpers [DOM]
  /** h('div', {class:'x', text:'hello', onclick: fn, dataset:{a:1}, 'aria-label':'..'}, child, child...) */
  WA.h = function (tag, props) {
    var el = document.createElement(tag), k, v;
    props = props || {};
    for (k in props) {
      if (!Object.prototype.hasOwnProperty.call(props, k)) continue;
      v = props[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class' || k === 'className') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'innerHTML' || k === 'outerHTML') throw new Error('innerHTML is forbidden');
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (var i = 2; i < arguments.length; i++) append(el, arguments[i]);
    return el;
  };
  function append(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { append(el, x); }); return; }
    el.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
  }
  WA.clear = function (el) { el.textContent = ''; return el; };
  /** Severity chip: glyph + word (never color alone). */
  WA.sevChip = function (sev) {
    return WA.h('span', { class: 'chip sev-' + sev, title: 'Severity: ' + sev }, WA.SEVERITY_GLYPH[sev] || '', ' ', WA.SEVERITY_WORDS[sev] || sev);
  };
  /** Status chip for coverage/capability statuses. */
  WA.statusChip = function (status) {
    var g = { ok: '✓', collected: '✓', partial: '◐', missing: '✕', denied: '✕', disabled: '⊘', empty: '○', error: '✕', skipped: '–' };
    return WA.h('span', { class: 'chip st-' + status }, (g[status] || '') + ' ' + status);
  };
  /** ATT&CK link element, or a plain span if the id is not a valid technique id. */
  WA.attackLink = function (id) {
    var url = WA.attackUrl(id);
    if (!url) return WA.h('span', { text: String(id) });
    return WA.h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', text: id });
  };

  // ------------------------------------------------------------------ view registry + hash routing
  WA.views = [];
  WA.currentView = null;
  WA.registerView = function (def) {
    if (!def || !def.id || !def.title || typeof def.render !== 'function') throw new Error('registerView needs {id, title, render}');
    WA.views = WA.views.filter(function (v) { return v.id !== def.id; });
    WA.views.push(def);
    WA.emit('views');
  };
  WA.getView = function (id) { for (var i = 0; i < WA.views.length; i++) if (WA.views[i].id === id) return WA.views[i]; return null; };
  /** [DOM] Dispose current view and render `id` into #view. Views with `filters: false` hide the global filter bar. */
  WA.mountView = function (id) {
    var def = WA.getView(id) || WA.getView(WA.defaultView());
    var host = document.getElementById('view');
    if (!host || !def) return;
    if (WA.currentView && typeof WA.currentView.dispose === 'function') { try { WA.currentView.dispose(); } catch (e) { WA.reportError(e); } }
    WA.emit('view:dispose');   // charts.js disposes all charts here
    WA.currentView = def;
    WA.clear(host);
    host.scrollTop = 0;
    var bar = document.getElementById('filterbar');
    if (bar) bar.hidden = def.filters === false || !WA.data;
    if (!WA.data) { WA.emit('route', def.id); return; }
    host.appendChild(WA.h('h2', { class: 'view-title', text: def.title }));
    if (def.intro) host.appendChild(WA.h('p', { class: 'view-intro', text: def.intro }));
    var body = WA.h('div', { class: 'view-body' });
    host.appendChild(body);
    try { def.render(body, WA.data); } catch (e) { WA.reportError(e); body.appendChild(WA.h('div', { class: 'errbox', text: 'This view failed to render: ' + e.message })); }
    WA.emit('route', def.id);
    WA.emit('route:param', WA.currentParam());
  };
  /** The start page: the plain summary when the data has one (schema 2), else the older overview. */
  WA.defaultView = function () { return WA.data && WA.data.summary && WA.getView('summary') ? 'summary' : 'overview'; };
  WA.currentId = function () { var p = WA.parseHash(global.location && global.location.hash); return WA.getView(p.view) ? p.view : WA.defaultView(); };
  /** Pure: '#findings/F0003' -> {view: 'findings', param: 'F0003'}; '#timeline' -> {view: 'timeline', param: null}. */
  WA.parseHash = function (hash) {
    var h = String(hash || '').replace(/^#/, ''), i = h.indexOf('/');
    var param = i >= 0 ? h.slice(i + 1) : null;
    if (param !== null) { try { param = decodeURIComponent(param); } catch (e) { /* keep raw */ } }
    return { view: i >= 0 ? h.slice(0, i) : h, param: param || null };
  };
  /** Param part of the current hash (e.g. the finding id the drawer shows), or null. */
  WA.currentParam = function () { return WA.parseHash(global.location && global.location.hash).param; };
  WA.navigate = function (id, param) {
    if (!global.location) return;
    var h = '#' + id + (param ? '/' + encodeURIComponent(param) : '');
    if (global.location.hash === h) WA.mountView(id); else global.location.hash = h;
  };
  /** Change only the param of the current view's hash. replace: no new history entry. Returns false if unchanged. */
  WA.setParam = function (param, replace) {
    if (!global.location) return false;
    var v = WA.currentView ? WA.currentView.id : WA.currentId(), h = '#' + v + (param ? '/' + encodeURIComponent(param) : '');
    if (global.location.hash === h || (!param && global.location.hash === '' && v === WA.defaultView())) return false;
    if (replace && global.history && global.history.replaceState) global.history.replaceState(null, '', h);
    else global.location.hash = h;
    return true;
  };
  WA.startRouter = function () {
    global.addEventListener('hashchange', function () {
      var id = WA.currentId();
      // same view, only the param changed (drawer opened/closed): keep the view, tell listeners
      if (WA.currentView && WA.currentView.id === id && WA.data) WA.emit('route:param', WA.currentParam());
      else WA.mountView(id);
    });
    WA.on('state', function (st, patch) {
      var v = WA.currentView;
      if (!v || !WA.data) return;
      if (typeof v.onState === 'function') { try { v.onState(st, patch); } catch (e) { WA.reportError(e); } }
    });
    WA.mountView(WA.currentId());
  };
})(typeof window !== 'undefined' ? window : this);
