/* Slide-in investigation drawer (findings and events).
 *   WA.drawer.openFinding(findingOrId, opts)   WA.drawer.openEvent(rowIndex, back)   WA.drawer.close(opts)
 * Requires #drawer and #drawer-scrim in index.html. All content is built with WA.h (textContent); chart tooltips go
 * through WA.charts.tip. "Show in Event explorer" sets WA.state.explorerFilter = {keys:[...]} and navigates to #explorer.
 *
 * The open finding is mirrored in the URL (#<view>/F0003): opening pushes a history entry (state.waDrawer = depth),
 * closing goes back over those entries, and Back/Forward or a pasted link open/close the drawer through 'route:param'.
 * Finding tabs: Summary (plain explanation: what happened, presence, why it can matter, often harmless because, what to
 * check; then collapsed technical details: triage, what fired, decoded payloads, score, occurrences, rule card, ATT&CK,
 * actions), Evidence (raw fields per event), Context (exported events around the finding), Process tree, Related.
 */
(function (global) {
  'use strict';
  var WA = global.WA, I = WA.inv, D = WA.drawer = { isOpen: false, current: null }, lastFocus = null, charts = [];
  var MIN = 60000, STATE_COLOR = { active: '--st-good', locked: '--st-warning', sleep: '--series-7', off: '--axis', unknown: '--surface-2' };
  var PART_LABEL = { base: 'severity', rarity: 'rarity', detection_window: 'detection window', off_hours: 'off hours',
    indicators: 'extra indicators', extra: 'rule-specific', cap: 'capped' };
  var PART_VAR = { base: '--series-1', rarity: '--series-7', detection_window: '--series-3', off_hours: '--series-5', indicators: '--series-2', extra: '--series-4', cap: '--axis' };

  function els() { return { box: document.getElementById('drawer'), scrim: document.getElementById('drawer-scrim') }; }
  function disposeCharts() { charts.forEach(function (c) { try { c.dispose(); } catch (e) { /* gone */ } }); charts = []; }

  function show(title, titleExtra, body, back, wide) {
    var e = els();
    disposeCharts();
    WA.clear(e.box);
    var closeBtn = WA.h('button', { class: 'btn small', type: 'button', 'aria-label': 'Close details', text: 'Close ✕', onclick: function () { D.close(); } });
    var head = WA.h('div', { class: 'drawer-head' },
      back ? WA.h('button', { class: 'btn small', type: 'button', text: '← Back', onclick: back }) : null,
      WA.h('h2', { text: title, id: 'drawer-title' }), titleExtra, closeBtn);
    e.box.appendChild(head);
    e.box.appendChild(WA.h('div', { class: 'drawer-body' }, body));
    e.box.classList.toggle('wide', !!wide);
    e.box.setAttribute('role', 'dialog');
    e.box.setAttribute('aria-modal', 'true');
    e.box.setAttribute('aria-labelledby', 'drawer-title');
    e.box.setAttribute('aria-hidden', 'false');
    e.scrim.hidden = false;
    if (!D.isOpen) lastFocus = document.activeElement;
    D.isOpen = true;
    // next frame so the slide-in transition runs
    requestAnimationFrame(function () { e.box.classList.add('open'); closeBtn.focus(); });
    e.box.querySelector('.drawer-body').scrollTop = 0;
  }

  function hideBox() {
    var e = els();
    if (!e.box) return;
    disposeCharts();
    e.box.classList.remove('open');
    e.box.setAttribute('aria-hidden', 'true');
    e.scrim.hidden = true;
    D.isOpen = false; D.current = null;
    if (lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (x) { /* ignore */ } }
  }
  /** History entries the drawer pushed on top of the page entry (0 for a pasted link or a page load). */
  function depth() { var s = global.history && global.history.state; return s && typeof s.waDrawer === 'number' ? s.waDrawer : 0; }
  /** Put the finding in the URL as a new history entry (Back returns to the previous finding or the bare view). */
  function pushFinding(id) {
    if (WA.currentParam() === id) return;
    var v = WA.currentView ? WA.currentView.id : WA.currentId();
    if (global.history && global.history.pushState) global.history.pushState({ waDrawer: depth() + 1 }, '', '#' + v + '/' + encodeURIComponent(id));
    else WA.setParam(id);
  }
  /** opts.navigating: leave the history alone (a navigation follows). Otherwise remove the drawer's history entries,
   *  so closing never leaves Back steps that change nothing on screen. */
  D.close = function (opts) {
    var had = D.current;
    hideBox();
    if (!had || (opts && opts.navigating)) return;
    var n = depth();
    if (n > 0) { closing = true; global.history.go(-n); }
    else if (WA.currentParam()) WA.setParam(null, true);
  };
  var closing = false;
  // after history.go(-n) the landing entry may itself name a finding (a pasted link): strip it instead of reopening
  global.addEventListener('popstate', function () {
    if (!closing) return;
    closing = false;
    if (WA.currentParam()) WA.setParam(null, true);
  });

  // ---------------------------------------------------------------- small builders
  function dl(pairs) {
    var d = WA.h('dl', { class: 'dl' });
    pairs.forEach(function (p) {
      if (p[1] === null || p[1] === undefined || p[1] === '') return;
      d.appendChild(WA.h('dt', { text: p[0] }));
      d.appendChild(WA.h('dd', null, typeof p[1] === 'object' ? p[1] : String(p[1])));
    });
    return d;
  }
  /** Text with indicator matches wrapped in <mark> (title = indicator names). */
  function hl(text, inds, cls) {
    var el = WA.h('span', { class: cls || null });
    I.highlight(text, inds).forEach(function (s) {
      el.appendChild(s.mark ? WA.h('mark', { title: 'Matched: ' + s.name, text: s.text }) : document.createTextNode(s.text));
    });
    return el;
  }
  function copyBtn(label, getText) {
    var b = WA.h('button', { class: 'btn small', type: 'button', text: label });
    b.addEventListener('click', function () {
      I.copyText(getText()).then(function (ok) {
        b.textContent = ok ? 'Copied ✓' : 'Copy failed';
        setTimeout(function () { b.textContent = label; }, 1400);
      });
    });
    return b;
  }
  function sec(title) { return WA.h('h4', { text: title }); }
  function cssv(name) { return 'var(' + name + ')'; }
  function details(key) { var d = WA.data && WA.data.event_details; return d && Object.prototype.hasOwnProperty.call(d, key) ? d[key] : null; }
  function fTimes(f) {
    var a = WA.time.parse(f.t_start), b = WA.time.parse(f.t_end);
    if (a === null) a = b; if (b === null) b = a;
    return [a, b];
  }
  function span(f) {
    var ab = fTimes(f);
    if (ab[0] === null) return '';
    return ab[0] === ab[1] ? WA.time.fmt(ab[0], 'dts') : WA.time.fmt(ab[0], 'dts') + '  →  ' + WA.time.fmt(ab[1], 'dts') + ' (' + WA.fmt.duration((ab[1] - ab[0]) / 1000) + ')';
  }
  function evRows(f) {
    var out = [];
    (f.evidence || []).forEach(function (e) { if (e.type === 'event') { var ix = WA.events.indexOfKey(e.key); if (ix >= 0) out.push(ix); } });
    return out;
  }
  /** Users and programs seen in a finding's evidence (for "related" and the context filters). */
  var entCache = null, entFor = null;
  function entitiesOf(f) {
    if (entFor !== WA.data) { entCache = Object.create(null); entFor = WA.data; }
    if (entCache[f.id]) return entCache[f.id];
    var s = {};
    evRows(f).forEach(function (i) {
      var u = WA.events.value('user', i), im = WA.events.value('image', i);
      if (u && !/^(nt authority\\|system$)/i.test(u)) s[u] = 1;
      if (im) s[im] = 1;
    });
    return (entCache[f.id] = Object.keys(s));
  }
  /** Long texts the finding is about: entity plus command lines / scripts / task XML / image paths of its evidence. */
  function payloadTexts(f) {
    var out = [], seen = {};
    function add(t) { if (t && typeof t === 'string' && !seen[t]) { seen[t] = 1; out.push(t); } }
    add(f.entity);
    (f.evidence || []).forEach(function (e) {
      var d = e.type === 'event' ? details(e.key) : null;
      if (d) { add(d.fields.cmdline); add(d.fields.script_text); add(d.data.CommandLine); add(d.data.ScriptBlockText); add(d.data.TaskContent); add(d.data.ImagePath); }
    });
    return out;
  }
  function decodedOf(texts) {
    var out = [], seen = {};
    texts.forEach(function (t) {
      I.findEncoded(t).forEach(function (x) { var k = x.kind + '|' + x.source; if (!seen[k]) { seen[k] = 1; out.push(x); } });
    });
    // a truncated copy (e.g. the 160-char entity) decodes to a prefix of the full command line's payload: keep the full one
    return out.filter(function (x) {
      return !out.some(function (y) { return y !== x && x.decoded && y.decoded && y.decoded.length > x.decoded.length && y.decoded.indexOf(x.decoded) === 0; });
    });
  }
  function decodedBlock(x, inds) {
    return WA.h('div', { class: 'decoded' + (x.depth ? ' nested' : '') },
      WA.h('div', { class: 'vt-count' }, x.kind + (x.depth ? ' (inside a decoded payload)' : '') + ': ',
        WA.h('code', { text: x.source.length > 90 ? x.source.slice(0, 87) + '…' : x.source })),
      x.decoded !== null ? WA.h('pre', { class: 'snippet' }, hl(x.decoded, inds)) : WA.h('div', { class: 'note-warn', text: x.note }),
      x.decoded !== null ? copyBtn('Copy decoded', function () { return x.decoded; }) : null);
  }

  // ---------------------------------------------------------------- triage control
  function triageBox(f) {
    var box = WA.h('div', { class: 'triage-box' }), cur = WA.triage.get(f);
    var seg = WA.h('div', { class: 'seg-toggle triage-seg', role: 'group', 'aria-label': 'Triage status' });
    WA.triage.STATUSES.forEach(function (s) {
      var b = WA.h('button', { type: 'button', 'aria-pressed': String(cur.status === s.id), class: 'tri-' + s.id, title: s.label + ' (key ' + s.key + ' in the Findings view)' },
        s.glyph + ' ' + s.label);
      b.addEventListener('click', function () {
        WA.triage.set(f, { status: s.id });
        Array.prototype.forEach.call(seg.children, function (x) { x.setAttribute('aria-pressed', String(x === b)); });
        var chip = document.querySelector('#drawer .tri-chip');
        if (chip) { chip.className = 'chip tri-chip tri-' + s.id; chip.textContent = s.glyph + ' ' + s.label; }
      });
      seg.appendChild(b);
    });
    var note = WA.h('textarea', { class: 'triage-note', rows: '2', placeholder: 'Notes (kept in this browser only)…', 'aria-label': 'Triage note', maxlength: String(WA.triage.NOTE_MAX) });
    note.value = cur.note || '';
    var t = 0, saved = WA.h('span', { class: 'vt-count', 'aria-live': 'polite' });
    note.addEventListener('input', function () {
      clearTimeout(t);
      t = setTimeout(function () { WA.triage.set(f, { note: note.value }); saved.textContent = 'Saved'; setTimeout(function () { saved.textContent = ''; }, 1200); }, 400);
    });
    box.appendChild(WA.h('div', { class: 'triage-row' }, WA.h('span', { class: 'rule-h', text: 'Triage' }), seg, saved));
    box.appendChild(note);
    return box;
  }

  // ---------------------------------------------------------------- summary tab
  function scoreBar(f) {
    var parts = f.score_parts;
    if (!parts) return WA.h('div', { class: 'vt-count', text: 'Score ' + Math.round(f.score) + ' / 100 (this data file has no breakdown).' });
    var bar = WA.h('div', { class: 'score-bar', role: 'img', 'aria-label': 'Score breakdown' }), legend = WA.h('div', { class: 'legend' });
    Object.keys(PART_LABEL).forEach(function (k) {
      var v = parts[k];
      if (!v) return;
      if (v > 0) bar.appendChild(WA.h('div', { class: 'score-part', title: PART_LABEL[k] + ' +' + v, style: { width: Math.min(100, v) + '%', background: cssv(PART_VAR[k]) } }));
      legend.appendChild(WA.h('span', null, WA.h('span', { class: 'cat-dot', style: { background: cssv(PART_VAR[k]) }, 'aria-hidden': 'true' }),
        PART_LABEL[k] + ' ' + (v > 0 ? '+' : '') + (Math.round(v * 10) / 10)));
    });
    return WA.h('div', null, WA.h('div', { class: 'score-line' }, WA.h('b', { text: String(Math.round(f.score)) }), ' / 100'), bar, legend);
  }

  function presence(f) {
    var t = fTimes(f)[0], act = WA.data.activity;
    if (t === null || !act) return null;
    var p = I.presenceAt(t, act), date = WA.time.fmt(t, 'date'), d0 = WA.time.localDayStart(date);
    var next = new Date(date + 'T00:00:00Z'); next.setUTCDate(next.getUTCDate() + 1);
    var d1 = WA.time.localDayStart(next.toISOString().slice(0, 10)), len = d1 - d0;
    var strip = WA.h('div', { class: 'pres-strip', role: 'img', 'aria-label': 'User state on ' + date });
    var day = (act.daily || []).filter(function (x) { return x.date === date; })[0];
    (day ? day.segments : []).forEach(function (s) {
      var a = Math.max(d0, WA.time.parse(s.start_utc)), b = Math.min(d1, WA.time.parse(s.end_utc));
      if (!(b > a)) return;
      strip.appendChild(WA.h('div', { class: 'pres-seg', title: s.state + ' ' + WA.time.fmt(a, 'time') + '–' + WA.time.fmt(b, 'time'),
        style: { left: ((a - d0) / len * 100) + '%', width: ((b - a) / len * 100) + '%', background: cssv(STATE_COLOR[s.state] || '--surface-2') } }));
    });
    I.usualHours(act).forEach(function (h) {
      strip.appendChild(WA.h('div', { class: 'pres-hours', style: { left: (h / 24 * 100) + '%', width: (100 / 24) + '%' } }));
    });
    strip.appendChild(WA.h('div', { class: 'pres-mark', style: { left: ((t - d0) / len * 100) + '%' }, title: 'Finding at ' + WA.time.fmt(t, 'dts') }));
    var axis = WA.h('div', { class: 'pres-axis' });
    [0, 6, 12, 18, 24].forEach(function (h) { axis.appendChild(WA.h('span', { style: { left: (h / 24 * 100) + '%' }, text: (h < 10 ? '0' : '') + h + ':00' })); });
    var STATE_TEXT = { active: 'in use', locked: 'locked', sleep: 'asleep', off: 'switched off', unknown: 'on, but with no sign of anyone using it' };
    var usualTxt = WA.fmt.hourRangeText(I.usualHours(act));
    var msg = 'At ' + WA.time.fmt(t, 'time') + ' the PC was ' + (p.state ? STATE_TEXT[p.state] || p.state : 'in an unknown state (no data)') +
      (p.hourClass === 'rare' ? '. That is an unusual time for this PC' : p.hourClass === 'occasional' ? '. The PC is sometimes used at this time' :
        p.hourClass === 'usual' ? '. This is a usual time for this PC' : '') +
      (usualTxt ? ' (usually in use ' + usualTxt + ').' : '.');
    var leg = WA.h('div', { class: 'legend' });
    ['active', 'locked', 'sleep', 'off', 'unknown'].forEach(function (s) {
      leg.appendChild(WA.h('span', null, WA.h('span', { class: 'cat-dot pres-key', style: { background: cssv(STATE_COLOR[s]) }, 'aria-hidden': 'true' }), STATE_TEXT[s]));
    });
    leg.appendChild(WA.h('span', null, WA.h('span', { class: 'pres-hours-key', 'aria-hidden': 'true' }), 'usual hours'));
    return WA.h('div', null, WA.h('p', { class: p.unusualHour ? 'note-warn' : null, text: msg }), WA.h('div', { class: 'pres-wrap' }, strip, axis), leg,
      WA.h('div', { class: 'vt-count', text: 'Day ' + date + ' (local time).' }));
  }

  function occurrences(f, host) {
    var w = WA.windowMs(), times = evRows(f).map(function (i) { return WA.events.value('t', i); });
    if (!f.occurrences && times.length < 2) return;
    var s = I.occurrenceSeries(f, times, w.start, w.end - 1);
    if (!s.days.length) return;
    var be = WA.time.fmt(w.baselineEnd, 'date'), el = WA.h('div', { class: 'chart', style: { height: '150px' }, role: 'img', 'aria-label': 'Occurrences per day' });
    var total = s.days.reduce(function (a, d) { return a + d.n; }, 0);
    host.appendChild(sec(s.source === 'all' ? 'Events per day behind this finding (' + WA.fmt.num(total) + ')' : 'Evidence events per day (sample of ' + times.length + ')'));
    host.appendChild(el);
    charts.push(WA.charts.mount(el, function (t) {
      var b = WA.charts.base(t), ax = WA.charts.axisStyle(t), cats = s.days.map(function (d) { return d.date; });
      var di = -1;
      for (var k = 0; k < cats.length; k++) if (cats[k] >= be) { di = k; break; }
      return Object.assign(b, {
        grid: { left: 36, right: 10, top: 10, bottom: 22 },
        xAxis: { type: 'category', data: cats, axisLine: ax.axisLine, axisTick: ax.axisTick, axisLabel: { color: t.ink2, formatter: function (v) { return v.slice(5); }, hideOverlap: true } },
        yAxis: { type: 'value', minInterval: 1, axisLabel: ax.axisLabel, splitLine: ax.splitLine },
        tooltip: Object.assign(b.tooltip, { trigger: 'item', formatter: function (p) {
          return WA.charts.tip(p.name, [{ label: s.source === 'all' ? 'events' : 'evidence events', value: WA.fmt.num(p.value) }], p.name >= be ? 'detection window' : 'baseline');
        } }),
        series: [{ type: 'bar', data: s.days.map(function (d) { return d.n; }), itemStyle: { color: t.accent }, barMaxWidth: 18,
          markArea: di >= 0 ? { silent: true, itemStyle: { color: t.band }, data: [[{ xAxis: di }, { xAxis: cats.length - 1 }]] } : undefined }]
      });
    }));
  }

  function ruleCard(f) {
    var r = WA.data.rules && WA.data.rules[f.rule];
    if (!r) return WA.h('p', { class: 'vt-count', text: 'No reference text for rule "' + f.rule + '" in this data file.' });
    var caps = {};
    ((WA.data.capabilities && WA.data.capabilities.items) || []).forEach(function (c) { caps[c.key] = c; });
    var needs = WA.h('div', { class: 'chips-row' });
    r.needs.forEach(function (k) {
      var c = caps[k];
      needs.appendChild(WA.h('span', { class: 'need', title: c ? c.detail + ' – ' + c.impact : 'This collection does not report this capability' },
        c ? WA.statusChip(c.status) : WA.h('span', { class: 'chip st-info', text: '? not reported' }), ' ', c ? c.label : k));
    });
    function list(items) { var u = WA.h('ul', { class: 'rule-list' }); items.forEach(function (x) { u.appendChild(WA.h('li', { text: x })); }); return u; }
    return WA.h('div', { class: 'rule-card' },
      WA.h('div', { class: 'rule-title' }, WA.h('b', { text: r.title }), ' ', WA.h('code', { text: f.rule })),
      WA.h('p', { text: r.summary }),
      r.next_steps.length ? WA.h('div', null, WA.h('div', { class: 'rule-h', text: 'Next steps' }), list(r.next_steps)) : null,
      r.false_positives.length ? WA.h('div', null, WA.h('div', { class: 'rule-h', text: 'Common benign causes' }), list(r.false_positives)) : null,
      r.needs.length ? WA.h('div', null, WA.h('div', { class: 'rule-h', text: 'Depends on (status in this collection)' }), needs) : null);
  }

  function attackBlock(f) {
    if (!f.attack || !f.attack.length) return WA.h('p', { class: 'vt-count', text: 'No ATT&CK technique mapped.' });
    var ul = WA.h('ul', { class: 'attack-list' });
    f.attack.forEach(function (id) {
      var x = WA.attack ? WA.attack.info(id) : { name: null, tactics: [] };
      var li = WA.h('li', null, WA.attackLink(id), ' ', WA.h('span', { text: x.fullName || x.name || '' }));
      x.tactics.forEach(function (t) { li.appendChild(WA.h('span', { class: 'chip tac-chip', text: t.name })); });
      if (x.revokedBy) li.appendChild(WA.h('div', { class: 'vt-count', text: 'Revoked in ATT&CK v' + WA.attack.version + '; now ' + x.revokedBy + ' ' + (WA.attack.info(x.revokedBy).name || '') + '.' }));
      ul.appendChild(li);
    });
    return ul;
  }

  function markdownOf(f) {
    var tr = WA.triage.get(f);
    return I.findingMarkdown(f, {
      status: tr.status !== 'new' || tr.note ? WA.triage.label(tr.status) : null, note: tr.note, rule: WA.data.rules ? WA.data.rules[f.rule] : null,
      decoded: decodedOf(payloadTexts(f)),
      evidence: evRows(f).map(function (i) { return { t: WA.events.value('t', i), key: WA.events.key(i), summary: WA.events.value('summary', i) }; })
    });
  }
  function actions(f) {
    var keys = (f.evidence || []).filter(function (e) { return e.type === 'event' && WA.events.indexOfKey(e.key) >= 0; }).map(function (e) { return e.key; });
    var ab = fTimes(f), snippet = WA.h('pre', { class: 'snippet', hidden: true });
    var toggle = WA.h('button', { class: 'btn', type: 'button', text: 'Allowlist snippet…', 'aria-expanded': 'false' });
    toggle.addEventListener('click', function () {
      snippet.hidden = !snippet.hidden; toggle.setAttribute('aria-expanded', String(!snippet.hidden));
      if (!snippet.hidden) snippet.textContent = I.allowlistSnippet(f);
    });
    var row = WA.h('div', { class: 'toolbar' },
      keys.length ? WA.h('button', { class: 'btn primary', type: 'button', text: 'Show evidence in Event explorer', onclick: function () {
        WA.setState({ explorerFilter: { keys: keys } }); D.close({ navigating: true }); WA.navigate('explorer');
      } }) : null,
      ab[0] !== null ? WA.h('button', { class: 'btn', type: 'button', text: 'Open in Timeline (±30 min)', onclick: function () {
        WA.setState({ timeRange: [ab[0] - 30 * MIN, ab[1] + 30 * MIN] }); D.close({ navigating: true }); WA.navigate('timeline');
      } }) : null,
      toggle, copyBtn('Copy allowlist YAML', function () { return I.allowlistSnippet(f); }), copyBtn('Copy as Markdown', function () { return markdownOf(f); }));
    return WA.h('div', null, row, snippet);
  }

  /** For each text indicator: the first exported field that contains its match, as an excerpt around the hit. */
  function matchSites(f) {
    var out = [], inds = (f.indicators || []).filter(function (i) { return i.match; });
    if (!inds.length) return out;
    var sources = [['entity', null, f.entity]];
    (f.evidence || []).forEach(function (e) {
      var d = e.type === 'event' ? details(e.key) : null;
      if (!d) return;
      Object.keys(d.data).forEach(function (k) { sources.push([k, e.key, d.data[k]]); });
      Object.keys(d.fields).forEach(function (k) { sources.push([k, e.key, d.fields[k]]); });
      if (d.message) sources.push(['message', e.key, d.message]);
    });
    inds.forEach(function (ind) {
      var needle = String(ind.match).toLowerCase(), hit = null;
      sources.some(function (s) {
        var t = s[2] ? String(s[2]) : '', k = t.toLowerCase().indexOf(needle);
        if (k < 0) return false;
        var a = Math.max(0, k - 90), b = Math.min(t.length, k + needle.length + 90);
        hit = { ind: ind, field: s[0], key: s[1], text: (a > 0 ? '…' : '') + t.slice(a, b) + (b < t.length ? '…' : '') };
        return true;
      });
      out.push(hit || { ind: ind, field: null, key: null, text: null });
    });
    return out.slice(0, 8);
  }
  function matchBlock(f) {
    var sites = matchSites(f);
    if (!sites.length) return null;
    var box = WA.h('div', { class: 'match-sites' });
    sites.forEach(function (s) {
      box.appendChild(WA.h('div', { class: 'match-site' },
        WA.h('div', { class: 'vt-count' }, WA.h('b', { text: s.ind.name }), s.field ? ' — found in ' + (s.key ? s.key + ' · ' : '') + s.field : ' — not found in the exported fields'),
        s.text ? WA.h('div', { class: 'snippet' }, hl(s.text.replace(/\s+/g, ' '), [s.ind])) : null));
    });
    return box;
  }

  /** What happened, why it can matter, why it is often harmless, what to check (rules[rule].plain). */
  function plainBlock(f) {
    var r = WA.data.rules && WA.data.rules[f.rule], p = r && r.plain, inds = f.indicators || [];
    var box = WA.h('div', { class: 'plain-block' });
    box.appendChild(sec('What happened'));
    box.appendChild(WA.h('p', null, hl(f.why, inds)));
    var pres = presence(f);
    if (pres) { box.appendChild(sec('Was the PC in use?')); box.appendChild(pres); }
    if (p) {
      if (p.why) { box.appendChild(sec('Why it can matter')); box.appendChild(WA.h('p', { text: p.why })); }
      if (p.fine) { box.appendChild(sec('Often harmless because')); box.appendChild(WA.h('p', { text: p.fine })); }
      if (p.check && p.check.length) {
        var ul = WA.h('ul');
        p.check.forEach(function (c) { ul.appendChild(WA.h('li', { text: c })); });
        box.appendChild(sec('What to check'));
        box.appendChild(ul);
      }
    }
    return box;
  }

  function summaryTab(f, host) {
    var inds = f.indicators || [];
    host.appendChild(plainBlock(f));
    var tech = WA.h('details', { class: 'tech-details' }, WA.h('summary', { text: 'Technical details (matches, decoded commands, score, rule reference, ATT&CK, triage, actions)' }));
    host.appendChild(tech);
    host = tech;
    host.appendChild(triageBox(f));
    host.appendChild(sec('What fired'));
    var what = WA.h('div', { class: 'what' });
    if (f.entity) what.appendChild(WA.h('div', { class: 'what-entity' }, hl(f.entity, inds, 'mono'), copyBtn('Copy', function () { return f.entity; })));
    if (inds.length) {
      var chips = WA.h('div', { class: 'chips-row' });
      inds.forEach(function (i) {
        chips.appendChild(WA.h('span', { class: 'ind-chip', title: i.match ? 'Matched text: ' + i.match : 'No text match' },
          WA.h('b', { text: i.name }), i.match ? WA.h('code', { text: i.match.length > 60 ? i.match.slice(0, 57) + '…' : i.match }) : null));
      });
      what.appendChild(chips);
    }
    host.appendChild(what);
    var sites = matchBlock(f);
    if (sites) { host.appendChild(sec('Where it matched')); host.appendChild(sites); }
    var dec = decodedOf(payloadTexts(f));
    if (dec.length) {
      host.appendChild(sec('Decoded payloads (' + dec.length + ')'));
      dec.slice(0, 10).forEach(function (x) { host.appendChild(decodedBlock(x, inds)); });
    }
    host.appendChild(sec('Score'));
    host.appendChild(scoreBar(f));
    occurrences(f, host);
    host.appendChild(sec('About this rule'));
    host.appendChild(ruleCard(f));
    host.appendChild(sec('MITRE ATT&CK'));
    host.appendChild(attackBlock(f));
    host.appendChild(sec('Actions'));
    host.appendChild(actions(f));
    host.appendChild(sec('Details'));
    host.appendChild(dl([['Category', WA.CATEGORY_LABELS[f.category] || f.category], ['Rule', f.rule], ['Time', span(f)],
      ['Occurrences', f.count], ['Evidence items', (f.evidence || []).length], ['ID', f.id], ['Triage key', WA.h('code', { text: I.fingerprint(f) })]]));
  }

  // ---------------------------------------------------------------- evidence tab
  function kvTable(obj, inds) {
    var t = WA.h('dl', { class: 'dl kv' });
    Object.keys(obj || {}).forEach(function (k) {
      var v = obj[k];
      if (v === null || v === undefined || v === '') return;
      t.appendChild(WA.h('dt', { text: k, title: k }));
      t.appendChild(WA.h('dd', null, hl(String(v), inds, 'mono')));
    });
    return t;
  }
  function rawBlock(key, inds) {
    var d = details(key);
    if (!d) return WA.h('div', { class: 'vt-count', text: 'No raw fields for this event in the data file. They are exported for finding evidence (re-run analyze with this version).' });
    return WA.h('div', { class: 'raw' },
      Object.keys(d.data).length ? WA.h('div', null, WA.h('div', { class: 'rule-h', text: 'Event data' }), kvTable(d.data, inds)) : null,
      d.message ? WA.h('div', null, WA.h('div', { class: 'rule-h', text: 'Message' }), WA.h('pre', { class: 'snippet' }, hl(d.message, inds))) : null,
      Object.keys(d.fields).length ? WA.h('details', null, WA.h('summary', { text: 'Normalised fields (' + Object.keys(d.fields).length + ')' }), kvTable(d.fields, inds)) : null,
      WA.h('div', { class: 'vt-count', text: [d.tags.length ? 'tags: ' + d.tags.join(', ') : null, d.user_sid ? 'SID ' + d.user_sid : null, d.pid !== null ? 'PID ' + d.pid : null].filter(Boolean).join(' · ') }),
      copyBtn('Copy raw JSON', function () { return JSON.stringify(d, null, 2); }));
  }
  var SNAP_VIEW = { services: 'services', scheduled_tasks: 'services', autoruns: 'services', drivers: 'services', wmi_subscriptions: 'services',
    processes: 'programs', tcp_connections: 'network', udp_endpoints: 'network', firewall_rules: 'network', firewall_profiles: 'network', defender_status: 'health' };
  function evidenceTab(f, host) {
    var inds = f.indicators || [], ev = f.evidence || [];
    if (f.count > ev.length) host.appendChild(WA.h('div', { class: 'vx-note vx-note-warn', text: 'Showing ' + ev.length + ' evidence items for ' + WA.fmt.num(f.count) +
      ' occurrences: the analyzer keeps at most 50 per finding. The rest are in analysis\\events.parquet.' }));
    var list = WA.h('ul', { class: 'ev-list evx' });
    ev.forEach(function (e) {
      var li = WA.h('li');
      if (e.type === 'event') {
        var ix = WA.events.indexOfKey(e.key);
        if (ix < 0) { li.appendChild(WA.h('div', { class: 'ev-meta', text: 'Event ' + e.key + ' (not present in this export)' })); list.appendChild(li); return; }
        var r = WA.events.get(ix), body = WA.h('div', { class: 'ev-raw', hidden: true }), built = false, has = !!details(e.key);
        var tog = WA.h('button', { class: 'btn small', type: 'button', 'aria-expanded': 'false', text: has ? 'Raw fields ▾' : 'No raw fields' });
        tog.disabled = !has;
        tog.addEventListener('click', function () {
          if (!built) { body.appendChild(rawBlock(e.key, inds)); built = true; }
          body.hidden = !body.hidden; tog.setAttribute('aria-expanded', String(!body.hidden)); tog.textContent = 'Raw fields ' + (body.hidden ? '▾' : '▴');
        });
        li.appendChild(WA.h('div', { class: 'evx-row' },
          WA.h('button', { type: 'button', class: 'evx-open', title: 'Open the event', onclick: function () { D.openEvent(ix, function () { D.openFinding(f, { fromRoute: true, tab: 'evidence' }); }); } },
            WA.h('div', { class: 'ev-sum' }, hl(r.summary || '(no summary)', inds)),
            WA.h('div', { class: 'ev-meta', text: WA.time.fmt(r.t, 'dts') + ' · ' + r.channel + ' · ID ' + r.event_id + ' · ' + r.levelName + (r.user ? ' · ' + r.user : '') })),
          tog));
        li.appendChild(body);
      } else if (e.type === 'snapshot') {
        var v = SNAP_VIEW[e.snapshot];
        li.appendChild(WA.h('div', { class: 'evx-row' }, WA.h('div', null, WA.h('div', { class: 'ev-sum', text: 'Snapshot ' + (e.snapshot || '?') + ': ' + e.key }),
          WA.h('div', { class: 'ev-meta', text: 'State at collection time' })),
          v ? WA.h('button', { class: 'btn small', type: 'button', text: 'Open ' + v + ' view', onclick: function () { D.close({ navigating: true }); WA.navigate(v); } }) : null));
      } else {
        li.appendChild(WA.h('div', { class: 'evx-row' }, WA.h('div', null, WA.h('div', { class: 'ev-sum', text: 'SRUM record: ' + e.key }),
          WA.h('div', { class: 'ev-meta', text: 'Hourly per-app usage from the System Resource Usage Monitor' })),
          WA.h('button', { class: 'btn small', type: 'button', text: 'Open network view', onclick: function () { D.close({ navigating: true }); WA.navigate('network'); } })));
      }
      list.appendChild(li);
    });
    host.appendChild(list);
  }

  // ---------------------------------------------------------------- context tab
  var ctxMinutes = 5;
  function contextTab(f, host) {
    var ab = fTimes(f), evSet = {}, mine = evRows(f), table = null, filt = 'all';
    if (ab[0] === null) { host.appendChild(WA.h('p', { class: 'vt-count', text: 'This finding has no time (state at collection time), so there is no context window.' })); return; }
    mine.forEach(function (i) { evSet[i] = 1; });
    var users = {}, imgs = {};
    mine.forEach(function (i) { var u = WA.events.value('user', i), im = WA.events.value('image', i); if (u) users[u.toLowerCase()] = 1; if (im) imgs[im.toLowerCase()] = 1; });
    var WINS = [1, 5, 15, 60], FILTS = [['all', 'All events'], ['user', 'Same user'], ['image', 'Same program']];
    var segW = WA.h('span', { class: 'seg-toggle', role: 'group', 'aria-label': 'Context window' });
    WINS.forEach(function (m) {
      segW.appendChild(WA.h('button', { type: 'button', 'aria-pressed': String(ctxMinutes === m), text: '±' + m + ' min', onclick: function () {
        ctxMinutes = m; Array.prototype.forEach.call(segW.children, function (b, k) { b.setAttribute('aria-pressed', String(WINS[k] === m)); }); refresh();
      } }));
    });
    var segF = WA.h('span', { class: 'seg-toggle', role: 'group', 'aria-label': 'Context filter' });
    FILTS.forEach(function (x) {
      var b = WA.h('button', { type: 'button', 'aria-pressed': String(filt === x[0]), text: x[1], onclick: function () {
        filt = x[0]; Array.prototype.forEach.call(segF.children, function (y, k) { y.setAttribute('aria-pressed', String(FILTS[k][0] === filt)); }); refresh();
      } });
      b.disabled = (x[0] === 'user' && !Object.keys(users).length) || (x[0] === 'image' && !Object.keys(imgs).length);
      segF.appendChild(b);
    });
    var note = WA.h('div', { class: 'vt-count' });
    var cols = [
      { key: 'ev', title: '★', width: 34, get: function (i) { return evSet[i] ? 1 : 0; }, text: function (i) { return evSet[i] ? '★' : ''; } },
      { key: 'dt', title: 'Δ start', width: 78, align: 'right', get: function (i) { return WA.events.value('t', i) - ab[0]; }, text: function (i) {
        var d = Math.round((WA.events.value('t', i) - ab[0]) / 1000), s = Math.abs(d);
        return (d < 0 ? '−' : '+') + Math.floor(s / 60) + ':' + ('0' + (s % 60)).slice(-2);
      } }
    ].concat(WA.table.eventColumns().filter(function (c) { return c.key !== 'category'; }));
    function refresh() {
      var rows = I.eventsAround(ab[0], ab[1], ctxMinutes).filter(function (i) {
        if (filt === 'user') { var u = WA.events.value('user', i); return !!(u && users[u.toLowerCase()]); }
        if (filt === 'image') { var im = WA.events.value('image', i); return !!(im && imgs[im.toLowerCase()]); }
        return true;
      });
      table.setRows(rows);
      note.textContent = 'Exported events from ' + WA.time.fmt(ab[0] - ctxMinutes * MIN, 'dts') + ' to ' + WA.time.fmt(ab[1] + ctxMinutes * MIN, 'dts') +
        ' (host local). ★ = evidence of this finding. The export holds notable events' +
        (WA.data.events.selection === 'notable+context' ? ' plus the nearest events around each medium/high finding (capped)' : '') +
        ', not every event: an empty stretch here does not mean nothing happened.';
    }
    table = WA.table.create({ columns: cols, rows: [], counterLabel: 'events', label: 'Events around the finding', maxHeight: 460, defaultSort: { key: 'dt', dir: 'asc' },
      onRowClick: function (i) { D.openEvent(i, function () { D.openFinding(f, { fromRoute: true, tab: 'context' }); }); } });
    host.appendChild(WA.h('div', { class: 'toolbar' }, segW, segF));
    host.appendChild(note);
    host.appendChild(table.el);
    refresh();
  }

  // ---------------------------------------------------------------- process tree tab
  function base(p) { return String(p || '?').split('\\').pop(); }
  function treeTab(f, host) {
    var tr = WA.data.process_trees && WA.data.process_trees[f.id];
    if (!tr || !tr.nodes.length) { host.appendChild(WA.h('p', { class: 'vt-count', text: 'No process lineage for this finding.' })); return; }
    var inds = f.indicators || [], byId = {}, kids = {}, roots = [], leaves = 0;
    tr.nodes.forEach(function (n) { byId[n.id] = n; });
    tr.nodes.forEach(function (n) { if (n.parent && byId[n.parent]) (kids[n.parent] = kids[n.parent] || []).push(n); else roots.push(n); });
    tr.nodes.forEach(function (n) { if (!kids[n.id]) leaves++; });
    host.appendChild(WA.h('p', { class: 'vt-count', text: 'Processes around the ones this finding points at (★), from Sysmon 1 (exact) and Security 4688 (PID + time) process starts. Dashed = parent whose start was not logged. Click a node with a logged start to open its event.' }));
    if (tr.truncated) host.appendChild(WA.h('div', { class: 'vx-note vx-note-warn', text: 'The tree was cut (at most 4 ancestor and 2 descendant levels, 40 nodes).' }));
    function toEc(n, t) {
      var col = n.focus ? t.critical : n.source === 'inferred' ? t.ink2 : t.accent;
      return { name: (n.focus ? '★ ' : '') + base(n.image) + (n.pid !== null ? ' (' + n.pid + ')' : ''), node: n, children: (kids[n.id] || []).map(function (c) { return toEc(c, t); }),
        itemStyle: { color: n.source === 'inferred' ? t.surface : col, borderColor: col, borderType: n.source === 'inferred' ? 'dashed' : 'solid', borderWidth: 2 },
        label: { color: n.focus ? t.critical : t.ink, fontWeight: n.focus ? 'bold' : 'normal' } };
    }
    var el = WA.h('div', { class: 'chart', role: 'img', 'aria-label': 'Process tree', style: { height: Math.max(200, Math.min(900, leaves * 30 + 40)) + 'px' } });
    host.appendChild(el);
    var h = WA.charts.mount(el, function (t) {
      var data = roots.map(function (r) { return toEc(r, t); });
      var root = data.length === 1 ? data[0] : { name: 'processes', children: data, itemStyle: { color: t.surface, borderColor: t.axis }, label: { color: t.ink2 } };
      var b = WA.charts.base(t);
      return Object.assign(b, {
        tooltip: Object.assign(b.tooltip, { trigger: 'item', formatter: function (p) {
          var n = p.data && p.data.node;
          if (!n) return '';
          return WA.charts.tip(n.image || '?', [{ label: 'PID', value: n.pid === null ? '?' : String(n.pid) }, { label: 'User', value: n.user || '?' },
            { label: 'Integrity', value: n.integrity || '?' }, { label: 'Started', value: n.t ? WA.time.fmt(WA.time.parse(n.t), 'dts') : 'not logged' },
            { label: 'Source', value: n.source }], n.cmdline ? (n.cmdline.length > 300 ? n.cmdline.slice(0, 297) + '…' : n.cmdline) : null);
        } }),
        series: [{ type: 'tree', data: [root], orient: 'LR', top: 16, bottom: 16, left: 120, right: 200, symbolSize: 10, initialTreeDepth: -1, expandAndCollapse: false,
          roam: false, label: { position: 'left', verticalAlign: 'middle', align: 'right', fontSize: 12 }, leaves: { label: { position: 'right', align: 'left' } },
          lineStyle: { color: t.axis, width: 1.2 }, emphasis: { focus: 'ancestor' } }]
      });
    });
    charts.push(h);
    h.chart.on('click', function (p) {
      var n = p.data && p.data.node, ix = n && n.key ? WA.events.indexOfKey(n.key) : -1;
      if (ix >= 0) D.openEvent(ix, function () { D.openFinding(f, { fromRoute: true, tab: 'tree' }); });
    });
    host.appendChild(sec('As text'));
    var box = WA.h('div', { class: 'tree-text' });
    function walk(n, depth) {
      var ix = n.key ? WA.events.indexOfKey(n.key) : -1;
      box.appendChild(WA.h('div', { class: 'tree-line' + (n.focus ? ' focus' : '') + (n.source === 'inferred' ? ' inferred' : ''), style: { paddingLeft: (depth * 18) + 'px' } },
        WA.h('span', { class: 'tree-img', text: (depth ? '└ ' : '') + (n.focus ? '★ ' : '') + base(n.image) }),
        WA.h('span', { class: 'vt-count', text: ' pid ' + (n.pid === null ? '?' : n.pid) + ' · ' + (n.user || 'user ?') + ' · ' +
          (n.t ? WA.time.fmt(WA.time.parse(n.t), 'dts') : 'start not logged') + (n.integrity ? ' · ' + n.integrity : '') + ' ' }),
        ix >= 0 ? WA.h('button', { class: 'btn small', type: 'button', text: 'event', onclick: function () { D.openEvent(ix, function () { D.openFinding(f, { fromRoute: true, tab: 'tree' }); }); } }) : null,
        n.cmdline ? WA.h('div', { class: 'tree-cmd' }, hl(n.cmdline, inds, 'mono')) : null));
      (kids[n.id] || []).forEach(function (c) { walk(c, depth + 1); });
    }
    roots.forEach(function (r) { walk(r, 0); });
    host.appendChild(box);
  }

  // ---------------------------------------------------------------- related tab
  function inventoryFor(f) {
    var d = WA.data, want = {}, out = [];
    function add(s) { if (s && typeof s === 'string' && s !== '(multiple)') { want[s.toLowerCase()] = 1; if (s.indexOf('\\') >= 0) want[base(s).toLowerCase()] = 1; } }
    add(f.entity);
    entitiesOf(f).forEach(function (s) { if (s.indexOf('\\') >= 0) add(s); });
    function hit() { for (var i = 0; i < arguments.length; i++) { var v = arguments[i]; if (v && want[String(v).toLowerCase()]) return true; } return false; }
    ((d.programs && d.programs.items) || []).forEach(function (p) {
      if (hit(p.image, p.name)) out.push({ kind: 'Program', label: p.image, view: 'programs',
        detail: WA.fmt.num(p.count) + ' runs · ' + (p.signed === true ? 'signed ' + (p.signer || '') : p.signed === false ? 'UNSIGNED' : 'signature unknown') + (p.running_now ? ' · running now' : '') });
    });
    ((d.services && d.services.inventory) || []).forEach(function (s) {
      if (hit(s.name, s.display_name, s.path, s.path && base(s.path))) out.push({ kind: 'Service', label: s.name + (s.display_name ? ' (' + s.display_name + ')' : ''), view: 'services',
        detail: (s.state || '?') + ' · ' + (s.start_mode || '?') + ' · ' + (s.path || '') });
    });
    ((d.persistence && d.persistence.tasks) || []).forEach(function (t) {
      if (hit(t.path, t.path && base(t.path))) out.push({ kind: 'Scheduled task', label: t.path, view: 'services', detail: (t.state || '?') + ' · ' + (t.actions || '') });
    });
    ((d.persistence && d.persistence.autoruns) || []).forEach(function (a) {
      if (hit(a.name, a.command)) out.push({ kind: 'Autorun', label: a.name, view: 'services', detail: a.location + ' → ' + a.command });
    });
    ((d.network && d.network.ingress && d.network.ingress.listeners) || []).forEach(function (l) {
      if (hit(l.process, l.path, l.path && base(l.path))) out.push({ kind: 'Listener', label: l.process + ' ' + l.protocol + '/' + l.port, view: 'network', detail: l.address + (l.exposed ? ' · exposed' : '') });
    });
    return out.slice(0, 40);
  }
  function findingButton(g, reasons) {
    var st = WA.triage.get(g).status;
    return WA.h('button', { class: 'frow', type: 'button', onclick: function () { D.openFinding(g); } },
      WA.sevChip(g.severity),
      WA.h('div', null, WA.h('div', { class: 'ttl', text: g.title }),
        WA.h('div', { class: 'meta', text: [g.id, g.rule, WA.time.fmtIso(g.t_start, 'dt')].filter(Boolean).join(' · ') }),
        reasons ? WA.h('div', { class: 'chips-row' }, reasons.map(function (r) { return WA.h('span', { class: 'chip rel-chip', text: r }); })) : null),
      WA.h('div', { class: 'score', text: WA.triage.glyph(st) + ' ' + WA.triage.label(st) + ' · ' + Math.round(g.score) }));
  }
  function relatedTab(f, host) {
    var rel = I.relatedFindings(f, WA.data.findings, { entitiesOf: entitiesOf }), SHOW = 15;
    host.appendChild(sec('Related findings (' + rel.length + ')'));
    if (!rel.length) host.appendChild(WA.h('p', { class: 'vt-count', text: 'No other finding shares evidence, entity, pattern, user/program or time (±15 min) with this one.' }));
    var ul = WA.h('ul', { class: 'flist' });
    rel.slice(0, SHOW).forEach(function (r) { ul.appendChild(WA.h('li', null, findingButton(r.finding, r.reasons))); });
    host.appendChild(ul);
    if (rel.length > SHOW) {
      var more = WA.h('button', { class: 'btn small', type: 'button', text: 'Show all ' + rel.length + ' (the rest have fewer links)' });
      more.addEventListener('click', function () {
        rel.slice(SHOW).forEach(function (r) { ul.appendChild(WA.h('li', null, findingButton(r.finding, r.reasons))); });
        more.remove();
      });
      host.appendChild(more);
    }
    var sib = rel.filter(function (r) { return r.reasons.indexOf('same pattern') >= 0; }).map(function (r) { return r.finding; });
    if (sib.length) {
      host.appendChild(WA.h('div', { class: 'toolbar' }, WA.h('span', { class: 'vt-count', text: 'Set this finding and its ' + sib.length + ' same-pattern sibling(s) to:' }),
        WA.triage.STATUSES.filter(function (s) { return s.id !== 'new'; }).map(function (s) {
          return WA.h('button', { class: 'btn small', type: 'button', text: s.glyph + ' ' + s.label, onclick: function () {
            WA.triage.set([f].concat(sib), { status: s.id }); D.openFinding(f, { fromRoute: true, tab: 'related' });
          } });
        })));
    }
    var inv = inventoryFor(f);
    host.appendChild(sec('Matching inventory (state at collection time)'));
    if (!inv.length) { host.appendChild(WA.h('p', { class: 'vt-count', text: 'Nothing in the program, service, task, autorun or listener inventories matches this finding’s entity or evidence programs.' })); return; }
    var list = WA.h('ul', { class: 'ev-list' });
    inv.forEach(function (x) {
      list.appendChild(WA.h('li', null, WA.h('div', { class: 'evx-row' },
        WA.h('div', null, WA.h('div', { class: 'ev-sum' }, WA.h('span', { class: 'chip vx-flag vx-info', text: x.kind }), ' ', x.label), WA.h('div', { class: 'ev-meta', text: x.detail })),
        WA.h('button', { class: 'btn small', type: 'button', text: 'Open ' + x.view, onclick: function () { D.close({ navigating: true }); WA.navigate(x.view); } }))));
    });
    host.appendChild(list);
  }

  // ---------------------------------------------------------------- finding drawer
  var TABS = [['summary', 'Summary'], ['evidence', 'Evidence'], ['context', 'Context'], ['tree', 'Process tree'], ['related', 'Related']];
  var RENDER = { summary: summaryTab, evidence: evidenceTab, context: contextTab, tree: treeTab, related: relatedTab };
  /** opts.fromRoute: opened because of the URL or internal re-render (no new history entry). opts.tab: initial tab. */
  D.openFinding = function (f, opts) {
    opts = opts || {};
    if (typeof f === 'string') f = WA.findingsById[f];
    if (!f) return;
    var hasTree = !!(WA.data.process_trees && WA.data.process_trees[f.id] && WA.data.process_trees[f.id].nodes.length);
    var tabs = WA.h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Finding details' }), panel = WA.h('div', { class: 'tab-panel', role: 'tabpanel' });
    var active = opts.tab && (opts.tab !== 'tree' || hasTree) ? opts.tab : 'summary';
    function select(id) {
      active = id;
      disposeCharts();
      Array.prototype.forEach.call(tabs.children, function (b) { var on = b.dataset.tab === id; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; });
      WA.clear(panel);
      try { RENDER[id](f, panel); } catch (e) { WA.reportError(e); panel.appendChild(WA.h('div', { class: 'errbox', text: 'This tab failed to render: ' + e.message })); }
      var body = document.querySelector('#drawer .drawer-body');
      if (body) body.scrollTop = 0;
    }
    TABS.forEach(function (t) {
      if (t[0] === 'tree' && !hasTree) return;
      var label = t[1] + (t[0] === 'evidence' ? ' (' + (f.evidence || []).length + ')' : '');
      tabs.appendChild(WA.h('button', { type: 'button', role: 'tab', dataset: { tab: t[0] }, text: label, onclick: function () { select(t[0]); } }));
    });
    tabs.addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
      var b = Array.prototype.slice.call(tabs.children), i = 0;
      b.forEach(function (x, k) { if (x.dataset.tab === active) i = k; });
      var n = b[(i + (e.key === 'ArrowRight' ? 1 : b.length - 1)) % b.length];
      select(n.dataset.tab); n.focus(); e.preventDefault();
    });
    var st = WA.triage.get(f).status;
    var sub = WA.h('div', { class: 'drawer-sub' }, WA.sevChip(f.severity),
      st !== 'new' ? WA.h('span', { class: 'chip tri-chip tri-' + st, text: WA.triage.glyph(st) + ' ' + WA.triage.label(st) }) : null,
      WA.h('span', { class: 'vt-count', text: span(f) }));
    show(f.title, null, WA.h('div', null, sub, tabs, panel), null, true);
    D.current = f.id;
    select(active);
    if (!opts.fromRoute) pushFinding(f.id);
  };

  // ---------------------------------------------------------------- event drawer
  function pivot(value, extra) {
    if (!value) return null;
    return WA.h('span', { class: 'pivot' }, WA.h('span', { class: 'mono', text: value }), ' ',
      WA.h('button', { class: 'btn small', type: 'button', title: 'Show events containing this value in the Event explorer', text: '⌕ explorer', onclick: function () {
        WA.setState({ explorerFilter: { text: String(value) } }); D.close({ navigating: true }); WA.navigate('explorer');
      } }), extra ? ' ' : null, extra || null);
  }
  function neighbour(i, dir) {
    var ch = WA.events.value('channel', i), n = WA.events.count();
    for (var j = i + dir; j >= 0 && j < n; j += dir) if (WA.events.value('channel', j) === ch) return j;
    return -1;
  }
  D.openEvent = function (i, back) {
    var r = WA.events.get(i);
    if (!r) return;
    var inds = [], fl = WA.h('span');
    (r.findings || []).forEach(function (id) {
      var f = WA.findingsById[id];
      if (f && f.indicators) inds = inds.concat(f.indicators);
      fl.appendChild(WA.h('button', { class: 'btn small', type: 'button', style: { marginRight: '6px' }, text: id + (f ? ' – ' + f.title : ''),
        onclick: function () { D.openFinding(id); } }));
    });
    var d = details(r.key), raw = d ? d.data : {};
    var dec = decodedOf(d ? [d.fields.cmdline, d.fields.script_text, raw.CommandLine, raw.ScriptBlockText, raw.TaskContent, raw.ImagePath].filter(Boolean) : []);
    var prev = neighbour(i, -1), next = neighbour(i, 1);
    var prevB = WA.h('button', { class: 'btn small', type: 'button', text: '← Previous in channel', onclick: function () { D.openEvent(prev, back); } });
    var nextB = WA.h('button', { class: 'btn small', type: 'button', text: 'Next in channel →', onclick: function () { D.openEvent(next, back); } });
    prevB.disabled = prev < 0; nextB.disabled = next < 0;
    var body = WA.h('div', null, WA.h('div', { class: 'toolbar' }, prevB, nextB, WA.h('span', { class: 'vt-count', text: 'Exported events of ' + r.channel })),
      dl([['Time (host local)', WA.time.fmt(r.t, 'dts') + ' ' + WA.time.fmtOffset(WA.time.offsetAt(r.t))],
        ['Time (UTC)', new Date(r.t).toISOString()], ['Level', r.levelName + ' (' + r.level + ')'], ['Category', r.category + (r.subcategory ? ' / ' + r.subcategory : '')],
        ['Channel', r.channel], ['Provider', r.provider], ['Event ID', r.event_id], ['Record ID', r.record_id], ['Summary', r.summary ? hl(r.summary, inds) : null],
        ['User', pivot(r.user)],
        ['Image', pivot(r.image, r.image ? WA.h('button', { class: 'btn small', type: 'button', text: 'Programs view', onclick: function () { D.close({ navigating: true }); WA.navigate('programs'); } }) : null)],
        ['Source', pivot(r.src)], ['Destination', pivot(r.dst)], ['Logon ID', pivot(d ? d.fields.logon_id : null)], ['Detail', r.detail], ['Key', r.key],
        ['Findings', r.findings && r.findings.length ? fl : null]]));
    if (dec.length) {
      body.appendChild(sec('Decoded payloads'));
      dec.forEach(function (x) { body.appendChild(decodedBlock(x, inds)); });
    }
    body.appendChild(sec('Raw event'));
    body.appendChild(d ? rawBlock(r.key, inds) : WA.h('p', { class: 'vt-count', text: 'Raw fields are exported for finding evidence only. Every event is in analysis\\events.parquet (data_json column).' }));
    body.appendChild(WA.h('div', { class: 'toolbar', style: { marginTop: '12px' } },
      WA.h('button', { class: 'btn', type: 'button', text: 'Show in Event explorer', onclick: function () {
        WA.setState({ explorerFilter: { keys: [r.key] } }); D.close({ navigating: true }); WA.navigate('explorer');
      } }),
      WA.h('button', { class: 'btn', type: 'button', text: 'Events ±5 min in explorer', onclick: function () {
        WA.setState({ timeRange: [r.t - 5 * MIN, r.t + 5 * MIN + 1], explorerFilter: null }); D.close({ navigating: true }); WA.navigate('explorer');
      } })));
    var keep = D.current;
    show('Event ' + r.event_id + ' – ' + (r.summary || r.provider), null, body, back, !!d || dec.length > 0);
    D.current = back ? keep : null;
  };

  // URL <-> drawer
  WA.on('route:param', function (p) {
    if (closing) return;  // the popstate guard above handles the landing entry
    if (p && WA.findingsById && WA.findingsById[p]) { if (!(D.isOpen && D.current === p)) D.openFinding(p, { fromRoute: true }); }
    else if (!p && D.isOpen && D.current) hideBox();
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && D.isOpen) D.close(); });
  document.addEventListener('click', function (e) { if (e.target && e.target.id === 'drawer-scrim') D.close(); });
})(window);
