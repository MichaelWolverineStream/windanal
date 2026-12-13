/* Errors & health (data.health): errors/warnings by provider (chart + full table), crashes and hangs, system events.
 *
 * Filters: the time range (timeline brush) applies to the crashes/hangs and system events. The by-provider figures are
 * whole-window aggregates and ignore the time range. Category and severity filters do not apply (not event-based).
 * "Recurring" = the provider logged problems on at least half of the window's days (and is not new in the detection
 * window); "new" = first seen in the detection window; otherwise "occasional".
 *
 * Pure helpers (WA.healthBadge, WA.healthTopIds, WA.healthTotals) are exposed for tests. */
(function (global) {
  'use strict';
  var WA = global.WA, DAY = 86400000;
  var SYS = {
    bugcheck: { label: 'bugcheck (blue screen)', cls: 'st-critical', glyph: '✕' },
    unexpected_shutdown: { label: 'unexpected shutdown', cls: 'st-serious', glyph: '◆' },
    disk: { label: 'disk error', cls: 'st-serious', glyph: '◆' },
    whea: { label: 'hardware error (WHEA)', cls: 'st-critical', glyph: '✕' },
    other: { label: 'other', cls: 'st-info', glyph: '○' }
  };
  var handle = null, crashHandle = null, tProv = null, tCrash = null, tSys = null, tabs = [], mode = 'all', provChartHost = null;

  function track(t) { tabs.push(t); return t; }
  function total(p) { return (p.critical || 0) + (p.error || 0) + (p.warning || 0); }
  WA.healthTotals = total;

  /** Pure: 'new' | 'recurring' | 'occasional' for one by_provider item given the window length in days. */
  WA.healthBadge = function (p, days) {
    if (p.new_in_detection) return 'new';
    return p.days_present >= Math.max(3, Math.ceil((days || 0) / 2)) ? 'recurring' : 'occasional';
  };
  /** Pure: compact "10016 ×120, 1000 ×9 +2 more" text for top_event_ids. */
  WA.healthTopIds = function (ids, max) {
    var l = (ids || []).slice().sort(function (a, b) { return b.count - a.count; }), m = max || 3;
    var s = l.slice(0, m).map(function (x) { return x.event_id + ' ×' + WA.fmt.num(x.count); }).join(', ');
    return l.length > m ? s + ' +' + (l.length - m) + ' more' : s;
  };

  function tms(iso) { return WA.time.parse(iso); }
  function chip(cls, text, title) { return WA.h('span', { class: 'chip ' + cls, text: text, title: title || null }); }
  function inRange(iso) {
    var tr = WA.state.timeRange; if (!tr) return true;
    var ms = WA.time.parse(iso); return ms !== null && ms >= tr[0] && ms < tr[1];
  }
  function card(title, sub, body, emptyMsg) {
    return WA.h('section', { class: 'card' }, WA.h('h3', { text: title }), sub ? WA.h('div', { class: 'sub', text: sub }) : null,
      body || WA.h('div', { class: 'empty-note', text: emptyMsg || 'Nothing to show.' }));
  }
  function tile(k, v, s) { return WA.h('div', { class: 'tile' }, WA.h('div', { class: 'k', text: k }), WA.h('div', { class: 'v', text: v }), WA.h('div', { class: 's', text: s || '' })); }

  function provRows() {
    var d = WA.data, days = d.window.days;
    return d.health.by_provider.filter(function (p) {
      var b = WA.healthBadge(p, days);
      return mode === 'all' || (mode === 'new' ? b === 'new' : b === 'recurring');
    });
  }
  function topProviders() { return provRows().slice().sort(function (a, b) { return total(b) - total(a); }).slice(0, 20); }

  // ---------------------------------------------------------------- chart: top providers (horizontal stacked)
  function providerOption(t) {
    var days = WA.data.window.days, rows = topProviders();
    var LV = [['critical', 'Critical', t.critical], ['error', 'Error', t.serious], ['warning', 'Warning', t.warning]];
    var live = LV.filter(function (l) { return rows.some(function (p) { return p[l[0]] > 0; }); });
    var names = rows.map(function (p) { return (p.new_in_detection ? '◆ new  ' : '') + p.provider; });
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    return Object.assign(base, {
      legend: { data: live.map(function (l) { return l[1]; }), top: 0, textStyle: { color: t.ink2 }, itemWidth: 14, itemHeight: 10, inactiveColor: t.axis },
      grid: { left: 250, right: 28, top: 32, bottom: 26 },
      xAxis: { type: 'value', axisLabel: ax.axisLabel, splitLine: ax.splitLine, axisLine: ax.axisLine },
      yAxis: { type: 'category', data: names, inverse: true, axisLabel: { color: t.ink, width: 238, overflow: 'truncate', fontSize: 11 }, axisLine: { lineStyle: { color: t.axis } }, axisTick: { show: false } },
      tooltip: Object.assign(base.tooltip, { trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: function (ps) {
        var p = ps && ps[0]; if (!p) return '';
        var r = rows[p.dataIndex]; if (!r) return '';
        var items = [];
        LV.forEach(function (l) { if (r[l[0]]) items.push({ label: l[1], value: WA.fmt.num(r[l[0]]), color: l[2] }); });
        items.push({ label: 'Total', value: WA.fmt.num(total(r)) });
        items.push({ label: 'Days present', value: r.days_present + ' of ' + days });
        return WA.charts.tip(r.provider, items, r.channel + ' · ' + WA.healthBadge(r, days) + (r.top_event_ids && r.top_event_ids.length ? ' · IDs ' + WA.healthTopIds(r.top_event_ids, 4) : ''));
      } }),
      series: live.map(function (l) {
        return { type: 'bar', name: l[1], stack: 'p', barWidth: 14, data: rows.map(function (p) { return p[l[0]] || 0; }), itemStyle: { color: l[2], borderColor: t.surface, borderWidth: 1 }, emphasis: { focus: 'series' } };
      })
    });
  }

  // ---------------------------------------------------------------- chart: crashes per day
  function dayList() {
    var w = WA.windowMs(), out = [], cur = WA.time.localDayStart(WA.time.fmt(w.start, 'date')), guard = 0;
    while (cur !== null && cur < w.end && guard++ < 400) {
      out.push({ date: WA.time.fmt(cur, 'date'), t0: cur });
      cur = WA.time.localDayStart(WA.time.fmt(cur + 36 * 3600000, 'date'));
    }
    return out;
  }
  function crashRows() { return WA.data.health.crashes.filter(function (r) { return inRange(r.t); }); }
  function crashOption(t) {
    var days = dayList(), idx = {}, crash = [], hang = [];
    days.forEach(function (d, i) { idx[d.date] = i; crash.push(0); hang.push(0); });
    crashRows().forEach(function (r) {
      var ms = tms(r.t); if (ms === null) return;
      var i = idx[WA.time.fmt(ms, 'date')]; if (i === undefined) return;
      if (r.kind === 'hang') hang[i]++; else crash[i]++;
    });
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    var S = [['Crash', crash, t.series[0]], ['Hang', hang, t.series[1]]];
    return Object.assign(base, {
      legend: { data: ['Crash', 'Hang'], top: 0, textStyle: { color: t.ink2 }, itemWidth: 14, itemHeight: 10, inactiveColor: t.axis },
      grid: { left: 40, right: 16, top: 32, bottom: 28 },
      xAxis: { type: 'category', data: days.map(function (d) { return d.date.slice(5); }), axisLabel: { color: t.ink2, hideOverlap: true }, axisLine: ax.axisLine, axisTick: ax.axisTick },
      yAxis: { type: 'value', minInterval: 1, axisLabel: ax.axisLabel, splitLine: ax.splitLine },
      tooltip: Object.assign(base.tooltip, { trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: function (ps) {
        var p = ps && ps[0]; if (!p) return '';
        var i = p.dataIndex, rows = [];
        S.forEach(function (s) { if (s[1][i]) rows.push({ label: s[0], value: String(s[1][i]), color: s[2] }); });
        if (!rows.length) rows.push({ label: 'Crashes and hangs', value: '0' });
        return WA.charts.tip(days[i].date, rows);
      } }),
      series: S.map(function (s) { return { type: 'bar', name: s[0], stack: 'c', data: s[1], barMaxWidth: 22, itemStyle: { color: s[2], borderColor: t.surface, borderWidth: 1 }, emphasis: { focus: 'series' } }; })
    });
  }

  // ---------------------------------------------------------------- tables
  function providerTable(rows, days) {
    function numCol(key, title, w) { return { key: key, title: title, width: w, align: 'right', get: function (p) { return p[key] || 0; }, text: function (p) { return WA.fmt.num(p[key] || 0); } }; }
    return WA.table.create({ label: 'Errors and warnings by provider', counterLabel: 'providers', maxHeight: 460, rows: rows, defaultSort: { key: 'total', dir: 'desc' },
      emptyText: 'No providers match this view.',
      columns: [
        { key: 'provider', title: 'Provider', width: 250, grow: true, get: function (p) { return p.provider; } },
        { key: 'channel', title: 'Channel', width: 110, get: function (p) { return p.channel; } },
        numCol('critical', 'Critical', 70), numCol('error', 'Error', 64), numCol('warning', 'Warning', 74),
        { key: 'total', title: 'Total', width: 70, align: 'right', get: total, text: function (p) { return WA.fmt.num(total(p)); } },
        { key: 'days', title: 'Days present', width: 100, align: 'right', get: function (p) { return p.days_present; }, text: function (p) { return p.days_present + ' of ' + days; } },
        { key: 'pattern', title: 'Pattern', width: 210, get: function (p) { return WA.healthBadge(p, days); },
          render: function (cell, p) {
            var b = WA.healthBadge(p, days);
            cell.appendChild(b === 'new' ? chip('st-warning', '◆ new in detection window', 'First seen in the detection window')
              : b === 'recurring' ? chip('st-ok', '↻ recurring', 'Present on ' + p.days_present + ' of ' + days + ' days')
              : chip('st-info', '○ occasional', 'Present on ' + p.days_present + ' of ' + days + ' days'));
          } },
        { key: 'ids', title: 'Top event IDs', width: 230, get: function (p) { return WA.healthTopIds(p.top_event_ids, 3); } },
        { key: 'first', title: 'First seen', width: 140, get: function (p) { return tms(p.first_seen_utc); }, text: function (p) { return p.first_seen_utc ? WA.time.fmtIso(p.first_seen_utc) : ''; } },
        { key: 'last', title: 'Last seen', width: 140, get: function (p) { return tms(p.last_seen_utc); }, text: function (p) { return p.last_seen_utc ? WA.time.fmtIso(p.last_seen_utc) : ''; } }] });
  }
  function crashTable(rows) {
    return WA.table.create({ label: 'Crashes and hangs', counterLabel: 'crashes and hangs', maxHeight: 300, rows: rows, defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No crashes or hangs in the selected range.',
      columns: [
        { key: 't', title: 'Time (host local)', width: 150, get: function (r) { return tms(r.t); }, text: function (r) { return WA.time.fmtIso(r.t, 'dts'); } },
        { key: 'kind', title: 'Kind', width: 90, get: function (r) { return r.kind; },
          render: function (cell, r) { cell.appendChild(r.kind === 'hang' ? chip('st-warning', '◐ hang') : chip('st-critical', '✕ crash')); } },
        { key: 'app', title: 'Application', width: 200, grow: true, get: function (r) { return r.app; } },
        { key: 'module', title: 'Faulting module', width: 180, get: function (r) { return r.module; } },
        { key: 'exception', title: 'Exception', width: 150, get: function (r) { return r.exception; } }] });
  }
  function sysTable(rows) {
    return WA.table.create({ label: 'System events', counterLabel: 'system events', maxHeight: 300, rows: rows, defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No system events in the selected range.',
      columns: [
        { key: 't', title: 'Time (host local)', width: 150, get: function (r) { return tms(r.t); }, text: function (r) { return WA.time.fmtIso(r.t, 'dts'); } },
        { key: 'kind', title: 'Kind', width: 210, get: function (r) { return (SYS[r.kind] || SYS.other).label; },
          render: function (cell, r) { var s = SYS[r.kind] || SYS.other; cell.appendChild(chip(s.cls, s.glyph + ' ' + s.label)); } },
        { key: 'detail', title: 'Detail', width: 420, grow: true, get: function (r) { return r.detail; } }] });
  }
  function sysRows() { return WA.data.health.system_events.filter(function (r) { return inRange(r.t); }); }

  function refreshProviders() {
    var rows = provRows();
    if (tProv) tProv.setRows(rows);
    if (handle) {
      var n = Math.max(1, topProviders().length);
      provChartHost.style.height = (n * 24 + 70) + 'px';
      handle.chart.resize();
      handle.update();
    }
  }

  WA.registerView({
    id: 'health', title: 'Errors & crashes',
    render: function (c, d) {
      var hl = d.health, days = d.window.days;
      var nProv = hl.by_provider.length, nNew = 0, nRec = 0;
      hl.by_provider.forEach(function (p) { var b = WA.healthBadge(p, days); if (b === 'new') nNew++; else if (b === 'recurring') nRec++; });
      c.appendChild(WA.h('p', { class: 'view-note', text: 'Errors and warnings recorded by Windows and applications. The time range filter applies to the crashes and system events; the per-provider figures cover the whole window. Category and severity filters do not apply here. Recurring providers log problems on at least half of the days and are usually background noise; providers that are new in the detection window deserve a look first.' }));
      if (!nProv && !hl.crashes.length && !hl.system_events.length) {
        c.appendChild(card('Errors & health', null, null, 'No errors, warnings, crashes or system events were recorded in this window.'));
        return;
      }
      c.appendChild(WA.h('div', { class: 'kpis' },
        tile('Providers with problems', WA.fmt.num(nProv), WA.fmt.num(nRec) + ' recurring'),
        tile('New in detection window', WA.fmt.num(nNew), 'providers first seen recently'),
        tile('Crashes and hangs', WA.fmt.num(hl.crashes.length), 'whole window'),
        tile('System events', WA.fmt.num(hl.system_events.length), 'bugchecks, shutdowns, disk, hardware')));

      // providers: chart + table, shared view toggle
      var toggle = WA.h('span', { class: 'seg-toggle', role: 'group', 'aria-label': 'Providers to show' });
      [['all', 'All providers'], ['recurring', 'Recurring'], ['new', 'New in detection window']].forEach(function (m) {
        toggle.appendChild(WA.h('button', { type: 'button', 'aria-pressed': String(mode === m[0]), text: m[1], onclick: function () {
          mode = m[0];
          Array.prototype.forEach.call(toggle.children, function (b, i) { b.setAttribute('aria-pressed', String(['all', 'recurring', 'new'][i] === mode)); });
          refreshProviders();
        } }));
      });
      if (!nProv) {
        c.appendChild(card('Errors and warnings by provider', null, null, 'No provider logged errors or warnings in this window.'));
      } else {
        provChartHost = WA.h('div', { class: 'chart', style: { height: (Math.min(20, nProv) * 24 + 70) + 'px' }, role: 'img', 'aria-label': 'Errors and warnings by provider, top 20' });
        c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Errors and warnings by provider' }),
          WA.h('div', { class: 'sub', text: 'Top 20 providers by count (critical, error, warning). ◆ new marks providers first seen in the detection window.' }),
          WA.h('div', { class: 'toolbar' }, toggle), provChartHost));
        handle = WA.charts.mount(provChartHost, providerOption);
        tProv = track(providerTable(provRows(), days));
        c.appendChild(card('All providers', 'Sortable and filterable. Pattern: recurring = problems on at least half of the ' + days + ' days; new = first seen in the detection window.', tProv.el));
      }

      // crashes and hangs
      var crow = crashRows();
      if (!hl.crashes.length) c.appendChild(card('Crashes and hangs', null, null, 'No application crashes or hangs were recorded.'));
      else {
        var ch = WA.h('div', { class: 'chart', style: { height: '200px' }, role: 'img', 'aria-label': 'Crashes and hangs per day' });
        tCrash = track(crashTable(crow));
        c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Crashes and hangs' }),
          WA.h('div', { class: 'sub', text: 'Application crashes and hangs per local day, then the individual records. Repeated crashes of one app point to a bad module or update.' }), ch, tCrash.el));
        crashHandle = WA.charts.mount(ch, crashOption);
      }

      // system events
      if (!hl.system_events.length) c.appendChild(card('System events', null, null, 'No bugchecks, unexpected shutdowns, disk or hardware errors were recorded.'));
      else {
        tSys = track(sysTable(sysRows()));
        c.appendChild(card('System events', 'Bugchecks, unexpected shutdowns, disk errors and hardware (WHEA) errors.', tSys.el));
      }
    },
    onState: function (st, patch) {
      if (!('timeRange' in patch)) return;
      if (crashHandle) crashHandle.update();
      if (tCrash) tCrash.setRows(crashRows());
      if (tSys) tSys.setRows(sysRows());
    },
    dispose: function () { tabs.forEach(function (t) { t.destroy(); }); tabs = []; handle = null; crashHandle = null; tProv = null; tCrash = null; tSys = null; provChartHost = null; mode = 'all'; }
  });
})(window);
