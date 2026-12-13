/* Auth & sessions (data.auth): logons by type per hour, failed-logon heatmap, failures, source IPs, users, account changes.
 *
 * Filters: the time range (timeline brush) applies to the hourly chart, the failures table and the account changes.
 * Category and severity filters do not apply (this view is not event-based); the heatmap, sources and users are
 * whole-window aggregates and ignore the time range. The Security log is admin-only: when the `security_log` capability
 * is not "ok" (or every section is empty) a note names the capability instead of showing empty charts.
 *
 * Pure helpers (WA.logonTypeName, WA.authSeries, WA.authSummary) are exposed for tests. */
(function (global) {
  'use strict';
  var WA = global.WA, H = 3600000;
  var DOW = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  var TYPE_NAMES = { 2: 'interactive', 3: 'network', 5: 'service', 7: 'unlock', 10: 'remote interactive (RDP)', 11: 'cached interactive' };
  // Logon type -> fixed categorical slot (colour follows the entity, never its rank). Unknown types take 7, 8, then gray.
  var TYPE_SLOT = { 2: 1, 3: 2, 5: 3, 7: 4, 10: 5, 11: 6 };
  var handle = null, heat = null, tFail = null, tChg = null, tabs = [], startMs = 0, hoursN = 0;
  function track(t) { tabs.push(t); return t; }

  /** Plain-words label for a logon type key ("2" -> "interactive"); unknown keys -> "type N". */
  WA.logonTypeName = function (k) { var s = String(k); return TYPE_NAMES[s] || ('type ' + s); };

  function sumArr(a) { var s = 0; for (var i = 0; i < a.length; i++) s += a[i] || 0; return s; }
  function cmpKey(a, b) { var x = +a, y = +b; return (isNaN(x) || isNaN(y)) ? (a < b ? -1 : a > b ? 1 : 0) : x - y; }

  /** Pure: [{key, name, data (sliced to [from,to] inclusive), total, slot}] for the types that have any logons in range. */
  WA.authSeries = function (byType, from, to) {
    var keys = Object.keys(byType || {}).sort(cmpKey), out = [], extra = 7;
    keys.forEach(function (k) {
      var data = (byType[k] || []).slice(from, to + 1), total = sumArr(data);
      if (!total) return;
      var slot = TYPE_SLOT[k];
      if (!slot) slot = extra <= 8 ? extra++ : 0;   // 0 = neutral gray
      out.push({ key: k, name: WA.logonTypeName(k), data: data, total: total, slot: slot });
    });
    return out;
  };

  /** Pure: section sizes and whether the whole section is empty. */
  WA.authSummary = function (a) {
    var bt = (a.logons_hourly && a.logons_hourly.by_type) || {}, logons = 0;
    Object.keys(bt).forEach(function (k) { logons += sumArr(bt[k]); });
    var heatTotal = 0; (a.failures_heatmap || []).forEach(function (c) { heatTotal += c[2] || 0; });
    var s = { logons: logons, heat: heatTotal, failures: (a.failures || []).length, sources: (a.sources || []).length,
      users: (a.users || []).length, changes: (a.account_changes || []).length };
    s.allEmpty = !(s.logons || s.heat || s.failures || s.sources || s.users || s.changes);
    return s;
  };

  function idxRange(tr) {
    if (!tr || !hoursN) return [0, Math.max(0, hoursN - 1)];
    return [Math.max(0, Math.floor((tr[0] - startMs) / H)), Math.min(hoursN - 1, Math.ceil((tr[1] - startMs) / H) - 1)];
  }
  function inRange(iso) {
    var tr = WA.state.timeRange; if (!tr) return true;
    var ms = WA.time.parse(iso); return ms !== null && ms >= tr[0] && ms < tr[1];
  }
  function tms(iso) { return WA.time.parse(iso); }
  function tfmt(iso) { return iso ? WA.time.fmtIso(iso, 'dts') : ''; }
  function chip(cls, text, title) { return WA.h('span', { class: 'chip ' + cls, text: text, title: title || null }); }

  function card(title, sub, body, emptyMsg) {
    return WA.h('section', { class: 'card' }, WA.h('h3', { text: title }), sub ? WA.h('div', { class: 'sub', text: sub }) : null,
      body || WA.h('div', { class: 'empty-note', text: emptyMsg || 'Nothing to show.' }));
  }
  function tile(k, v, s) { return WA.h('div', { class: 'tile' }, WA.h('div', { class: 'k', text: k }), WA.h('div', { class: 'v', text: v }), WA.h('div', { class: 's', text: s || '' })); }

  // ---------------------------------------------------------------- chart: logons by type per hour
  function stackedOption(t) {
    var lh = WA.data.auth.logons_hourly, rng = idxRange(WA.state.timeRange);
    var series = WA.authSeries(lh.by_type, rng[0], rng[1]);
    var labels = [], n = rng[1] - rng[0] + 1;
    for (var i = 0; i < n; i++) labels.push(WA.time.fmt(startMs + (rng[0] + i) * H, 'mdt'));
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t), w = WA.windowMs();
    function col(s) { return s.slot ? t.series[s.slot - 1] : t.other; }
    var bars = series.map(function (s) {
      return { type: 'bar', name: s.name, stack: 'lt', data: s.data, barCategoryGap: '12%', itemStyle: { color: col(s), borderColor: t.surface, borderWidth: 1 }, emphasis: { focus: 'series' } };
    });
    var di = Math.floor((w.baselineEnd - startMs) / H) - rng[0];
    if (di <= n - 1) bars.push({ type: 'line', name: 'Detection window', data: [], silent: true, tooltip: { show: false },
      markArea: { silent: true, itemStyle: { color: t.band, borderColor: t.accent, borderType: 'dashed', borderWidth: 1 },
        label: { show: true, position: 'insideTopRight', color: t.ink2, formatter: 'Detection window' }, data: [[{ xAxis: Math.max(0, di) }, { xAxis: n - 1 }]] } });
    return Object.assign(base, {
      legend: { data: series.map(function (s) { return s.name; }), top: 0, textStyle: { color: t.ink2 }, itemWidth: 14, itemHeight: 10, inactiveColor: t.axis },
      grid: { left: 50, right: 20, top: 34, bottom: 30 },
      xAxis: { type: 'category', data: labels, axisLabel: { color: t.ink2, hideOverlap: true }, axisLine: ax.axisLine, axisTick: ax.axisTick },
      yAxis: { type: 'value', axisLabel: ax.axisLabel, splitLine: ax.splitLine, name: 'logons / hour', nameTextStyle: { color: t.ink2, align: 'left' } },
      tooltip: Object.assign(base.tooltip, { trigger: 'axis', axisPointer: { type: 'shadow' }, formatter: function (ps) {
        var p = ps && ps[0]; if (!p) return '';
        var i = p.dataIndex, rows = [], tot = 0;
        series.forEach(function (s) { var v = s.data[i] || 0; tot += v; if (v) rows.push({ label: s.name, value: WA.fmt.num(v), color: col(s) }); });
        rows.reverse(); rows.push({ label: 'Total', value: WA.fmt.num(tot) });
        var a = startMs + (rng[0] + i) * H;
        return WA.charts.tip(WA.time.fmt(a, 'dt') + ' – ' + WA.time.fmt(a + H, 'time'), rows);
      } }),
      series: bars
    });
  }

  // ---------------------------------------------------------------- chart: failures heatmap (dow x hour)
  function heatOption(t) {
    var vals = WA.data.auth.failures_heatmap || [], max = 1;
    var data = vals.map(function (v) { if (v[2] > max) max = v[2]; return [v[1], v[0], v[2]]; });
    var hours = []; for (var h = 0; h < 24; h++) hours.push(h < 10 ? '0' + h : '' + h);
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    return Object.assign(base, {
      grid: { left: 52, right: 90, top: 10, bottom: 38 },
      xAxis: { type: 'category', data: hours, splitArea: { show: false }, axisLabel: { color: t.ink2 }, axisLine: ax.axisLine, axisTick: { show: false },
        name: 'hour of day (host local)', nameLocation: 'middle', nameGap: 24, nameTextStyle: { color: t.ink2 } },
      yAxis: { type: 'category', data: DOW, inverse: true, axisLabel: { color: t.ink2 }, axisLine: { show: false }, axisTick: { show: false } },
      visualMap: { min: 0, max: Math.ceil(max), calculable: false, orient: 'vertical', right: 6, top: 'middle', itemHeight: 120, itemWidth: 12,
        text: ['more', 'less'], textStyle: { color: t.ink2 }, inRange: { color: t.seq }, formatter: function (v) { return Math.round(v); } },
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) {
        if (p.seriesType !== 'heatmap') return '';
        return WA.charts.tip(DOW[p.data[1]] + ' ' + hours[p.data[0]] + ':00', [{ label: 'Failed logons', value: WA.fmt.num(p.data[2]) }]);
      } }),
      series: [{ type: 'heatmap', name: 'Failed logons', data: data, itemStyle: { borderColor: t.surface, borderWidth: 2, borderRadius: 3 }, emphasis: { itemStyle: { borderColor: t.ink } } }]
    });
  }

  // ---------------------------------------------------------------- tables
  function failuresTable(rows) {
    return WA.table.create({ label: 'Failed logons', counterLabel: 'failures', maxHeight: 320, rows: rows, defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No failed logons in the selected range.',
      columns: [
        { key: 't', title: 'Time (host local)', width: 150, get: function (r) { return tms(r.t); }, text: function (r) { return tfmt(r.t); } },
        { key: 'user', title: 'User', width: 140, grow: true, get: function (r) { return r.user; } },
        { key: 'src', title: 'Source', width: 130, get: function (r) { return r.src; } },
        { key: 'logon_type', title: 'Logon type', width: 150, get: function (r) { return r.logon_type; },
          text: function (r) { return r.logon_type === null || r.logon_type === undefined ? '' : WA.logonTypeName(r.logon_type); } },
        { key: 'status', title: 'Status', width: 110, get: function (r) { return r.status; } },
        { key: 'reason', title: 'Reason', width: 140, get: function (r) { return r.reason; } }] });
  }
  function sourcesTable(rows) {
    return WA.table.create({ label: 'Source addresses', counterLabel: 'sources', maxHeight: 320, rows: rows, defaultSort: { key: 'failure', dir: 'desc' },
      columns: [
        { key: 'src', title: 'Source', width: 150, get: function (r) { return r.src; },
          render: function (cell, r) { cell.appendChild(WA.h('span', { class: r.failure > 0 ? 'emph-bad' : null, text: r.src, title: r.src })); } },
        { key: 'failure', title: 'Failures', width: 86, align: 'right', get: function (r) { return r.failure; },
          render: function (cell, r) { cell.appendChild(WA.h('span', { class: r.failure > 0 ? 'emph-bad' : null, text: (r.failure > 0 ? '▲ ' : '') + WA.fmt.num(r.failure) })); } },
        { key: 'success', title: 'Successes', width: 86, align: 'right', get: function (r) { return r.success; }, text: function (r) { return WA.fmt.num(r.success); } },
        { key: 'new', title: 'Seen', width: 190, get: function (r) { return r.new_in_detection ? 1 : 0; },
          render: function (cell, r) { cell.appendChild(r.new_in_detection ? chip('st-warning', '◆ new in detection window') : chip('st-info', 'seen before')); } },
        { key: 'users', title: 'Users', width: 170, grow: true, get: function (r) { return (r.users || []).join(', '); } },
        { key: 'first', title: 'First seen', width: 140, get: function (r) { return tms(r.first_seen_utc); }, text: function (r) { return r.first_seen_utc ? WA.time.fmtIso(r.first_seen_utc) : ''; } },
        { key: 'last', title: 'Last seen', width: 140, get: function (r) { return tms(r.last_seen_utc); }, text: function (r) { return r.last_seen_utc ? WA.time.fmtIso(r.last_seen_utc) : ''; } }] });
  }
  function typeBreakdown(types) {
    return Object.keys(types || {}).sort(function (a, b) { return types[b] - types[a]; })
      .map(function (k) { return WA.logonTypeName(k) + ' ' + WA.fmt.num(types[k]); }).join(' · ');
  }
  function usersTable(rows) {
    return WA.table.create({ label: 'Users', counterLabel: 'users', maxHeight: 320, rows: rows, defaultSort: { key: 'logons', dir: 'desc' },
      columns: [
        { key: 'user', title: 'User', width: 170, grow: true, get: function (r) { return r.user; } },
        { key: 'logons', title: 'Logons', width: 80, align: 'right', get: function (r) { return r.logons; }, text: function (r) { return WA.fmt.num(r.logons); } },
        { key: 'failures', title: 'Failures', width: 80, align: 'right', get: function (r) { return r.failures; },
          render: function (cell, r) { cell.appendChild(WA.h('span', { class: r.failures > 0 ? 'emph-bad' : null, text: (r.failures > 0 ? '▲ ' : '') + WA.fmt.num(r.failures) })); } },
        { key: 'privileged', title: 'Privileged', width: 92, align: 'right', get: function (r) { return r.privileged; },
          render: function (cell, r) { cell.appendChild(WA.h('span', { class: r.privileged > 0 ? 'emph-warn' : null, text: (r.privileged > 0 ? '◆ ' : '') + WA.fmt.num(r.privileged) })); } },
        { key: 'types', title: 'Logon types', width: 300, grow: true, get: function (r) { return typeBreakdown(r.types); } },
        { key: 'first', title: 'First seen', width: 140, get: function (r) { return tms(r.first_seen_utc); }, text: function (r) { return r.first_seen_utc ? WA.time.fmtIso(r.first_seen_utc) : ''; } },
        { key: 'last', title: 'Last seen', width: 140, get: function (r) { return tms(r.last_seen_utc); }, text: function (r) { return r.last_seen_utc ? WA.time.fmtIso(r.last_seen_utc) : ''; } }] });
  }
  function changesTable(rows) {
    return WA.table.create({ label: 'Account changes', counterLabel: 'changes', maxHeight: 280, rows: rows, defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No account changes in the selected range.',
      columns: [
        { key: 't', title: 'Time (host local)', width: 150, get: function (r) { return tms(r.t); }, text: function (r) { return tfmt(r.t); } },
        { key: 'kind', title: 'Change', width: 140, get: function (r) { return r.kind; } },
        { key: 'target', title: 'Target account', width: 150, get: function (r) { return r.target; } },
        { key: 'actor', title: 'Changed by', width: 150, get: function (r) { return r.actor; } },
        { key: 'detail', title: 'Detail', width: 300, grow: true, get: function (r) { return r.detail; } }] });
  }

  // ---------------------------------------------------------------- capability note
  function capNote(d, sum) {
    var cap = null;
    ((d.capabilities && d.capabilities.items) || []).forEach(function (c) { if (c.key === 'security_log') cap = c; });
    var bad = cap && cap.status !== 'ok';
    if (!bad && !sum.allEmpty) return null;
    var box = WA.h('section', { class: 'card caps' });
    box.appendChild(WA.h('h3', null, 'Security log ', cap ? WA.statusChip(cap.status) : null));
    if (cap) {
      box.appendChild(WA.h('div', { class: 'cap' }, WA.h('div', { class: 't', text: cap.label || 'Security log' }),
        WA.h('div', null, WA.h('div', { class: 'imp', text: cap.impact || '' }), WA.h('div', { class: 'det', text: cap.detail || '' }))));
    } else {
      box.appendChild(WA.h('p', { text: 'No "security_log" capability entry is present in this data file, so it is unknown whether the Security log was readable.' }));
    }
    box.appendChild(WA.h('p', { class: 'det', text: 'Logons, failures, source addresses and account changes all come from the Security log, which only an administrator can read. ' +
      (sum.allEmpty ? 'Nothing was recorded for this window, so no charts are shown. Re-run the collector elevated to fill this view.' : 'Sections below may be incomplete.') }));
    return box;
  }

  WA.registerView({
    id: 'auth', title: 'Auth & sessions',
    render: function (c, d) {
      var a = d.auth, sum = WA.authSummary(a);
      startMs = WA.time.parse(a.logons_hourly.start_utc); hoursN = a.logons_hourly.hours;
      c.appendChild(WA.h('p', { class: 'view-note', text: 'Who logged on, how, and from where. The time range filter applies to the hourly chart, the failures table and the account changes; the heatmap, source and user tables cover the whole window. Category and severity filters do not apply here. Times are host local.' }));
      var note = capNote(d, sum);
      if (note) c.appendChild(note);
      if (sum.allEmpty) return;

      var failTotal = sum.heat || sum.failures, failSrc = (a.sources || []).filter(function (s) { return s.failure > 0; }), newSrc = failSrc.filter(function (s) { return s.new_in_detection; });
      c.appendChild(WA.h('div', { class: 'kpis' },
        tile('Logons', WA.fmt.num(sum.logons), 'whole window'),
        tile('Failed logons', WA.fmt.num(failTotal), sum.failures ? WA.fmt.num(sum.failures) + ' listed below' : 'whole window'),
        tile('Sources with failures', WA.fmt.num(failSrc.length), newSrc.length + ' new in detection window'),
        tile('Account changes', WA.fmt.num(sum.changes), 'whole window')));

      var chartBody = null;
      if (sum.logons) {
        var el = WA.h('div', { class: 'chart', style: { height: '300px' }, role: 'img', 'aria-label': 'Hourly logons stacked by logon type' });
        chartBody = el;
      }
      c.appendChild(card('Logons by type', 'Hourly count per logon type. Interactive and unlock are people at the keyboard; network and service are background; RDP is a remote desktop session.',
        chartBody, 'No logons were recorded in this window.'));
      if (chartBody) handle = WA.charts.mount(chartBody, stackedOption);

      var heatBody = null;
      if (sum.heat) heatBody = WA.h('div', { class: 'chart', style: { height: '270px' }, role: 'img', 'aria-label': 'Failed logons by weekday and hour' });
      tFail = sum.failures ? track(failuresTable((a.failures || []).filter(function (r) { return inRange(r.t); }))) : null;
      c.appendChild(WA.h('div', { class: 'grid two' },
        card('Failed logons by weekday and hour', 'Darker cells are more failures. Bursts at odd hours are the interesting ones.', heatBody, 'No failed logons were recorded.'),
        card('Failed logons', 'Individual failures (newest first).', tFail && tFail.el, 'No failed-logon records.')));
      if (heatBody) heat = WA.charts.mount(heatBody, heatOption);

      c.appendChild(card('Source addresses', 'Where logons came from. Sources with failures are marked ▲; "new" means first seen in the detection window.',
        sum.sources ? track(sourcesTable(a.sources)).el : null, 'No source addresses were recorded.'));
      c.appendChild(card('Users', 'Logons and failures per account. ◆ marks privileged logons (admin-level tokens).',
        sum.users ? track(usersTable(a.users)).el : null, 'No user activity was recorded.'));
      tChg = sum.changes ? track(changesTable((a.account_changes || []).filter(function (r) { return inRange(r.t); }))) : null;
      c.appendChild(card('Account changes', 'Accounts created, changed or added to groups.', tChg && tChg.el, 'No account changes were recorded.'));
    },
    onState: function (st, patch) {
      if (!('timeRange' in patch)) return;
      var a = WA.data.auth;
      if (handle) handle.update();
      if (tFail) tFail.setRows((a.failures || []).filter(function (r) { return inRange(r.t); }));
      if (tChg) tChg.setRows((a.account_changes || []).filter(function (r) { return inRange(r.t); }));
    },
    dispose: function () { tabs.forEach(function (t) { t.destroy(); }); tabs = []; handle = null; heat = null; tFail = null; tChg = null; }
  });
})(window);
