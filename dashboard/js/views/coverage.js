/* Coverage: per-channel retention vs the analysis window, channels with limited visibility, gaps. */
(function (global) {
  'use strict';
  var WA = global.WA, DAY = 86400000;
  var IMPACT = {
    denied: 'Access was denied. Re-run the collector elevated to read this channel.',
    disabled: 'Logging is turned off, so no events exist. Absence of events says nothing about activity.',
    empty: 'Readable but no events in the window. Expected only if the feature is unused.',
    error: 'The collector hit an error reading this channel.',
    skipped: 'Excluded by collector options.'
  };

  /** Pure: classify a coverage channel -> {kind: 'ok'|'partial'|<status>, label}. */
  WA.coverageKind = function (ch) {
    if (ch.status !== 'collected') return ch.status;
    return ch.covers_window ? 'ok' : 'partial';
  };

  function bars(t) {
    var d = WA.data, w = WA.windowMs(), span = w.end - w.start;
    var dmin = w.start - Math.max(7 * DAY, span * 0.5), dmax = w.end + DAY;
    var chans = d.coverage.channels.slice().sort(function (a, b) {
      var o = { ok: 3, partial: 0, denied: 1, disabled: 1, error: 1, empty: 2, skipped: 2 };
      var x = o[WA.coverageKind(a)] - o[WA.coverageKind(b)];
      return x || a.name.localeCompare(b.name);
    });
    var colors = { ok: t.good, partial: t.warning, denied: t.critical, error: t.critical, disabled: t.serious, empty: t.ink2, skipped: t.ink2 };
    var glyph = { ok: '', partial: '⚠ ', denied: '✕ ', error: '✕ ', disabled: '⊘ ', empty: '○ ', skipped: '' };
    var names = chans.map(function (c) { return glyph[WA.coverageKind(c)] + c.name; });
    var data = chans.map(function (c, i) {
      var k = WA.coverageKind(c), a = WA.time.parse(c.oldest_utc), b = WA.time.parse(c.newest_utc), none = a === null || b === null || k === 'denied' || k === 'disabled' || k === 'error' || k === 'empty' || k === 'skipped';
      var s = none ? w.start : Math.max(a, dmin), e = none ? w.end : Math.min(b, dmax);
      return { value: [s, e, i], k: k, none: none, clipped: !none && a < dmin, name: c.name, ch: c };
    });
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    return Object.assign(base, {
      grid: { left: 330, right: 20, top: 28, bottom: 30 },
      xAxis: { type: 'value', min: dmin, max: dmax, axisLabel: { color: t.ink2, formatter: function (v) { return WA.time.fmt(v, 'md'); }, hideOverlap: true }, axisLine: ax.axisLine, splitLine: ax.splitLine },
      yAxis: { type: 'category', data: names, inverse: true, axisLabel: { color: t.ink, width: 318, overflow: 'truncate', fontSize: 11 }, axisLine: { lineStyle: { color: t.axis } }, axisTick: { show: false } },
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) {
        if (p.seriesType !== 'custom') return '';
        var c = p.data.ch, rows = [{ label: 'Status', value: c.status }, { label: 'Oldest record', value: c.oldest_utc ? WA.time.fmtIso(c.oldest_utc) : 'n/a' },
          { label: 'Newest record', value: c.newest_utc ? WA.time.fmtIso(c.newest_utc) : 'n/a' }, { label: 'Events in window', value: WA.fmt.num(c.events_in_window) },
          { label: 'Covers window', value: c.covers_window ? 'yes' : 'NO' }];
        return WA.charts.tip(c.name, rows, IMPACT[c.status] || null);
      } }),
      series: [
        { type: 'custom', name: 'Retention', data: data, z: 3, encode: { x: [0, 1], y: 2 },
          renderItem: function (params, api) {
            var it = data[params.dataIndex], s = api.value(0), e = api.value(1), y = api.value(2);
            var p0 = api.coord([s, y]), p1 = api.coord([e, y]), hgt = api.size([0, 1])[1] * 0.56, col = colors[it.k];
            var children = [{ type: 'rect', shape: { x: p0[0], y: p0[1] - hgt / 2, width: Math.max(p1[0] - p0[0], 2), height: hgt, r: 2 },
              style: it.none ? { fill: col, opacity: 0.22, stroke: col, lineWidth: 1, lineDash: [4, 3] } : { fill: col, opacity: it.k === 'partial' ? 1 : 0.85 } }];
            if (it.none) children.push({ type: 'text', style: { text: it.k.toUpperCase(), x: p0[0] + 6, y: p0[1], textVerticalAlign: 'middle', fill: t.ink, fontSize: 10, fontWeight: 600 } });
            if (it.clipped) children.push({ type: 'text', style: { text: '◂ older', x: p0[0] + 4, y: p0[1], textVerticalAlign: 'middle', fill: '#fff', fontSize: 10 } });
            return { type: 'group', children: children };
          } },
        { type: 'scatter', name: 'Analysis window', data: [], silent: true, tooltip: { show: false },
          markArea: { silent: true, z: 1, itemStyle: { color: t.band, borderColor: t.accent, borderType: 'dashed', borderWidth: 1 },
            label: { show: true, position: 'top', color: t.ink2, fontSize: 11, formatter: 'Analysis window' }, data: [[{ xAxis: w.start }, { xAxis: w.end }]] } }
      ]
    });
  }

  function issueRows(d) {
    var rows = [];
    d.coverage.channels.forEach(function (c) {
      var k = WA.coverageKind(c);
      if (k === 'ok') return;
      rows.push({ name: c.name, kind: k, enabled: c.enabled, size: c.max_size_bytes, events: c.events_in_window,
        note: k === 'partial' ? 'Log retention starts ' + WA.time.fmtIso(c.oldest_utc) + ', after the window start. Earlier activity is invisible.' : (IMPACT[c.status] || '') });
    });
    return rows;
  }

  WA.registerView({
    id: 'coverage', title: 'What was logged',
    render: function (c, d) {
      var w = WA.windowMs();
      c.appendChild(WA.h('p', { class: 'view-note', text: 'How much history each event log actually holds. Bars run from the oldest to the newest record of each channel; the dashed band is the analysis window. A channel whose bar starts after the window (amber), is denied, disabled or empty cannot show activity for the missing period. That is a blind spot, not proof that nothing happened.' }));
      var legend = WA.h('div', { class: 'legend' });
      [['ok', '\u2713', 'Covers window'], ['partial', '\u26A0', 'Retention shorter than window'], ['denied', '\u2715', 'Denied'], ['disabled', '\u2298', 'Disabled'], ['empty', '\u25CB', 'Empty']]
        .forEach(function (l) { legend.appendChild(WA.h('span', { class: 'chip st-' + l[0], text: l[1] + ' ' + l[2] })); });
      var n = d.coverage.channels.length;
      var el = WA.h('div', { class: 'chart', style: { height: (n * 22 + 70) + 'px' }, role: 'img', 'aria-label': 'Per-channel log retention against the analysis window' });
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Retention by channel' }), legend, el));
      WA.charts.mount(el, bars);

      var issues = issueRows(d);
      var tb = WA.table.create({ label: 'Channels with limited visibility', counterLabel: 'channels', maxHeight: 360, rowHeight: 30, rows: issues,
        emptyText: 'Every channel covers the window.', defaultSort: { key: 'kind', dir: 'asc' },
        columns: [{ key: 'name', title: 'Channel', width: 330, get: function (r) { return r.name; } },
          { key: 'kind', title: 'Status', width: 110, get: function (r) { return r.kind; }, render: function (cell, r) { cell.appendChild(WA.statusChip(r.kind)); } },
          { key: 'enabled', title: 'Enabled', width: 74, get: function (r) { return r.enabled === null ? '' : r.enabled ? 'yes' : 'no'; } },
          { key: 'size', title: 'Max size', width: 90, align: 'right', get: function (r) { return r.size; }, text: function (r) { return WA.fmt.bytes(r.size); } },
          { key: 'note', title: 'What it means', width: 500, grow: true, get: function (r) { return r.note; } }] });
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Channels with limited visibility' }),
        WA.h('div', { class: 'sub', text: 'Denied, disabled, empty, errored, skipped, or with retention shorter than the window.' }), tb.el));

      var gaps = WA.table.create({ label: 'Gaps', counterLabel: 'gaps', maxHeight: 300, rows: d.coverage.gaps, emptyText: 'No gaps detected.', defaultSort: { key: 'start', dir: 'asc' },
        columns: [{ key: 'channel', title: 'Channel', width: 300, get: function (g) { return g.channel; } },
          { key: 'start', title: 'From', width: 140, get: function (g) { return WA.time.parse(g.start_utc); }, text: function (g) { return WA.time.fmtIso(g.start_utc); } },
          { key: 'end', title: 'To', width: 140, get: function (g) { return WA.time.parse(g.end_utc); }, text: function (g) { return WA.time.fmtIso(g.end_utc); } },
          { key: 'hours', title: 'Hours', width: 70, align: 'right', get: function (g) { return g.hours; }, text: function (g) { return g.hours.toFixed(1); } },
          { key: 'note', title: 'Note', width: 400, grow: true, get: function (g) { return g.note; } }] });
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Gaps' }),
        WA.h('div', { class: 'sub', text: 'Periods inside the window with no events from a channel that should have them (log wrap, service interruption, or silence).' }), gaps.el));
    }
  });
})(window);
