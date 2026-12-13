/* Timeline: hourly stacked events (by category or level), dataZoom brush <-> WA.state.timeRange,
 * markers lane (boot/shutdown/sleep/wake/network/findings), detection-window band, and a
 * virtual-scroll table of the events in the selected range (filtered by the global filters). */
(function (global) {
  'use strict';
  var WA = global.WA, H = 3600000;
  var mode = 'category', handle = null, table = null, syncing = false, brushTimer = 0, tlStart = 0, hours = 0;

  var MARK = {
    boot: { label: 'Boot', lane: 0, sym: 'triangle' },
    shutdown: { label: 'Shutdown', lane: 0, sym: 'path://M-10,-10L10,-10L0,10Z' },
    unexpected_shutdown: { label: 'Unexpected shutdown', lane: 0, sym: 'diamond', tone: 'critical' },
    sleep: { label: 'Sleep', lane: 1, sym: 'circle' },
    wake: { label: 'Wake', lane: 1, sym: 'emptyCircle' },
    net_connect: { label: 'Network connect', lane: 2, sym: 'path://M-3,-10L3,-10L3,-3L10,-3L10,3L3,3L3,10L-3,10L-3,3L-10,3L-10,-3L-3,-3Z' },
    net_disconnect: { label: 'Network disconnect', lane: 2, sym: 'path://M-10,-6L-6,-10L0,-4L6,-10L10,-6L4,0L10,6L6,10L0,4L-6,10L-10,6L-4,0Z' },
    vpn_connect: { label: 'VPN connect', lane: 2, sym: 'rect' },
    vpn_disconnect: { label: 'VPN disconnect', lane: 2, sym: 'emptyRect' },
    finding: { label: 'Finding', lane: 3, sym: 'pin', tone: 'serious' }
  };
  var LANES = ['Power', 'Sleep / wake', 'Network', 'Findings'];
  var LEVELS = [['critical', 'Critical', 'critical'], ['error', 'Error', 'serious'], ['warning', 'Warning', 'warning'], ['info', 'Info / other', 'other']];

  function sum(a, b) { var o = a.slice(); for (var i = 0; i < b.length; i++) o[i] += b[i]; return o; }
  function idxRange(tr) {
    if (!tr) return [0, hours - 1];
    return [Math.max(0, Math.floor((tr[0] - tlStart) / H)), Math.min(hours - 1, Math.ceil((tr[1] - tlStart) / H) - 1)];
  }

  /** Pure: series arrays for the bar chart: [{name, key, data, cat}] honouring the category filter. */
  WA.timelineSeries = function (tl, categories, m) {
    var out = [];
    if (m === 'level') {
      LEVELS.forEach(function (l) { if (tl.by_level[l[0]]) out.push({ name: l[1], key: l[0], tone: l[2], data: tl.by_level[l[0]] }); });
      return out;
    }
    var sel = categories && categories.length ? categories : null, other = null;
    WA.CATEGORIES.forEach(function (c) {
      var arr = tl.by_category[c]; if (!arr) return;
      if (sel && sel.indexOf(c) < 0) return;
      if (WA.CATEGORY_SLOT[c]) out.push({ name: WA.CATEGORY_LABELS[c], key: c, data: arr, cat: c });
      else other = other ? sum(other, arr) : arr.slice();
    });
    if (other) out.unshift({ name: 'Other categories', key: 'other', data: other, cat: 'other' });
    out.sort(function (a, b) { return (a.key === 'other' ? 0 : WA.CATEGORY_SLOT[a.cat]) - (b.key === 'other' ? 0 : WA.CATEGORY_SLOT[b.cat]); });
    return out;
  };

  function build(t) {
    var d = WA.data, tl = d.timeline, w = WA.windowMs();
    tlStart = WA.time.parse(tl.start_utc); hours = tl.hours;
    var labels = []; for (var i = 0; i < hours; i++) labels.push(WA.time.fmt(tlStart + i * H, 'mdt'));
    var series = WA.timelineSeries(tl, WA.state.categories, mode);
    function colorOf(s) {
      if (mode === 'level') return s.tone === 'other' ? t.other : t[s.tone];
      return WA.charts.catColor(t, s.cat);
    }
    var bars = series.map(function (s) {
      return { type: 'bar', name: s.name, stack: 'ev', data: s.data, xAxisIndex: 0, yAxisIndex: 0, barCategoryGap: '12%', itemStyle: { color: colorOf(s) },
        emphasis: { focus: 'series' } };
    });
    var di = Math.max(0, Math.min(hours - 1, Math.floor((w.baselineEnd - tlStart) / H)));
    bars.push({ type: 'line', name: 'Detection window', data: [], xAxisIndex: 0, yAxisIndex: 0, silent: true, tooltip: { show: false },
      markArea: { silent: true, itemStyle: { color: t.band, borderColor: t.accent, borderType: 'dashed', borderWidth: 1 },
        label: { show: true, position: 'insideTopRight', color: t.ink2, formatter: 'Detection window' }, data: [[{ xAxis: di }, { xAxis: hours - 1 }]] } });

    var kinds = Object.keys(MARK), markers = Object.create(null);
    kinds.forEach(function (k) { markers[k] = []; });
    tl.markers.forEach(function (m) {
      var ms = WA.time.parse(m.t); if (ms === null || !markers[m.kind]) return;
      var ix = Math.max(0, Math.min(hours - 1, Math.floor((ms - tlStart) / H)));
      markers[m.kind].push({ value: [ix, MARK[m.kind].lane], t: ms, label: m.label, ref: m.ref, kind: m.kind });
    });
    var markSeries = kinds.map(function (k) {
      var spec = MARK[k], col = spec.tone ? t[spec.tone] : t.ink2;
      return { type: 'scatter', name: spec.label, xAxisIndex: 1, yAxisIndex: 1, symbol: spec.sym, symbolSize: 11, data: markers[k], itemStyle: { color: col },
        emphasis: { scale: 1.4 }, z: 5 };
    });
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t), rng = idxRange(WA.state.timeRange);
    var opt = Object.assign(base, {
      legend: [
        { data: series.map(function (s) { return s.name; }), top: 0, left: 56, textStyle: { color: t.ink2 }, itemWidth: 14, itemHeight: 10, inactiveColor: t.axis },
        { data: kinds.map(function (k) { return { name: MARK[k].label, icon: MARK[k].sym }; }), top: 446, left: 56, textStyle: { color: t.ink2 },
          itemWidth: 12, itemHeight: 12, inactiveColor: t.axis }
      ],
      grid: [{ left: 56, right: 24, top: 34, height: 230 }, { left: 56, right: 24, top: 296, height: 84 }],
      xAxis: [Object.assign({ type: 'category', data: labels, gridIndex: 0, boundaryGap: true, axisLabel: { color: t.ink2, hideOverlap: true } }, { axisLine: ax.axisLine, axisTick: ax.axisTick }),
        { type: 'category', data: labels, gridIndex: 1, boundaryGap: true, axisLabel: { show: false }, axisTick: { show: false }, axisLine: { lineStyle: { color: t.axis } } }],
      yAxis: [Object.assign({ type: 'value', gridIndex: 0 }, { axisLabel: ax.axisLabel, splitLine: ax.splitLine }),
        { type: 'category', gridIndex: 1, data: LANES, inverse: true, axisLabel: { color: t.ink2, fontSize: 11 }, axisLine: { show: false }, axisTick: { show: false },
          splitLine: { show: true, lineStyle: { color: t.grid } } }],
      dataZoom: [
        { type: 'slider', xAxisIndex: [0, 1], top: 394, height: 34, startValue: rng[0], endValue: rng[1], filterMode: 'none', brushSelect: true,
          borderColor: t.axis, textStyle: { color: t.ink2 }, fillerColor: t.band, handleStyle: { color: t.accent }, moveHandleStyle: { color: t.accent },
          labelFormatter: function (v, s) { return typeof s === 'string' ? s : WA.time.fmt(tlStart + Math.round(v) * H, 'mdt'); } },
        { type: 'inside', xAxisIndex: [0, 1], filterMode: 'none', zoomOnMouseWheel: 'shift', moveOnMouseMove: false }
      ],
      tooltip: Object.assign(base.tooltip, {
        trigger: 'item',
        formatter: function (p) {
          if (p.seriesType === 'scatter') {
            var m = p.data;
            return WA.charts.tip(MARK[m.kind].label, [{ label: 'Time', value: WA.time.fmt(m.t, 'dts') }], m.label + (m.ref ? ' (' + m.ref + ', click to open)' : ''));
          }
          if (p.seriesType === 'bar') {
            var i = p.dataIndex, rows = [], tot = 0;
            series.forEach(function (s) { var v = s.data[i]; tot += v; if (v) rows.push({ label: s.name, value: WA.fmt.num(v), color: colorOf(s) }); });
            rows.reverse(); rows.push({ label: 'Total', value: WA.fmt.num(tot) });
            return WA.charts.tip(WA.time.fmt(tlStart + i * H, 'dt') + ' – ' + WA.time.fmt(tlStart + (i + 1) * H, 'time'), rows);
          }
          return '';
        }
      }),
      series: bars.concat(markSeries)
    });
    opt.tooltip.trigger = 'item';
    return opt;
  }

  function refreshTable() {
    if (!table) return;
    table.setRows(WA.events.filter(WA.state));
  }

  function onBrush() {
    if (syncing || !handle) return;
    clearTimeout(brushTimer);
    brushTimer = setTimeout(function () {
      var dz = handle.chart.getOption().dataZoom[0];
      var s = Math.round(dz.start / 100 * (hours - 1)), e = Math.round(dz.end / 100 * (hours - 1));
      var tr = (s <= 0 && e >= hours - 1) ? null : [tlStart + s * H, tlStart + (e + 1) * H];
      syncing = true; WA.setState({ timeRange: tr }); syncing = false;
    }, 120);
  }

  WA.registerView({
    id: 'timeline', title: 'Timeline',
    render: function (c, d) {
      var toggle = WA.h('span', { class: 'seg-toggle', role: 'group', 'aria-label': 'Series' });
      ['category', 'level'].forEach(function (m) {
        toggle.appendChild(WA.h('button', { type: 'button', 'aria-pressed': String(mode === m), text: m === 'category' ? 'By category' : 'By level', onclick: function () {
          mode = m; Array.prototype.forEach.call(toggle.children, function (b, i) { b.setAttribute('aria-pressed', String((i === 0) === (m === 'category'))); });
          if (handle) handle.update();
        } }));
      });
      var el = WA.h('div', { class: 'chart', style: { height: '480px' }, role: 'img', 'aria-label': 'Hourly event counts with markers' });
      c.appendChild(WA.h('p', { class: 'view-note', text: 'Hourly event volume over the analysis window. Drag the handles on the slider to brush a time range; the range filters Overview and the table below. The shaded band is the detection window (the recent days compared against the earlier baseline). Counts include all events; the table lists the events included in this export.' }));
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('div', { class: 'toolbar' }, toggle,
        WA.h('span', { class: 'vt-count', text: 'Times in ' + WA.time.zoneLabel(WA.windowMs().end) })), el));
      handle = WA.charts.mount(el, build);
      handle.chart.on('datazoom', onBrush);
      handle.chart.on('click', function (p) { if (p.seriesType === 'scatter' && p.data && p.data.ref && WA.findingsById[p.data.ref]) WA.drawer.openFinding(p.data.ref); });
      table = WA.table.create({ columns: WA.table.eventColumns(), rows: WA.events.filter(WA.state), counterLabel: 'events', label: 'Events in range',
        defaultSort: { key: 't', dir: 'asc' }, onRowClick: function (i) { WA.drawer.openEvent(i); },
        totalNote: '(export holds ' + WA.fmt.num(d.events.included) + ' of ' + WA.fmt.num(d.events.total) + ' events; selection: ' + d.events.selection + ')' });
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Events in range' }),
        WA.h('div', { class: 'sub', text: 'Respects the time range, category and severity filters. Click a row for details.' }), table.el));
    },
    onState: function (st, patch) {
      if (!handle) return;
      if ('categories' in patch) handle.update();
      if ('timeRange' in patch && !syncing) {
        var r = idxRange(st.timeRange);
        syncing = true;
        handle.chart.dispatchAction({ type: 'dataZoom', dataZoomIndex: 0, startValue: r[0], endValue: r[1] });
        setTimeout(function () { syncing = false; }, 0);
      }
      refreshTable();
    },
    dispose: function () { handle = null; if (table) table.destroy(); table = null; clearTimeout(brushTimer); }
  });
})(window);
