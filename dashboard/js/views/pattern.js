/* Pattern of life ("normal use"): day-of-week x hour heatmap with the learned active-hours band,
 * per-day session Gantt, top apps, networks. */
(function (global) {
  'use strict';
  var WA = global.WA;
  var DOW = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  var STATES = [['active', 'Active'], ['locked', 'Locked'], ['sleep', 'Sleep'], ['off', 'Off'], ['unknown', 'Unknown']];

  function pad(n) { return n < 10 ? '0' + n : '' + n; }
  function hh(h) { return pad(h) + ':00'; }

  /** Pure: minutes of 'active' time per day that fall outside the learned active hours [start,end). */
  WA.offHoursMinutes = function (daily, ah) {
    return daily.map(function (day) {
      var off = 0;
      day.segments.forEach(function (s) {
        if (s.state !== 'active') return;
        var a = WA.time.parse(s.start_utc), b = WA.time.parse(s.end_utc);
        for (var t = a; t < b;) {
          var p = WA.time.parts(t), next = Math.min(b, t + (60 - p.mi) * 60000 - p.s * 1000);
          var inside = ah.start <= ah.end ? (p.h >= ah.start && p.h < ah.end) : (p.h >= ah.start || p.h < ah.end);
          if (!inside) off += (next - t) / 60000;
          t = next;
        }
      });
      return { date: day.date, active: day.active_minutes, off: Math.round(off) };
    });
  };

  /** Pure: Gantt rows. For each day, clip segments to [local midnight, +24h) and express as hours-of-day. */
  WA.ganttData = function (daily) {
    var rows = [];
    daily.forEach(function (day, idx) {
      var d0 = WA.time.localDayStart(day.date), d1 = d0 + 24 * 3600000;
      day.segments.forEach(function (s) {
        var a = Math.max(WA.time.parse(s.start_utc), d0), b = Math.min(WA.time.parse(s.end_utc), d1);
        if (b > a) rows.push({ day: idx, state: s.state, h0: (a - d0) / 3600000, h1: (b - d0) / 3600000, t0: a, t1: b });
      });
    });
    return rows;
  };

  function heatOption(t) {
    var a = WA.data.activity, ah = a.active_hours, vals = a.heatmap.values, max = 1;
    var data = vals.map(function (v) { if (v[2] > max) max = v[2]; return [v[1], v[0], v[2]]; });
    var hours = []; for (var h = 0; h < 24; h++) hours.push(pad(h));
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    var areas = ah.start < ah.end ? [[{ xAxis: pad(ah.start) }, { xAxis: pad(ah.end - 1) }]] :
      [[{ xAxis: pad(ah.start) }, { xAxis: '23' }], [{ xAxis: '00' }, { xAxis: pad(Math.max(0, ah.end - 1)) }]];
    return Object.assign(base, {
      grid: { left: 52, right: 90, top: 36, bottom: 32 },
      xAxis: { type: 'category', data: hours, splitArea: { show: false }, axisLabel: { color: t.ink2 }, axisLine: ax.axisLine, axisTick: { show: false },
        name: 'hour of day (host local)', nameLocation: 'middle', nameGap: 22, nameTextStyle: { color: t.ink2 } },
      yAxis: { type: 'category', data: DOW, inverse: true, axisLabel: { color: t.ink2 }, axisLine: { show: false }, axisTick: { show: false } },
      visualMap: { min: 0, max: Math.ceil(max), calculable: false, orient: 'vertical', right: 6, top: 'middle', itemHeight: 140, itemWidth: 12,
        text: ['more', 'less'], textStyle: { color: t.ink2 }, inRange: { color: t.seq }, formatter: function (v) { return Math.round(v); } },
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) {
        if (p.seriesType !== 'heatmap') return '';
        return WA.charts.tip(DOW[p.data[1]] + ' ' + hh(p.data[0]), [{ label: 'Avg active minutes', value: String(p.data[2]) }]);
      } }),
      series: [
        { type: 'heatmap', name: 'Active minutes', data: data, itemStyle: { borderColor: t.surface, borderWidth: 2, borderRadius: 3 }, emphasis: { itemStyle: { borderColor: t.ink } } },
        { type: 'scatter', name: 'Learned active hours', data: [], silent: true, tooltip: { show: false }, z: 10,
          markArea: { silent: true, z: 10, itemStyle: { color: 'rgba(0,0,0,0)', borderColor: t.ink, borderWidth: 1.5, borderType: 'dashed' },
            label: { show: true, position: 'top', color: t.ink, fontSize: 11, formatter: 'Learned active hours ' + hh(ah.start) + '–' + hh(ah.end) }, data: areas } }
      ]
    });
  }

  function ganttOption(t) {
    var a = WA.data.activity, daily = a.daily, ah = a.active_hours;
    var rows = WA.ganttData(daily);
    var colors = { active: t.series[0], locked: t.series[3], sleep: t.series[6], off: t.grid, unknown: t.axis };
    var cats = daily.map(function (d) { var p = WA.time.parts(WA.time.localDayStart(d.date) + 12 * 3600000); return d.date.slice(5) + ' ' + DOW[p.dow]; });
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    function render(params, api) {
      var s = api.value(0), e = api.value(1), y = api.value(2);
      var p0 = api.coord([s, y]), p1 = api.coord([e, y]), hgt = api.size([0, 1])[1] * 0.68;
      return { type: 'rect', shape: { x: p0[0], y: p0[1] - hgt / 2, width: Math.max(p1[0] - p0[0], 1), height: hgt, r: 2 }, style: api.style() };
    }
    var series = STATES.map(function (s) {
      var st = s[0], itemStyle = { color: colors[st] };
      if (st === 'unknown') itemStyle.decal = { symbol: 'rect', dashArrayX: [1, 0], dashArrayY: [2, 4], rotation: Math.PI / 4, color: t.ink2 };
      return { type: 'custom', name: s[1], renderItem: render, itemStyle: itemStyle, encode: { x: [0, 1], y: 2 }, z: 3,
        data: rows.filter(function (r) { return r.state === st; }).map(function (r) { return { value: [r.h0, r.h1, r.day, r.t0, r.t1, st] }; }) };
    });
    var areas = ah.start < ah.end ? [[{ xAxis: ah.start }, { xAxis: ah.end }]] : [[{ xAxis: ah.start }, { xAxis: 24 }], [{ xAxis: 0 }, { xAxis: ah.end }]];
    series.push({ type: 'scatter', name: 'Learned active hours', data: [], silent: true, tooltip: { show: false }, z: 1,
      markArea: { silent: true, z: 1, itemStyle: { color: t.band, borderColor: t.accent, borderType: 'dashed', borderWidth: 1 },
        label: { show: true, position: 'insideTop', color: t.ink2, fontSize: 11, formatter: 'Learned active hours' }, data: areas } });
    return Object.assign(base, {
      legend: { data: STATES.map(function (s) { return s[1]; }).concat(['Learned active hours']), top: 0, textStyle: { color: t.ink2 }, itemWidth: 14, itemHeight: 10, inactiveColor: t.axis },
      grid: { left: 84, right: 20, top: 34, bottom: 28 },
      xAxis: { type: 'value', min: 0, max: 24, interval: 2, axisLabel: { color: t.ink2, formatter: function (v) { return hh(v); } }, axisLine: ax.axisLine, splitLine: ax.splitLine },
      yAxis: { type: 'category', data: cats, inverse: true, axisLabel: { color: t.ink2 }, axisLine: { show: false }, axisTick: { show: false } },
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) {
        if (p.seriesType !== 'custom') return '';
        var v = p.data.value;
        return WA.charts.tip(p.seriesName + ' – ' + cats[v[2]], [{ label: 'From', value: WA.time.fmt(v[3], 'time') }, { label: 'To', value: WA.time.fmt(v[4], 'time') },
          { label: 'Duration', value: WA.fmt.duration((v[4] - v[3]) / 1000) }], null);
      } }),
      series: series
    });
  }

  // Foreground time needs SRUM (elevated collection). Without it, rank and draw by launch count instead.
  function appsMetric() {
    var hasFg = WA.data.activity.top_apps.some(function (a) { return a.foreground_seconds != null && a.foreground_seconds > 0; });
    return hasFg ? { key: 'foreground_seconds', label: 'foreground time', fmt: WA.fmt.duration, axis: function (v) { return Math.round(v / 3600) + ' h'; } }
      : { key: 'launches', label: 'launches', fmt: WA.fmt.num, axis: function (v) { return WA.fmt.num(v); } };
  }

  function appsOption(t) {
    var m = appsMetric();
    var apps = WA.data.activity.top_apps.slice().sort(function (a, b) { return (b[m.key] || 0) - (a[m.key] || 0); }).slice(0, 15);
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    return Object.assign(base, {
      grid: { left: 130, right: 70, top: 8, bottom: 28 },
      xAxis: { type: 'value', minInterval: m.key === 'launches' ? 1 : null, axisLabel: { color: t.ink2, formatter: m.axis }, axisLine: ax.axisLine, splitLine: ax.splitLine },
      yAxis: { type: 'category', data: apps.map(function (a) { return a.app; }), inverse: true, axisLabel: { color: t.ink2, width: 118, overflow: 'truncate' }, axisLine: { lineStyle: { color: t.axis } }, axisTick: { show: false } },
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) {
        var a = apps[p.dataIndex];
        return WA.charts.tip(a.app, [{ label: 'Foreground', value: a.foreground_seconds == null ? '— (needs SRUM)' : WA.fmt.duration(a.foreground_seconds) }, { label: 'Launches', value: WA.fmt.num(a.launches) }, { label: 'Source', value: a.source }]);
      } }),
      series: [{ type: 'bar', data: apps.map(function (a) { return a[m.key] || 0; }), barWidth: 12, itemStyle: { color: t.series[0], borderRadius: [0, 4, 4, 0] },
        label: { show: true, position: 'right', color: t.ink, formatter: function (p) { return m.fmt(p.value); } } }]
    });
  }

  WA.registerView({
    id: 'pattern', title: 'Pattern of life',
    render: function (c, d) {
      var a = d.activity, ah = a.active_hours;
      c.appendChild(WA.h('p', { class: 'view-note', text: 'What normal use looks like on this host. Active hours were ' + (ah.source === 'learned' ? 'learned from the data (smallest band covering ' + Math.round(ah.coverage * 100) + '% of activity)' : 'fixed by configuration') + ': ' + hh(ah.start) + '–' + hh(ah.end) + ' host local time. Activity outside that band is what the detectors treat as unusual.' }));
      var heat = WA.h('div', { class: 'chart', style: { height: '300px' }, role: 'img', 'aria-label': 'Heatmap of average active minutes by weekday and hour' });
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Weekly rhythm' }), WA.h('div', { class: 'sub', text: 'Average active minutes per hour of the week; dashed box marks the learned active hours.' }), heat));
      WA.charts.mount(heat, heatOption);

      var gh = Math.max(220, a.daily.length * 24 + 80);
      var gantt = WA.h('div', { class: 'chart', style: { height: gh + 'px' }, role: 'img', 'aria-label': 'Daily session timeline' });
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Daily sessions' }), WA.h('div', { class: 'sub', text: 'One row per local day: when the machine was in use, locked, asleep or off. Hover a bar for exact times.' }), gantt));
      WA.charts.mount(gantt, ganttOption);

      var off = WA.offHoursMinutes(a.daily, ah).filter(function (r) { return r.off > 0; });
      if (off.length) {
        var tb = WA.table.create({ label: 'Activity outside learned hours', filter: false, counterLabel: 'days', rowHeight: 26, maxHeight: 200,
          columns: [{ key: 'date', title: 'Local date', width: 120, get: function (r) { return r.date; } },
            { key: 'off', title: 'Active minutes outside learned hours', width: 260, align: 'right', get: function (r) { return r.off; } },
            { key: 'active', title: 'Total active minutes', width: 170, align: 'right', get: function (r) { return r.active; } }],
          rows: off, defaultSort: { key: 'off', dir: 'desc' } });
        c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Use outside the learned hours' }), WA.h('div', { class: 'sub', text: 'Days with any active time outside ' + hh(ah.start) + '–' + hh(ah.end) + '.' }), tb.el));
      }

      var apps = WA.h('div', { class: 'chart', style: { height: Math.max(160, Math.min(15, a.top_apps.length) * 26 + 40) + 'px' }, role: 'img', 'aria-label': 'Top applications by ' + appsMetric().label });
      var nets = WA.table.create({ label: 'Networks', filter: false, counterLabel: 'networks', maxHeight: 300,
        columns: [{ key: 'name', title: 'Network', width: 180, grow: true, get: function (n) { return n.name; } },
          { key: 'kind', title: 'Kind', width: 80, get: function (n) { return n.kind; } },
          { key: 'first', title: 'First seen', width: 140, get: function (n) { return WA.time.parse(n.first_seen_utc); }, text: function (n) { return WA.time.fmtIso(n.first_seen_utc); } },
          { key: 'last', title: 'Last seen', width: 140, get: function (n) { return WA.time.parse(n.last_seen_utc); }, text: function (n) { return WA.time.fmtIso(n.last_seen_utc); } },
          { key: 'connects', title: 'Connects', width: 90, align: 'right', get: function (n) { return n.connects; } }],
        rows: a.networks, defaultSort: { key: 'connects', dir: 'desc' } });
      c.appendChild(WA.h('div', { class: 'grid two' },
        WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Top applications' }), WA.h('div', { class: 'sub', text: appsMetric().key === 'launches' ? 'Launch count (foreground time needs SRUM, which an elevated collection provides).' : 'Foreground time (source: SRUM, events or prefetch, shown on hover).' }), apps),
        WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Networks' }), WA.h('div', { class: 'sub', text: 'Networks this host has joined.' }), nets.el)));
      WA.charts.mount(apps, appsOption);
    }
  });
})(window);
