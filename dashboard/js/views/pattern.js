/* Usual use: share of days with use per hour of the day (usual / sometimes / rarely), daily sessions with the
 * usual hours shaded, unusual times (off_hours_activity findings), top apps and networks. */
(function (global) {
  'use strict';
  var WA = global.WA;
  var DOW = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  var STATES = [['active', 'In use'], ['locked', 'Locked'], ['sleep', 'Asleep'], ['off', 'Off'], ['unknown', 'On, no sign of use']];

  function pad(n) { return n < 10 ? '0' + n : '' + n; }
  function hh(h) { return pad(h) + ':00'; }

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

  /** Bars: share of days with use in each local hour, coloured usual / sometimes / rarely. */
  function hoursOption(t) {
    var a = WA.data.activity, uh = a.usual_hours || {}, share = uh.share_by_hour || [], days = uh.days_by_hour || [];
    var hours = [], bars = [];
    for (var h = 0; h < 24; h++) {
      var cls = WA.inv.hourClass(h, a);
      hours.push(pad(h));
      bars.push({ value: Math.round((share[h] || 0) * 100), cls: cls,
        itemStyle: { color: cls === 'rare' ? t.axis : t.accent, opacity: cls === 'occasional' ? 0.45 : 1, borderRadius: [3, 3, 0, 0] } });
    }
    var ax = WA.charts.axisStyle(t), base = WA.charts.base(t);
    var word = { usual: 'usual', occasional: 'sometimes', rare: 'rarely' };
    return Object.assign(base, {
      grid: { left: 48, right: 16, top: 16, bottom: 40 },
      xAxis: { type: 'category', data: hours, axisLabel: { color: t.ink2 }, axisLine: ax.axisLine, axisTick: { show: false },
        name: 'hour of the day (local time)', nameLocation: 'middle', nameGap: 26, nameTextStyle: { color: t.ink2 } },
      yAxis: { type: 'value', max: 100, axisLabel: { color: t.ink2, formatter: '{value} %' }, axisLine: { show: false }, splitLine: ax.splitLine },
      tooltip: Object.assign(base.tooltip, { trigger: 'item', formatter: function (p) {
        return WA.charts.tip(hours[p.dataIndex] + ':00 – ' + (word[p.data.cls] || ''), [
          { label: 'Days with use in this hour', value: (days[p.dataIndex] || 0) + ' of ' + (uh.days_observed || 0) }]);
      } }),
      series: [{ type: 'bar', data: bars, barCategoryGap: '20%' }]
    });
  }

  function ganttOption(t) {
    var a = WA.data.activity, daily = a.daily;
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
    var areas = WA.fmt.hourRanges(WA.inv.usualHours(a)).reduce(function (out, r) {
      if (r[1] > r[0] || r[1] === 24) out.push([{ xAxis: r[0] }, { xAxis: r[1] || 24 }]);
      else { out.push([{ xAxis: r[0] }, { xAxis: 24 }]); if (r[1] > 0) out.push([{ xAxis: 0 }, { xAxis: r[1] }]); }
      return out;
    }, []);
    series.push({ type: 'scatter', name: 'Usual hours', data: [], silent: true, tooltip: { show: false }, z: 1,
      markArea: { silent: true, z: 1, itemStyle: { color: t.band, borderColor: t.accent, borderType: 'dashed', borderWidth: 1 },
        label: { show: false }, data: areas } });
    return Object.assign(base, {
      legend: { data: STATES.map(function (s) { return s[1]; }).concat(['Usual hours']), top: 0, textStyle: { color: t.ink2 }, itemWidth: 14, itemHeight: 10, inactiveColor: t.axis },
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

  function unusualTimes(c) {
    var found = (WA.data.findings || []).filter(function (f) { return f.rule === 'off_hours_activity'; })
      .sort(function (a, b) { return (WA.time.parse(b.t_start) || 0) - (WA.time.parse(a.t_start) || 0); });
    var sec = WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Use at unusual times' }));
    if (!found.length) {
      sec.appendChild(WA.h('p', { text: 'No use at hours when this PC is rarely used.' }));
    } else {
      var ul = WA.h('ul', { class: 's-findings' });
      found.forEach(function (f) {
        ul.appendChild(WA.h('li', null, WA.h('button', { class: 'linklike', type: 'button', onclick: function () { WA.drawer.openFinding(f); } },
          WA.time.fmtIso(f.t_start) + ' – ' + WA.time.fmtIso(f.t_end, 'time')), ' ', WA.sevChip(f.severity), WA.h('div', { class: 'muted', text: f.why })));
      });
      sec.appendChild(ul);
    }
    c.appendChild(sec);
  }

  WA.registerView({
    id: 'pattern', title: 'Usual use', filters: false,
    render: function (c, d) {
      var a = d.activity, uh = a.usual_hours, usual = WA.fmt.hourRangeText(WA.inv.usualHours(a));
      var intro;
      if (uh && uh.source === 'learned' && !uh.enough_data) intro = 'Only ' + uh.days_observed + ' days show use of this PC, too few to tell usual hours from unusual ones.';
      else if (uh && uh.source === 'fixed') intro = 'Usual hours are set in the settings: ' + usual + '.';
      else intro = 'Learned from ' + (uh ? uh.days_observed + ' days with use' : 'the logs') + ': this PC is usually used ' + (usual || 'at no particular time') +
        '. Use in hours marked "rarely" is what stands out.';
      c.appendChild(WA.h('p', { class: 'view-note', text: intro }));
      if (uh) {
        var hrs = WA.h('div', { class: 'chart', style: { height: '240px' }, role: 'img', 'aria-label': 'Share of days with use per hour of the day' });
        c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Hours of the day' }),
          WA.h('div', { class: 'sub', text: 'On how many of the days with use the PC was in use in each hour. Blue: usual. Pale: sometimes. Gray: rarely or never.' }), hrs));
        WA.charts.mount(hrs, hoursOption);
      }

      var gh = Math.max(220, a.daily.length * 24 + 80);
      var gantt = WA.h('div', { class: 'chart', style: { height: gh + 'px' }, role: 'img', 'aria-label': 'Daily session timeline' });
      c.appendChild(WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Day by day' }), WA.h('div', { class: 'sub', text: 'When the PC was in use, locked, asleep or off; usual hours are shaded. Hover a bar for exact times.' }), gantt));
      WA.charts.mount(gantt, ganttOption);

      unusualTimes(c);

      var apps = WA.h('div', { class: 'chart', style: { height: Math.max(160, Math.min(15, a.top_apps.length) * 26 + 40) + 'px' }, role: 'img', 'aria-label': 'Top applications by ' + appsMetric().label });
      var nets = WA.table.create({ label: 'Networks', filter: false, counterLabel: 'networks', maxHeight: 300,
        columns: [{ key: 'name', title: 'Network', width: 180, grow: true, get: function (n) { return n.name; } },
          { key: 'kind', title: 'Kind', width: 80, get: function (n) { return n.kind; } },
          { key: 'first', title: 'First seen', width: 140, get: function (n) { return WA.time.parse(n.first_seen_utc); }, text: function (n) { return WA.time.fmtIso(n.first_seen_utc); } },
          { key: 'last', title: 'Last seen', width: 140, get: function (n) { return WA.time.parse(n.last_seen_utc); }, text: function (n) { return WA.time.fmtIso(n.last_seen_utc); } },
          { key: 'connects', title: 'Connects', width: 90, align: 'right', get: function (n) { return n.connects; } }],
        rows: a.networks, defaultSort: { key: 'connects', dir: 'desc' } });
      c.appendChild(WA.h('div', { class: 'grid two' },
        WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Most used programs' }), WA.h('div', { class: 'sub', text: appsMetric().key === 'launches' ? 'How often each program was started (screen time needs the SRUM database, which an administrator collection provides).' : 'Time each program was in the foreground.' }), apps),
        WA.h('section', { class: 'card' }, WA.h('h3', { text: 'Networks' }), WA.h('div', { class: 'sub', text: 'Networks this PC has joined.' }), nets.el)));
      WA.charts.mount(apps, appsOption);
    }
  });
})(window);
