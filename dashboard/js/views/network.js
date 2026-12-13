/* Network: egress per app, hourly egress, destinations, ingress surface (listeners, firewall allow rules, inbound events),
 * network context timeline and firewall changes. Uses data.network. The global time range filters everything that carries
 * timestamps (overlap of first/last seen, or t); severity and category filters do not apply to this view.
 * egress_hourly is null when SRUM was unavailable (unelevated collection): a note names the missing capability instead of a chart. */
(function (global) {
  'use strict';
  var WA = global.WA, X = WA.viewUtil, TOP = 15;
  var S = null;   // per-render state

  function visApps() { var tr = WA.state.timeRange; return S.apps.filter(function (a) { return X.overlap(a.first_seen_utc, a.last_seen_utc, tr); }); }
  function visDest() {
    var tr = WA.state.timeRange, on = S.tog.active();
    return S.dest.filter(function (x) { return X.overlap(x.first_seen_utc, x.last_seen_utc, tr) && (!on.isnew || x.new_in_detection); });
  }
  function visT(list) { var tr = WA.state.timeRange; return list.filter(function (x) { return X.inRange(WA.time.parse(x.t), tr); }); }

  // ------------------------------------------------------------ egress by app
  function barOption(t) {
    var apps = visApps().slice().sort(function (a, b) { return b.bytes_sent - a.bytes_sent; }).slice(0, TOP);
    // label with the program name (full path in the tooltip): long paths truncate to the same prefix
    var names = apps.map(function (a) { return (a.new_in_detection ? '★ ' : '') + String(a.app).split('\\').pop(); });
    var base = WA.charts.base(t), ax = WA.charts.axisStyle(t);
    function fmtTip(ps) {
      var p = ps[0], a = apps[p.dataIndex];
      return WA.charts.tip(a.app, [{ label: 'Sent', value: WA.fmt.bytes(a.bytes_sent), color: t.series[0] }, { label: 'Received', value: WA.fmt.bytes(a.bytes_recv), color: t.series[1] },
        { label: 'First seen', value: WA.time.fmtIso(a.first_seen_utc) }, { label: 'Last seen', value: WA.time.fmtIso(a.last_seen_utc) }], a.new_in_detection ? 'New in detection' : null);
    }
    return Object.assign(base, {
      grid: { left: 150, right: 24, top: 36, bottom: 26 },
      legend: { show: true, top: 4, left: 150, textStyle: { color: t.ink }, itemWidth: 12, itemHeight: 12, icon: 'roundRect' },
      tooltip: Object.assign(base.tooltip, { trigger: 'axis', axisPointer: { type: 'shadow', shadowStyle: { color: t.band } }, formatter: fmtTip }),
      xAxis: { type: 'value', axisLine: ax.axisLine, splitLine: ax.splitLine, axisLabel: { color: t.ink2, formatter: function (v) { return WA.fmt.bytes(v); } } },
      yAxis: { type: 'category', inverse: true, data: names, axisLine: ax.axisLine, axisTick: { show: false }, axisLabel: { color: t.ink, width: 138, overflow: 'truncate' } },
      series: [
        { type: 'bar', name: 'Sent', data: apps.map(function (a) { return a.bytes_sent; }), barMaxWidth: 12, barGap: '20%', itemStyle: { color: t.series[0], borderRadius: [0, 4, 4, 0] } },
        { type: 'bar', name: 'Received', data: apps.map(function (a) { return a.bytes_recv; }), barMaxWidth: 12, itemStyle: { color: t.series[1], borderRadius: [0, 4, 4, 0] } }
      ]
    });
  }

  function egressCard(d) {
    var N = d.network, card = X.card('Egress by app', 'Top ' + TOP + ' apps by bytes sent, received alongside (same axis). ★ marks apps first seen in the detection window. Source: SRUM.');
    if (!N.egress_by_app.length) { card.appendChild(X.empty('No per-app network usage in this export.', srumNote(d) || 'Per-app usage comes from SRUM.')); return card; }
    var h = Math.min(TOP, N.egress_by_app.length) * 38 + 70;
    var el = X.chartBox(h, 'Bytes sent and received by the top applications');
    card.appendChild(el);
    S.mounts.push(function () { S.barH = WA.charts.mount(el, barOption); });
    S.appTable = WA.table.create({ label: 'Egress by app', counterLabel: 'apps', maxHeight: 360, rows: visApps(), defaultSort: { key: 'sent', dir: 'desc' }, emptyText: 'No apps in the selected time range.',
      onRowClick: function (a) { X.openFor([a.app], a.app); },
      columns: [{ key: 'app', title: 'App', width: 240, get: function (a) { return a.app; },
          render: function (cell, a) { cell.appendChild(WA.h('span', { text: String(a.app).split('\\').pop(), title: a.app })); } },
        { key: 'sent', title: 'Sent', width: 100, align: 'right', get: function (a) { return a.bytes_sent; }, text: function (a) { return X.bytes(a.bytes_sent); } },
        { key: 'recv', title: 'Received', width: 100, align: 'right', get: function (a) { return a.bytes_recv; }, text: function (a) { return X.bytes(a.bytes_recv); } },
        X.timeCol('first', 'First seen', 'first_seen_utc'), X.timeCol('last', 'Last seen', 'last_seen_utc'),
        { key: 'new', title: 'New', width: 90, get: function (a) { return a.new_in_detection ? 1 : 0; }, text: function (a) { return a.new_in_detection ? 'new' : ''; },
          render: function (cell, a) { if (a.new_in_detection) cell.appendChild(X.FLAG.isnew()); } }] });
    card.appendChild(WA.h('div', { class: 'vx-gap' }));
    card.appendChild(S.appTable.el);
    return card;
  }

  // ------------------------------------------------------------ hourly egress
  function srumNote(d) {
    var cap = (d.capabilities.items || []).filter(function (i) { return i.key === 'srum'; })[0];
    var elev = d.capabilities.elevated;
    return 'Missing capability: SRUM (System Resource Usage Monitor)' + (cap ? ' is ' + cap.status + ' (' + cap.detail + ')' : '') + '. ' +
      (elev ? '' : 'This collection ran without administrator rights, and the SRUM database can only be read elevated. ') + 'Re-run the collector as administrator to get hourly and per-app bytes.';
  }
  function hourlyPoints() {
    var H = WA.data.network.egress_hourly, t0 = WA.time.parse(H.start_utc), tr = WA.state.timeRange, out = { sent: [], recv: [] };
    for (var i = 0; i < H.hours; i++) {
      var ms = t0 + i * 3600000;
      if (!X.inRange(ms, tr)) continue;
      out.sent.push([ms, H.sent[i] || 0]); out.recv.push([ms, H.recv[i] || 0]);
    }
    return out;
  }
  function hourlyOption(t) {
    var pts = hourlyPoints(), rg = X.dataRange(WA.state.timeRange), base = WA.charts.base(t), ax = WA.charts.axisStyle(t);
    function line(name, color, data) {
      return { type: 'line', name: name, data: data, showSymbol: false, symbolSize: 8, lineStyle: { width: 2, color: color }, itemStyle: { color: color, borderColor: t.surface, borderWidth: 2 },
        areaStyle: { color: color, opacity: 0.16 }, emphasis: { focus: 'series' } };
    }
    return Object.assign(base, {
      grid: { left: 70, right: 24, top: 36, bottom: 30 },
      legend: { show: true, top: 4, left: 70, textStyle: { color: t.ink }, itemWidth: 14, itemHeight: 3 },
      tooltip: Object.assign(base.tooltip, { trigger: 'axis', axisPointer: { type: 'line', lineStyle: { color: t.axis } }, formatter: function (ps) {
        if (!ps.length) return '';
        return WA.charts.tip(WA.time.fmt(ps[0].value[0], 'dt') + ' (host local)', ps.map(function (p) { return { label: p.seriesName, value: WA.fmt.bytes(p.value[1]), color: p.color }; }));
      } }),
      xAxis: X.timeAxis(t, rg[0], rg[1]),
      yAxis: { type: 'value', axisLine: { show: false }, splitLine: ax.splitLine, axisLabel: { color: t.ink2, formatter: function (v) { return WA.fmt.bytes(v); } } },
      series: [line('Sent', t.series[0], pts.sent), line('Received', t.series[1], pts.recv)]
    });
  }
  function hourlyCard(d) {
    var H = d.network.egress_hourly, card = X.card('Egress over time (hourly)', 'Bytes sent and received per hour, all apps. Hours are shown in host local time.');
    if (!H) {
      card.appendChild(WA.h('div', { class: 'vx-note vx-note-warn', role: 'note' }, WA.h('b', { text: '⚠ Hourly egress unavailable. ' }), srumNote(d)));
      return card;
    }
    if (!H.hours || !(H.sent || []).length) { card.appendChild(X.empty('The hourly egress series is empty.')); return card; }
    var el = X.chartBox(280, 'Hourly bytes sent and received');
    card.appendChild(el);
    S.mounts.push(function () { S.hourH = WA.charts.mount(el, hourlyOption); });
    return card;
  }

  // ------------------------------------------------------------ destinations
  function destCard(d) {
    var card = X.card('Destinations', 'Remote hosts and addresses contacted. ' + X.clickHint);
    if (!S.dest.length) { card.appendChild(X.empty('No destinations in this export.', 'Destinations come from DNS client logs, BITS, firewall or Sysmon network events.')); return card; }
    S.tog = X.toggles([{ id: 'isnew', label: 'New' }], refresh);
    S.destTable = WA.table.create({ label: 'Destinations', counterLabel: 'destinations', maxHeight: 460, rows: visDest(), defaultSort: { key: 'count', dir: 'desc' }, emptyText: 'No destinations match.',
      onRowClick: function (x) { X.openFor([x.dest, x.app], x.dest); },
      columns: [{ key: 'dest', title: 'Destination', width: 300, get: function (x) { return x.dest; } },
        { key: 'port', title: 'Port', width: 60, align: 'right', get: function (x) { return x.port; }, text: function (x) { return x.port === null ? '—' : String(x.port); } },
        { key: 'protocol', title: 'Proto', width: 64, get: function (x) { return x.protocol; }, text: function (x) { return x.protocol || '—'; } },
        { key: 'app', title: 'App', width: 160, get: function (x) { return x.app; }, text: function (x) { return x.app || '—'; } },
        { key: 'count', title: 'Count', width: 70, align: 'right', get: function (x) { return x.count; }, text: function (x) { return X.num(x.count); } },
        X.timeCol('first', 'First seen', 'first_seen_utc'), X.timeCol('last', 'Last seen', 'last_seen_utc'),
        { key: 'sources', title: 'Sources', width: 120, get: function (x) { return X.list(x.sources); } },
        { key: 'new', title: 'New', width: 90, get: function (x) { return x.new_in_detection ? 1 : 0; }, text: function (x) { return x.new_in_detection ? 'new' : ''; },
          render: function (cell, x) { if (x.new_in_detection) cell.appendChild(X.FLAG.isnew()); } }] });
    card.appendChild(WA.h('div', { class: 'toolbar' }, S.tog.el));
    card.appendChild(S.destTable.el);
    return card;
  }

  // ------------------------------------------------------------ ingress surface
  function ingressCards(d) {
    var g = d.network.ingress, out = [];
    var exposed = g.listeners.filter(function (l) { return l.exposed; }).length;
    var lc = X.card('Listening ports', exposed + ' of ' + g.listeners.length + ' listeners are exposed (bound to a non-loopback address). Exposed and unsigned listeners, and binaries in user-writable paths, are labelled.');
    if (!g.listeners.length) lc.appendChild(X.empty('No listeners recorded.', 'The listener snapshot (Get-NetTCPConnection / netstat) was not collected.'));
    else {
      S.lisTable = WA.table.create({ label: 'Listeners', counterLabel: 'listeners', maxHeight: 340, rows: g.listeners, defaultSort: { key: 'exposed', dir: 'desc' },
        onRowClick: function (l) { X.openFor([l.process, l.path, String(l.port)], l.process); },
        columns: [{ key: 'exposed', title: 'Exposure', width: 110, get: function (l) { return l.exposed ? 1 : 0; }, text: function (l) { return l.exposed ? 'exposed' : 'local only'; },
          render: function (cell, l) { if (l.exposed) cell.appendChild(X.FLAG.exposed()); else cell.appendChild(WA.h('span', { class: 'vx-unk', text: '○ local only' })); } },
        { key: 'protocol', title: 'Proto', width: 60, get: function (l) { return l.protocol; } },
        { key: 'address', title: 'Address', width: 130, get: function (l) { return l.address; } },
        { key: 'port', title: 'Port', width: 64, align: 'right', get: function (l) { return l.port; } },
        { key: 'process', title: 'Process', width: 170, get: function (l) { return l.process; }, text: function (l) { return l.process || '—'; } },
        { key: 'pid', title: 'PID', width: 60, align: 'right', get: function (l) { return l.pid; } },
        { key: 'signed', title: 'Signature', width: 120, get: function (l) { return X.signGet(l.signed); }, text: function (l) { return X.signText(l.signed); }, render: function (cell, l) { X.signCell(cell, l.signed, null); } },
        { key: 'flags', title: 'Path', width: 380, grow: true, get: function (l) { return l.path; }, text: function (l) { return l.path || ''; },
          render: function (cell, l) {
            if (X.isWritable(l.path)) cell.appendChild(X.FLAG.writable());
            cell.appendChild(WA.h('span', { text: l.path || '—', title: l.path || '' }));
          } }] });
      lc.appendChild(S.lisTable.el);
    }
    out.push(lc);
    var fc = X.card('Firewall allow rules', 'Enabled inbound allow rules. Broad rules (any remote address, any profile, program in a user-writable path) are worth a look.');
    if (!g.firewall_allow.length) fc.appendChild(X.empty('No firewall allow rules recorded.'));
    else {
      S.fwTable = WA.table.create({ label: 'Firewall allow rules', counterLabel: 'rules', maxHeight: 320, rows: g.firewall_allow, defaultSort: { key: 'name', dir: 'asc' },
        onRowClick: function (r) { X.openFor([r.name, r.program], r.name); },
        columns: [{ key: 'name', title: 'Rule', width: 260, get: function (r) { return r.name; } },
          { key: 'program', title: 'Program', width: 300, get: function (r) { return r.program; }, text: function (r) { return r.program || r.service || '—'; },
            render: function (cell, r) { if (X.isWritable(r.program)) cell.appendChild(X.FLAG.writable()); cell.appendChild(WA.h('span', { text: r.program || r.service || '—', title: r.program || '' })); } },
          { key: 'protocol', title: 'Proto', width: 64, get: function (r) { return r.protocol; } },
          { key: 'local_port', title: 'Local port', width: 100, get: function (r) { return r.local_port; } },
          { key: 'remote_address', title: 'Remote', width: 130, get: function (r) { return r.remote_address; } },
          { key: 'profile', title: 'Profile', width: 90, get: function (r) { return r.profile; } }] });
      fc.appendChild(S.fwTable.el);
    }
    out.push(fc);
    var ic = X.card('Inbound events', 'Remote logons and inbound connections seen in the logs (RDP, WinRM, SMB, network logons, WFP).');
    S.inbound = g.inbound_events;
    if (!S.inbound.length) ic.appendChild(X.empty('No inbound events in this export.'));
    else {
      S.inTable = WA.table.create({ label: 'Inbound events', counterLabel: 'events', maxHeight: 320, rows: visT(S.inbound), defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No inbound events in the selected time range.',
        onRowClick: function (e) { X.openFor([e.src], e.src || e.detail); },
        columns: [X.timeCol('t', 'Time (host local)', 't', 140), { key: 'kind', title: 'Kind', width: 110, get: function (e) { return e.kind; } },
          { key: 'src', title: 'Source', width: 160, get: function (e) { return e.src; }, text: function (e) { return e.src || '—'; } },
          { key: 'user', title: 'User', width: 170, get: function (e) { return e.user; }, text: function (e) { return e.user || '—'; } },
          { key: 'detail', title: 'Detail', width: 360, grow: true, get: function (e) { return e.detail; } }] });
      ic.appendChild(S.inTable.el);
    }
    out.push(ic);
    return out;
  }

  // ------------------------------------------------------------ context timeline
  function contextSpec() {
    var t = WA.charts.theme(), list = visT(S.ctx), kinds = ['wifi', 'wired', 'vpn', 'other'];
    var present = kinds.filter(function (k) { return S.ctx.some(function (c) { return c.kind === k; }); });
    function grp(ev, name, color, symbol) {
      return { name: name, color: color, symbol: symbol, size: 12, points: list.filter(function (c) { return c.event === ev; }).map(function (c) {
        var ms = WA.time.parse(c.t);
        return { t: ms, cat: c.kind, tip: WA.charts.tip(c.name, [{ label: 'Event', value: c.event }, { label: 'Network type', value: c.kind }, { label: 'Time', value: WA.time.fmt(ms, 'dts') }], c.detail) };
      }) };
    }
    return { cats: present, range: X.dataRange(WA.state.timeRange), groups: [grp('connect', 'Connect', t.series[0], 'triangle'), grp('disconnect', 'Disconnect', t.series[1], 'rect')] };
  }
  function contextCard(d) {
    var card = X.card('Network context', 'Connects and disconnects by network type over the window. Shape and colour both encode the event (triangle = connect, square = disconnect).');
    S.ctx = d.network.context;
    if (!S.ctx.length) { card.appendChild(X.empty('No network connect/disconnect events in this export.', 'These come from the NetworkProfile and WLAN operational logs.')); return card; }
    var nk = contextSpec().cats.length;
    var el = X.chartBox(nk * 44 + 80, 'Timeline of network connects and disconnects by network type');
    card.appendChild(el);
    S.mounts.push(function () { S.ctxH = X.scatterTimeline(el, contextSpec); });
    S.ctxTable = WA.table.create({ label: 'Network context events', counterLabel: 'events', maxHeight: 300, rows: visT(S.ctx), defaultSort: { key: 't', dir: 'desc' },
      emptyText: 'No events in the selected time range.',
      columns: [X.timeCol('t', 'Time (host local)', 't', 140), { key: 'event', title: 'Event', width: 100, get: function (c) { return c.event; },
        text: function (c) { return (c.event === 'connect' ? '▲ ' : '■ ') + c.event; } },
        { key: 'kind', title: 'Type', width: 80, get: function (c) { return c.kind; } },
        { key: 'name', title: 'Network', width: 360, grow: true, get: function (c) { return c.name; } },
        { key: 'detail', title: 'Detail', width: 220, get: function (c) { return c.detail; } }] });
    card.appendChild(WA.h('div', { class: 'vx-gap' }));
    card.appendChild(S.ctxTable.el);
    return card;
  }

  function fwChangeCard(d) {
    var card = X.card('Firewall changes', 'Rules and settings added, modified or deleted in the window. ' + X.clickHint);
    S.fwc = d.network.firewall_changes;
    if (!S.fwc.length) { card.appendChild(X.empty('No firewall changes recorded in the window.', 'If firewall auditing is off this is a blind spot, not proof that nothing changed.')); return card; }
    S.fwcTable = WA.table.create({ label: 'Firewall changes', counterLabel: 'changes', maxHeight: 300, rows: visT(S.fwc), defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No changes in the selected time range.',
      onRowClick: function (c) { X.openFor([c.rule, c.app], c.rule); },
      columns: [X.timeCol('t', 'Time (host local)', 't', 140), { key: 'action', title: 'Action', width: 90, get: function (c) { return c.action; } },
        { key: 'rule', title: 'Rule', width: 260, get: function (c) { return c.rule; } },
        { key: 'app', title: 'Application', width: 320, get: function (c) { return c.app; }, text: function (c) { return c.app || '—'; },
          render: function (cell, c) { if (X.isWritable(c.app)) cell.appendChild(X.FLAG.writable()); cell.appendChild(WA.h('span', { text: c.app || '—', title: c.app || '' })); } },
        { key: 'detail', title: 'Detail', width: 260, grow: true, get: function (c) { return c.detail; } }] });
    card.appendChild(S.fwcTable.el);
    return card;
  }

  function refresh() {
    if (!S) return;
    var tr = WA.state.timeRange;
    if (S.appTable) S.appTable.setRows(visApps());
    if (S.barH) S.barH.update();
    if (S.hourH) S.hourH.update();
    if (S.destTable) S.destTable.setRows(visDest());
    if (S.inTable) S.inTable.setRows(visT(S.inbound));
    if (S.ctxTable) S.ctxTable.setRows(visT(S.ctx));
    if (S.ctxH) S.ctxH.update();
    if (S.fwcTable) S.fwcTable.setRows(visT(S.fwc));
    if (S.rangeEl) S.rangeEl.textContent = X.rangeNote(tr);
  }

  function destroyAll() {
    if (!S) return;
    ['appTable', 'destTable', 'lisTable', 'fwTable', 'inTable', 'ctxTable', 'fwcTable'].forEach(function (k) { if (S[k]) S[k].destroy(); });
    S = null;
  }

  WA.registerView({
    id: 'network', title: 'Network',
    render: function (c, d) {
      destroyAll();
      var N = d.network;
      S = { mounts: [], apps: N.egress_by_app, dest: N.destinations, tog: { active: function () { return {}; } } };
      c.appendChild(WA.h('p', { class: 'view-note', text: 'What this machine sends out and what it lets in. Per-app and hourly bytes come from SRUM (elevated collection only); destinations from DNS, BITS and firewall events. The global time filter applies to every timestamped list; severity and category filters do not apply here.' }));
      S.rangeEl = WA.h('div', { class: 'vx-range', 'aria-live': 'polite' });
      c.appendChild(S.rangeEl);
      var sent = N.egress_by_app.reduce(function (a, x) { return a + (x.bytes_sent || 0); }, 0), recv = N.egress_by_app.reduce(function (a, x) { return a + (x.bytes_recv || 0); }, 0);
      var nd = N.destinations.filter(function (x) { return x.new_in_detection; }).length;
      var ex = N.ingress.listeners.filter(function (l) { return l.exposed; }), exu = ex.filter(function (l) { return l.signed === false; }).length;
      c.appendChild(WA.h('div', { class: 'kpis' }, X.tile('Total sent', N.egress_by_app.length ? WA.fmt.bytes(sent) : '—', N.egress_by_app.length + ' apps with usage data'),
        X.tile('Total received', N.egress_by_app.length ? WA.fmt.bytes(recv) : '—', 'all apps'),
        X.tile('New destinations', WA.fmt.num(nd), 'of ' + WA.fmt.num(N.destinations.length) + ' destinations'),
        X.tile('Exposed listeners', WA.fmt.num(ex.length), exu + ' unsigned')));
      c.appendChild(egressCard(d));
      c.appendChild(hourlyCard(d));
      c.appendChild(destCard(d));
      c.appendChild(WA.h('h3', { class: 'vx-section', text: 'Ingress surface' }));
      ingressCards(d).forEach(function (x) { c.appendChild(x); });
      c.appendChild(contextCard(d));
      c.appendChild(fwChangeCard(d));
      S.mounts.forEach(function (m) { m(); });   // charts need an attached, sized element
      refresh();
    },
    onState: function (st, patch) { if (patch && 'timeRange' in patch && S) refresh(); },
    dispose: destroyAll
  });
})(window);
