/* Services & persistence: service inventory (flags: user-writable path, unsigned), service changes over time, flapping
 * services, scheduled tasks (hidden / changed in window), autoruns (unsigned), installs and WMI subscriptions.
 * Uses data.services and data.persistence. The inventory, tasks, autoruns and WMI lists are snapshots, so the global time
 * range only filters the timestamped lists (service changes, installs); severity and category filters do not apply here. */
(function (global) {
  'use strict';
  var WA = global.WA, X = WA.viewUtil;
  var S = null;

  function visT(list) { var tr = WA.state.timeRange; return list.filter(function (x) { return X.inRange(WA.time.parse(x.t), tr); }); }
  function svcRows() {
    var on = S.tog.active();
    return S.inv.filter(function (s) { return (!on.unsigned || s.signed === false) && (!on.writable || s.user_writable_path) && (!on.running || /^running$/i.test(s.state || '')); });
  }

  // ------------------------------------------------------------ services
  function inventoryCard() {
    var card = X.card('Service inventory', 'All installed services. Services whose binary is in a user-writable path, and unsigned ones, are labelled. ' + X.clickHint);
    if (!S.inv.length) { card.appendChild(X.empty('No services in this export.', 'The services snapshot was not collected (see the Coverage view).')); return card; }
    S.tog = X.toggles([{ id: 'unsigned', label: 'Unsigned' }, { id: 'writable', label: 'User-writable path' }, { id: 'running', label: 'Running' }], refresh);
    S.invTable = WA.table.create({ label: 'Services', counterLabel: 'services', maxHeight: 480, rows: svcRows(), defaultSort: { key: 'flags', dir: 'desc' }, emptyText: 'No services match the filters.',
      onRowClick: function (s) { X.openFor([s.name, s.display_name, s.path], s.name); },
      columns: [{ key: 'name', title: 'Service', width: 170, get: function (s) { return s.name; }, render: function (cell, s) { cell.appendChild(WA.h('span', { class: 'vx-strong', text: s.name, title: s.name })); } },
        { key: 'flags', title: 'Flags', width: 250, get: function (s) { return (s.user_writable_path ? 2 : 0) + (s.signed === false ? 1 : 0); },
          text: function (s) { return (s.user_writable_path ? 'user-writable path ' : '') + (s.signed === false ? 'unsigned' : ''); },
          render: function (cell, s) { if (s.user_writable_path) cell.appendChild(X.FLAG.writable()); if (s.signed === false) cell.appendChild(X.FLAG.unsigned()); } },
        { key: 'display_name', title: 'Display name', width: 210, get: function (s) { return s.display_name; } },
        { key: 'state', title: 'State', width: 80, get: function (s) { return s.state; } },
        { key: 'start_mode', title: 'Start', width: 80, get: function (s) { return s.start_mode; } },
        { key: 'account', title: 'Account', width: 190, get: function (s) { return s.account; } },
        { key: 'signed', title: 'Signature', width: 190, get: function (s) { return X.signGet(s.signed) + ' ' + (s.signer || ''); }, text: function (s) { return X.signText(s.signed, s.signer); },
          render: function (cell, s) { X.signCell(cell, s.signed, s.signer); } },
        { key: 'path', title: 'Path / command line', width: 460, grow: true, get: function (s) { return s.path; } }] });
    card.appendChild(WA.h('div', { class: 'toolbar' }, S.tog.el));
    card.appendChild(S.invTable.el);
    return card;
  }

  function changesSpec() {
    var t = WA.charts.theme(), list = visT(S.changes), kinds = ['installed', 'start_type', 'failure', 'state'];
    var cats = kinds.filter(function (k) { return S.changes.some(function (c) { return c.kind === k; }); });
    var groups = ['high', 'medium', 'low', 'info'].map(function (sev) {
      var st = X.sevStyle(t, sev);
      return { name: WA.SEVERITY_GLYPH[sev] + ' ' + WA.SEVERITY_WORDS[sev], color: st.color, symbol: st.symbol, hollow: st.hollow, size: sev === 'high' ? 14 : 11,
        points: list.filter(function (c) { return c.severity === sev; }).map(function (c) {
          var ms = WA.time.parse(c.t);
          return { t: ms, cat: c.kind, tip: WA.charts.tip(c.service, [{ label: 'Change', value: c.kind }, { label: 'Severity', value: c.severity }, { label: 'Time', value: WA.time.fmt(ms, 'dts') }], c.detail) };
        }) };
    }).filter(function (g) { return S.changes.some(function (c) { return WA.SEVERITY_GLYPH[c.severity] + ' ' + c.severity === g.name; }); });
    return { cats: cats, groups: groups, range: X.dataRange(WA.state.timeRange) };
  }
  function changesCard() {
    var card = X.card('Service changes over time', 'Installs, start-type changes, failures and state changes. Shape, colour and legend text encode severity. ' + X.clickHint);
    if (!S.changes.length) { card.appendChild(X.empty('No service changes recorded in the window.', 'Service install/change events (System 7045, 7040, 7034...) were not present, or the log did not cover the window.')); return card; }
    var el = X.chartBox(Math.max(1, changesSpec().cats.length) * 40 + 90, 'Timeline of service changes by kind');
    card.appendChild(el);
    S.mounts.push(function () { S.chgH = X.scatterTimeline(el, changesSpec); });
    S.chgTable = WA.table.create({ label: 'Service changes', counterLabel: 'changes', maxHeight: 320, rows: visT(S.changes), defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No changes in the selected time range.',
      onRowClick: function (c) { X.openFor([c.service], c.service); },
      columns: [X.timeCol('t', 'Time (host local)', 't', 140),
        { key: 'severity', title: 'Severity', width: 100, get: function (c) { return WA.SEVERITY_RANK[c.severity]; }, render: function (cell, c) { cell.appendChild(WA.sevChip(c.severity)); }, text: function (c) { return c.severity; } },
        { key: 'kind', title: 'Change', width: 100, get: function (c) { return c.kind; } },
        { key: 'service', title: 'Service', width: 200, get: function (c) { return c.service; } },
        { key: 'detail', title: 'Detail', width: 420, grow: true, get: function (c) { return c.detail; } }] });
    card.appendChild(WA.h('div', { class: 'vx-gap' }));
    card.appendChild(S.chgTable.el);
    return card;
  }

  function flappingCard() {
    var card = X.card('Flapping services', 'Services that changed state repeatedly or failed. The bar scales with state changes.');
    if (!S.flap.length) { card.appendChild(X.empty('No flapping services detected.')); return card; }
    var max = Math.max.apply(null, S.flap.map(function (f) { return f.state_changes; }).concat([1]));
    S.flapTable = WA.table.create({ label: 'Flapping services', counterLabel: 'services', maxHeight: 260, rows: S.flap, defaultSort: { key: 'state_changes', dir: 'desc' },
      onRowClick: function (f) { X.openFor([f.service], f.service); },
      columns: [{ key: 'service', title: 'Service', width: 240, get: function (f) { return f.service; } },
        { key: 'state_changes', title: 'State changes', width: 260, get: function (f) { return f.state_changes; }, text: function (f) { return String(f.state_changes); },
          render: function (cell, f) {
            cell.appendChild(WA.h('span', { class: 'vx-bar', style: { width: Math.max(3, Math.round(f.state_changes / max * 150)) + 'px' }, 'aria-hidden': 'true' }));
            cell.appendChild(WA.h('span', { text: ' ' + f.state_changes }));
          } },
        { key: 'failures', title: 'Failures', width: 100, align: 'right', get: function (f) { return f.failures; } }] });
    card.appendChild(S.flapTable.el);
    return card;
  }

  // ------------------------------------------------------------ persistence
  function tasksCard() {
    var card = X.card('Scheduled tasks', 'Hidden tasks and tasks changed inside the window are labelled; actions that run from a user-writable path too. ' + X.clickHint);
    if (!S.tasks.length) { card.appendChild(X.empty('No scheduled tasks in this export.', 'The scheduled-task snapshot was not collected.')); return card; }
    S.taskTog = X.toggles([{ id: 'hidden', label: 'Hidden' }, { id: 'changed', label: 'Changed in window' }], function () { S.taskTable.setRows(taskRows()); });
    S.taskTable = WA.table.create({ label: 'Scheduled tasks', counterLabel: 'tasks', maxHeight: 440, rows: taskRows(), defaultSort: { key: 'flags', dir: 'desc' }, emptyText: 'No tasks match the filters.',
      onRowClick: function (k) { X.openFor([k.path, k.actions], k.path); },
      columns: [{ key: 'path', title: 'Task', width: 300, get: function (k) { return k.path; } },
        { key: 'flags', title: 'Flags', width: 210, get: function (k) { return (k.hidden ? 2 : 0) + (k.changed_in_window ? 1 : 0); }, text: function (k) { return (k.hidden ? 'hidden ' : '') + (k.changed_in_window ? 'changed' : ''); },
          render: function (cell, k) { if (k.hidden) cell.appendChild(X.FLAG.hidden()); if (k.changed_in_window) cell.appendChild(X.FLAG.changed()); } },
        { key: 'state', title: 'State', width: 80, get: function (k) { return k.state; } },
        { key: 'author', title: 'Author', width: 130, get: function (k) { return k.author; }, text: function (k) { return k.author || '—'; } },
        { key: 'triggers', title: 'Triggers', width: 140, get: function (k) { return k.triggers; } },
        X.timeCol('last_run', 'Last run', 'last_run_utc', 132),
        { key: 'last_result', title: 'Result', width: 90, align: 'right', get: function (k) { return k.last_result; }, text: function (k) { return k.last_result === null ? '—' : String(k.last_result); } },
        { key: 'actions', title: 'Actions', width: 480, grow: true, get: function (k) { return k.actions; },
          render: function (cell, k) { if (X.isWritable(k.actions)) cell.appendChild(X.FLAG.writable()); cell.appendChild(WA.h('span', { text: k.actions || '', title: k.actions || '' })); } }] });
    card.appendChild(WA.h('div', { class: 'toolbar' }, S.taskTog.el));
    card.appendChild(S.taskTable.el);
    return card;
  }
  function taskRows() {
    var on = S.taskTog ? S.taskTog.active() : {};
    return S.tasks.filter(function (k) { return (!on.hidden || k.hidden) && (!on.changed || k.changed_in_window); });
  }

  function autorunsCard() {
    var card = X.card('Autoruns', 'Run keys, startup folders and similar autostart locations. Unsigned entries and commands in user-writable paths are labelled.');
    if (!S.auto.length) { card.appendChild(X.empty('No autorun entries in this export.', 'The autoruns snapshot was not collected.')); return card; }
    S.autoTable = WA.table.create({ label: 'Autoruns', counterLabel: 'entries', maxHeight: 340, rows: S.auto, defaultSort: { key: 'signed', dir: 'asc' },
      onRowClick: function (a) { X.openFor([a.name, a.command], a.name); },
      columns: [{ key: 'name', title: 'Name', width: 180, get: function (a) { return a.name; } },
        { key: 'signed', title: 'Signature', width: 190, get: function (a) { return X.signGet(a.signed) + ' ' + (a.signer || ''); }, text: function (a) { return X.signText(a.signed, a.signer); }, render: function (cell, a) { X.signCell(cell, a.signed, a.signer); } },
        { key: 'location', title: 'Location', width: 380, get: function (a) { return a.location; } },
        { key: 'command', title: 'Command', width: 460, grow: true, get: function (a) { return a.command; },
          render: function (cell, a) { if (X.isWritable(a.command)) cell.appendChild(X.FLAG.writable()); cell.appendChild(WA.h('span', { text: a.command || '', title: a.command || '' })); } }] });
    card.appendChild(S.autoTable.el);
    return card;
  }

  function installsSpec() {
    var t = WA.charts.theme(), list = visT(S.inst), kinds = ['msi_install', 'msi_uninstall', 'appx', 'driver', 'update', 'other'];
    var cats = kinds.filter(function (k) { return S.inst.some(function (c) { return c.kind === k; }); });
    return { cats: cats, range: X.dataRange(WA.state.timeRange), groups: [{ name: 'Install', color: t.series[2], symbol: 'circle', size: 11, points: list.map(function (c) {
      var ms = WA.time.parse(c.t);
      return { t: ms, cat: c.kind, tip: WA.charts.tip(c.name, [{ label: 'Kind', value: c.kind }, { label: 'Version', value: c.version || '—' }, { label: 'Publisher', value: c.publisher || '—' },
        { label: 'Time', value: WA.time.fmt(ms, 'dts') }], c.detail) };
    }) }] };
  }
  function installsCard() {
    var card = X.card('Installs and updates', 'Software, driver and update installs and removals in the window (MSI, AppX, drivers, Windows Update).');
    if (!S.inst.length) { card.appendChild(X.empty('No installs recorded in the window.')); return card; }
    var el = X.chartBox(installsSpec().cats.length * 38 + 80, 'Timeline of installs by kind');
    card.appendChild(el);
    S.mounts.push(function () { S.instH = X.scatterTimeline(el, installsSpec); });
    S.instTable = WA.table.create({ label: 'Installs', counterLabel: 'installs', maxHeight: 320, rows: visT(S.inst), defaultSort: { key: 't', dir: 'desc' }, emptyText: 'No installs in the selected time range.',
      onRowClick: function (i) { X.openFor([i.name], i.name); },
      columns: [X.timeCol('t', 'Time (host local)', 't', 140), { key: 'kind', title: 'Kind', width: 110, get: function (i) { return i.kind; } },
        { key: 'name', title: 'Name', width: 300, get: function (i) { return i.name; } },
        { key: 'version', title: 'Version', width: 100, get: function (i) { return i.version; }, text: function (i) { return i.version || '—'; } },
        { key: 'publisher', title: 'Publisher', width: 200, get: function (i) { return i.publisher; }, text: function (i) { return i.publisher || '—'; } },
        { key: 'detail', title: 'Detail', width: 300, grow: true, get: function (i) { return i.detail; } }] });
    card.appendChild(WA.h('div', { class: 'vx-gap' }));
    card.appendChild(S.instTable.el);
    return card;
  }

  function wmiCard() {
    var card = X.card('WMI event subscriptions', 'Permanent WMI subscriptions (filter + consumer + binding) are a classic fileless persistence mechanism. A clean host normally has only a few built-in filters; consumers and bindings deserve scrutiny.');
    if (!S.wmi.length) { card.appendChild(X.empty('No WMI subscriptions found.', 'None present, or the WMI snapshot was not collected.')); return card; }
    S.wmiTable = WA.table.create({ label: 'WMI subscriptions', counterLabel: 'items', maxHeight: 280, rows: S.wmi, defaultSort: { key: 'kind', dir: 'asc' },
      onRowClick: function (w) { X.openFor([w.name], w.name); },
      columns: [{ key: 'kind', title: 'Kind', width: 150, get: function (w) { return w.kind; },
        render: function (cell, w) { if (w.kind === 'consumer' || w.kind === 'binding') cell.appendChild(X.flag('warn', '⚠', w.kind, 'Consumers and bindings make a subscription actionable')); else cell.appendChild(WA.h('span', { text: w.kind })); } },
        { key: 'name', title: 'Name', width: 300, get: function (w) { return w.name; } },
        { key: 'detail', title: 'Detail', width: 560, grow: true, get: function (w) { return w.detail; } }] });
    card.appendChild(S.wmiTable.el);
    return card;
  }

  function refresh() {
    if (!S) return;
    if (S.invTable) S.invTable.setRows(svcRows());
    if (S.chgTable) S.chgTable.setRows(visT(S.changes));
    if (S.chgH) S.chgH.update();
    if (S.instTable) S.instTable.setRows(visT(S.inst));
    if (S.instH) S.instH.update();
    if (S.rangeEl) S.rangeEl.textContent = X.rangeNote(WA.state.timeRange);
  }
  function destroyAll() {
    if (!S) return;
    ['invTable', 'chgTable', 'flapTable', 'taskTable', 'autoTable', 'instTable', 'wmiTable'].forEach(function (k) { if (S[k]) S[k].destroy(); });
    S = null;
  }

  WA.registerView({
    id: 'services', title: 'Autostart & services',
    render: function (c, d) {
      destroyAll();
      var V = d.services, P = d.persistence;
      S = { mounts: [], inv: V.inventory, changes: V.changes, flap: V.flapping, tasks: P.tasks, auto: P.autoruns, inst: P.installs, wmi: P.wmi, tog: { active: function () { return {}; } } };
      c.appendChild(WA.h('p', { class: 'view-note', text: 'Where software can start itself: services, scheduled tasks, autoruns and WMI subscriptions, plus what was installed. Inventories are snapshots of the current state; the global time filter only applies to the timestamped lists (service changes, installs). Severity and category filters do not apply here.' }));
      S.rangeEl = WA.h('div', { class: 'vx-range', 'aria-live': 'polite' });
      c.appendChild(S.rangeEl);
      var risky = V.inventory.filter(function (s) { return s.user_writable_path || s.signed === false; }).length;
      var hid = P.tasks.filter(function (k) { return k.hidden; }).length, chg = P.tasks.filter(function (k) { return k.changed_in_window; }).length;
      var uau = P.autoruns.filter(function (a) { return a.signed === false; }).length;
      c.appendChild(WA.h('div', { class: 'kpis' },
        X.tile('Services', WA.fmt.num(V.inventory.length), V.inventory.filter(function (s) { return /^running$/i.test(s.state || ''); }).length + ' running'),
        X.tile('Unsigned or user-writable', WA.fmt.num(risky), 'services worth checking'),
        X.tile('Scheduled tasks', WA.fmt.num(P.tasks.length), hid + ' hidden, ' + chg + ' changed in window'),
        X.tile('Autoruns', WA.fmt.num(P.autoruns.length), uau + ' unsigned')));
      c.appendChild(WA.h('h3', { class: 'vx-section', text: 'Services' }));
      c.appendChild(inventoryCard());
      c.appendChild(changesCard());
      c.appendChild(flappingCard());
      c.appendChild(WA.h('h3', { class: 'vx-section', text: 'Persistence' }));
      c.appendChild(tasksCard());
      c.appendChild(autorunsCard());
      c.appendChild(installsCard());
      c.appendChild(wmiCard());
      S.mounts.forEach(function (m) { m(); });   // charts need an attached, sized element
      refresh();
    },
    onState: function (st, patch) { if (patch && 'timeRange' in patch && S) refresh(); },
    dispose: destroyAll
  });
})(window);
