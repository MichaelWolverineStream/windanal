/* Overview: KPI tiles, capability/coverage banner, top findings (the full queue is the Findings view). */
(function (global) {
  'use strict';
  var WA = global.WA, listHost = null, countEl = null, chipHost = null;

  function tile(label, value, sub, unit) {
    return WA.h('div', { class: 'tile' }, WA.h('div', { class: 'k', text: label }),
      WA.h('div', { class: 'v' }, value, unit ? WA.h('span', { class: 'u', text: ' ' + unit }) : null), WA.h('div', { class: 's', text: sub || ' ' }));
  }

  function kpiTiles(d) {
    var k = d.kpis, f = k.findings, ft = f.high + f.medium + f.low + f.info;
    return WA.h('div', { class: 'kpis' },
      tile('Events analysed', WA.fmt.num(k.events_total), WA.fmt.num(d.events.included) + ' rows in this export'),
      tile('Findings', WA.fmt.num(ft), f.high + ' high · ' + f.medium + ' medium · ' + f.low + ' low · ' + f.info + ' info'),
      tile('Critical + error events', WA.fmt.num(k.events_critical + k.events_error), k.events_critical + ' critical · ' + k.events_error + ' error · ' + WA.fmt.num(k.events_warning) + ' warning'),
      tile('Programs seen', WA.fmt.num(k.programs_unique), 'unique images'),
      tile('Destinations', WA.fmt.num(k.destinations_unique), 'unique hosts / IPs'),
      tile('Sign-ins', WA.fmt.num(k.sessions), 'sessions started at this PC'),
      tile('Uptime', k.uptime_pct === null ? '–' : k.uptime_pct.toFixed(1), 'share of window powered on', k.uptime_pct === null ? '' : '%'),
      tile('Channels collected', WA.fmt.num(k.channels_collected), k.channels_denied + ' denied · ' + k.channels_disabled + ' disabled'));
  }

  function capBanner(d) {
    var items = d.capabilities.items, bad = items.filter(function (i) { return i.status !== 'ok'; });
    bad.sort(function (a, b) { return (a.status === 'missing' ? 0 : 1) - (b.status === 'missing' ? 0 : 1); });
    var ok = items.filter(function (i) { return i.status === 'ok'; });
    var card = WA.h('section', { class: 'card caps' + (bad.length ? '' : ' ok'), 'aria-label': 'Telemetry coverage' });
    card.appendChild(WA.h('h3', { text: bad.length ? 'Data coverage: ' + bad.length + ' of ' + items.length + ' telemetry sources are limited or missing' : 'Data coverage: all ' + items.length + ' telemetry sources available' }));
    card.appendChild(WA.h('div', { class: 'sub' }, 'Missing data is not evidence that nothing happened. Charts and findings only reflect what was logged. ',
      WA.h('a', { href: '#coverage', text: 'See per-channel coverage' }), '. ',
      d.capabilities.elevated ? '' : 'The collection was not elevated, which limits several sources.'));
    var list = WA.h('div', { class: 'cap-list' });
    bad.forEach(function (c) {
      list.appendChild(WA.h('div', { class: 'cap' }, WA.statusChip(c.status),
        WA.h('div', null, WA.h('div', { class: 't', text: c.label }), WA.h('div', { class: 'imp', text: 'Impact: ' + c.impact }), WA.h('div', { class: 'det', text: c.detail }))));
    });
    card.appendChild(list);
    if (ok.length) card.appendChild(WA.h('div', { class: 'cap-ok', text: '✓ Fully available: ' + ok.map(function (c) { return c.label; }).join(', ') }));
    return card;
  }

  function findingRow(f) {
    var a = WA.time.parse(f.t_start), st = WA.triage.get(f).status;
    var meta = [f.entity, WA.CATEGORY_LABELS[f.category] || f.category, a === null ? null : WA.time.fmt(a, 'dt'),
      f.attack && f.attack.length ? f.attack.join(', ') : null, f.count > 1 ? f.count + ' items' : null].filter(Boolean).join(' · ');
    return WA.h('li', null, WA.h('button', { class: 'frow', type: 'button', onclick: function () { WA.drawer.openFinding(f); } },
      WA.sevChip(f.severity),
      WA.h('div', null, WA.h('div', { class: 'ttl', text: f.title }), WA.h('div', { class: 'meta', text: meta })),
      WA.h('div', { class: 'score', text: (st !== 'new' ? WA.triage.glyph(st) + ' ' + WA.triage.label(st) + ' · ' : '') + 'score ' + Math.round(f.score) })));
  }

  var LIMIT = 10;
  function renderChips() {
    WA.clear(chipHost);
    var all = WA.data.findings, counts = {};
    WA.SEVERITIES.forEach(function (s) { counts[s] = all.filter(function (f) { return f.severity === s; }).length; });
    var sel = WA.state.severities;
    WA.SEVERITIES.forEach(function (s) {
      chipHost.appendChild(WA.h('button', { class: 'chip sev-' + s, type: 'button', 'aria-pressed': String(!sel.length || sel.indexOf(s) >= 0),
        onclick: function () { var n = sel.slice(), i = n.indexOf(s); if (i >= 0) n.splice(i, 1); else n.push(s); WA.setState({ severities: n }); } },
      WA.SEVERITY_GLYPH[s] + ' ' + WA.SEVERITY_WORDS[s] + ' (' + counts[s] + ')'));
    });
  }
  function renderList() {
    var all = WA.data.findings.slice().sort(function (a, b) { return b.score - a.score; });
    var shown = WA.filterFindings(all, WA.state), c = WA.triage.counts(all);
    countEl.textContent = shown.length + ' of ' + all.length + ' findings · ' + c.reviewed + ' reviewed';
    WA.clear(listHost);
    if (!shown.length) { listHost.appendChild(WA.h('li', { class: 'vt-empty', text: all.length ? 'No findings match the current filters.' : 'No findings were produced for this window.' })); return; }
    shown.slice(0, LIMIT).forEach(function (f) { listHost.appendChild(findingRow(f)); });
    if (shown.length > LIMIT) listHost.appendChild(WA.h('li', { class: 'vt-empty' }, 'Top ' + LIMIT + ' by score. ',
      WA.h('a', { href: '#findings', text: 'Open the Findings view' }), ' to search, group and triage all ' + shown.length + '.'));
  }

  WA.registerView({
    id: 'overview', title: 'Key figures',
    render: function (c, d) {
      c.appendChild(kpiTiles(d));
      c.appendChild(capBanner(d));
      chipHost = WA.h('span', { style: { display: 'inline-flex', gap: '6px', flexWrap: 'wrap' } });
      countEl = WA.h('span', { class: 'vt-count', 'aria-live': 'polite' });
      listHost = WA.h('ul', { class: 'flist' });
      c.appendChild(WA.h('section', { class: 'card', 'aria-label': 'Findings' },
        WA.h('h3', { text: 'Top findings by score' }),
        WA.h('div', { class: 'sub' }, 'Click a finding for its evidence, context and process tree. Filter by severity here or in the global filter bar. ',
          WA.h('a', { href: '#findings', text: 'Findings view' }), ' for the full triage queue.'),
        WA.h('div', { class: 'toolbar' }, chipHost, countEl), listHost));
      renderChips(); renderList();
    },
    onState: function () { if (listHost && listHost.isConnected) { renderChips(); renderList(); } }
  });
  WA.on('triage', function () { if (listHost && listHost.isConnected) renderList(); });
})(window);
