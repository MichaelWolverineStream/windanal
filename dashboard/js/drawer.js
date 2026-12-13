/* Slide-in detail drawer (findings and events).
 *   WA.drawer.openFinding(findingOrId)   WA.drawer.openEvent(rowIndex)   WA.drawer.close()
 * Requires #drawer and #drawer-scrim in index.html. All content is built with WA.h (textContent).
 * "Show in Event explorer" sets WA.state.explorerFilter = {keys:[...]} and navigates to #explorer.
 */
(function (global) {
  'use strict';
  var WA = global.WA, D = WA.drawer = { isOpen: false }, lastFocus = null, stack = [];

  function els() { return { box: document.getElementById('drawer'), scrim: document.getElementById('drawer-scrim') }; }

  function show(title, titleExtra, body, back) {
    var e = els();
    WA.clear(e.box);
    var closeBtn = WA.h('button', { class: 'btn small', type: 'button', 'aria-label': 'Close details', text: 'Close ✕', onclick: D.close });
    var head = WA.h('div', { class: 'drawer-head' },
      back ? WA.h('button', { class: 'btn small', type: 'button', text: '← Back', onclick: back }) : null,
      WA.h('h2', { text: title, id: 'drawer-title' }), titleExtra, closeBtn);
    e.box.appendChild(head);
    e.box.appendChild(WA.h('div', { class: 'drawer-body' }, body));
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

  D.close = function () {
    var e = els();
    if (!e.box) return;
    e.box.classList.remove('open');
    e.box.setAttribute('aria-hidden', 'true');
    e.scrim.hidden = true;
    D.isOpen = false; stack = [];
    if (lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (x) { /* ignore */ } }
  };

  function dl(pairs) {
    var d = WA.h('dl', { class: 'dl' });
    pairs.forEach(function (p) {
      if (p[1] === null || p[1] === undefined || p[1] === '') return;
      d.appendChild(WA.h('dt', { text: p[0] }));
      d.appendChild(WA.h('dd', null, typeof p[1] === 'object' ? p[1] : String(p[1])));
    });
    return d;
  }

  function span(f) {
    var a = WA.time.parse(f.t_start), b = WA.time.parse(f.t_end);
    if (a === null && b === null) return '';
    if (a === null) a = b; if (b === null) b = a;
    return a === b ? WA.time.fmt(a, 'dts') : WA.time.fmt(a, 'dts') + '  →  ' + WA.time.fmt(b, 'dts') + ' (' + WA.fmt.duration((b - a) / 1000) + ')';
  }

  D.openFinding = function (f) {
    if (typeof f === 'string') f = WA.findingsById[f];
    if (!f) return;
    var evKeys = [];
    var list = WA.h('ul', { class: 'ev-list' });
    f.evidence.forEach(function (ev) {
      var li = WA.h('li');
      if (ev.type === 'event') {
        var ix = WA.events.indexOfKey(ev.key);
        if (ix >= 0) {
          evKeys.push(ev.key);
          var r = WA.events.get(ix);
          li.appendChild(WA.h('button', { type: 'button', onclick: function () { D.openEvent(ix, function () { D.openFinding(f); }); } },
            WA.h('div', { class: 'ev-sum', text: r.summary || '(no summary)' }),
            WA.h('div', { class: 'ev-meta', text: WA.time.fmt(r.t, 'dts') + ' · ' + r.channel + ' · ID ' + r.event_id + ' · ' + r.levelName })));
        } else li.appendChild(WA.h('div', { class: 'ev-meta', text: 'Event ' + ev.key + ' (not present in this export)' }));
      } else if (ev.type === 'snapshot') {
        li.appendChild(WA.h('div', { class: 'ev-sum', text: 'Snapshot (state at collection time): ' + (ev.snapshot || '?') + ' → ' + ev.key }));
      } else {
        li.appendChild(WA.h('div', { class: 'ev-sum', text: 'SRUM record: ' + ev.key }));
      }
      list.appendChild(li);
    });
    var attack = WA.h('div', { class: 'attack' });
    if (f.attack && f.attack.length) f.attack.forEach(function (t) { attack.appendChild(WA.attackLink(t)); });
    else attack.appendChild(document.createTextNode('None mapped'));

    var body = WA.h('div', null,
      dl([['Severity', WA.sevChip(f.severity)], ['Score', String(Math.round(f.score)) + ' / 100'], ['Category', WA.CATEGORY_LABELS[f.category] || f.category],
        ['Rule', f.rule], ['Entity', f.entity], ['Time', span(f)], ['Occurrences', f.count], ['ID', f.id]]),
      WA.h('h4', { text: 'Why it was flagged' }), WA.h('p', { text: f.why }),
      WA.h('h4', { text: 'MITRE ATT&CK' }), attack,
      WA.h('h4', { text: 'Evidence (' + f.evidence.length + ')' }), list,
      evKeys.length ? WA.h('p', null, WA.h('button', { class: 'btn primary', type: 'button', text: 'Show in Event explorer', onclick: function () {
        WA.setState({ explorerFilter: { keys: evKeys } }); D.close(); WA.navigate('explorer');
      } })) : null);
    show(f.title, null, body);
  };

  D.openEvent = function (i, back) {
    var r = WA.events.get(i);
    if (!r) return;
    var fl = WA.h('span');
    (r.findings || []).forEach(function (id) {
      var f = WA.findingsById[id];
      fl.appendChild(WA.h('button', { class: 'btn small', type: 'button', style: { marginRight: '6px' }, text: id + (f ? ' – ' + f.title : ''),
        onclick: function () { D.openFinding(id); } }));
    });
    var body = WA.h('div', null,
      dl([['Time (host local)', WA.time.fmt(r.t, 'dts') + ' ' + WA.time.fmtOffset(WA.time.offsetAt(r.t))],
        ['Time (UTC)', new Date(r.t).toISOString()], ['Level', r.levelName + ' (' + r.level + ')'], ['Category', r.category + (r.subcategory ? ' / ' + r.subcategory : '')],
        ['Channel', r.channel], ['Provider', r.provider], ['Event ID', r.event_id], ['Record ID', r.record_id], ['Summary', r.summary],
        ['User', r.user], ['Image', r.image], ['Source', r.src], ['Destination', r.dst], ['Detail', r.detail], ['Key', r.key],
        ['Findings', r.findings && r.findings.length ? fl : null]]),
      WA.h('p', null, WA.h('button', { class: 'btn', type: 'button', text: 'Show in Event explorer', onclick: function () {
        WA.setState({ explorerFilter: { keys: [r.key] } }); D.close(); WA.navigate('explorer');
      } })));
    show('Event ' + r.event_id + ' – ' + (r.summary || r.provider), null, body, back);
  };

  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && D.isOpen) D.close(); });
  document.addEventListener('click', function (e) { if (e.target && e.target.id === 'drawer-scrim') D.close(); });
})(window);
