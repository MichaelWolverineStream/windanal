/* Summary: the plain-language start page (dashboard_data.summary, schema 2).
 * How the PC is normally used, what stood out (grouped, with why it might be fine and what to check),
 * what windanal itself did and what the report cannot see. Everything else lives under "Details".
 */
(function (global) {
  'use strict';
  var WA = global.WA;
  var LEVEL_SEV = { check: 'high', look: 'medium', routine: 'low', info: 'info' };

  function levelChip(level, text) {
    var sev = LEVEL_SEV[level] || 'info';
    return WA.h('span', { class: 'chip sev-' + sev }, (WA.SEVERITY_GLYPH[sev] || '') + ' ' + (text || WA.SEVERITY_WORDS[sev]));
  }

  /** 24 cells, one per local hour: usual / occasional / rare, with the share of days in the tooltip. */
  function hourStrip(uh) {
    if (!uh || !uh.share_by_hour) return null;
    var strip = WA.h('div', { class: 'hour-strip', role: 'img', 'aria-label': 'Usual hours: ' + (WA.fmt.hourRangeText(uh.usual) || 'none') });
    for (var h = 0; h < 24; h++) {
      var cls = uh.usual.indexOf(h) >= 0 ? 'usual' : uh.rare.indexOf(h) >= 0 ? 'rare' : 'occasional';
      var share = uh.share_by_hour[h] || 0, days = (uh.days_by_hour || [])[h] || 0;
      strip.appendChild(WA.h('div', { class: 'hs-cell hs-' + cls, title: (h < 10 ? '0' : '') + h + ':00 – in use on ' + days + ' of ' + uh.days_observed + ' days' },
        WA.h('div', { class: 'hs-bar', style: { height: Math.max(4, Math.round(share * 100)) + '%' } })));
    }
    var axis = WA.h('div', { class: 'hs-axis' });
    [0, 6, 12, 18, 24].forEach(function (x) { axis.appendChild(WA.h('span', { style: { left: (x / 24 * 100) + '%' }, text: (x < 10 ? '0' : '') + x + ':00' })); });
    var key = WA.h('div', { class: 'legend' },
      WA.h('span', null, WA.h('span', { class: 'hs-key hs-usual' }), 'usual'),
      WA.h('span', null, WA.h('span', { class: 'hs-key hs-occasional' }), 'sometimes'),
      WA.h('span', null, WA.h('span', { class: 'hs-key hs-rare' }), 'rarely or never'));
    return WA.h('div', { class: 'hs-wrap' }, strip, axis, key);
  }

  function findingLink(fid) {
    var f = WA.findingsById[fid];
    if (!f) return null;
    var t = WA.time.parse(f.t_start);
    return WA.h('li', null, WA.h('button', { class: 'linklike', type: 'button', onclick: function () { WA.drawer.openFinding(f); } },
      f.title), t === null ? null : WA.h('span', { class: 'muted', text: ' · ' + WA.time.fmt(t, 'dt') }));
  }

  function itemCard(it) {
    var card = WA.h('article', { class: 'card s-item s-' + it.level });
    card.appendChild(WA.h('div', { class: 's-item-head' }, levelChip(it.level, it.level_text), WA.h('h4', { text: it.title }),
      it.when ? WA.h('span', { class: 'muted', text: it.when }) : null));
    card.appendChild(WA.h('p', { class: 's-what', text: it.what }));
    var facts = [];
    if (it.started_by) facts.push(WA.h('span', null, 'Started by ', WA.h('b', { text: it.started_by })));
    if (it.seen) facts.push(WA.h('span', { text: it.seen }));
    if (facts.length) card.appendChild(WA.h('p', { class: 's-facts' }, facts.reduce(function (a, x, i) { if (i) a.push(' · '); a.push(x); return a; }, [])));
    var grid = WA.h('div', { class: 's-explain' });
    if (it.why) grid.appendChild(WA.h('div', null, WA.h('div', { class: 's-h', text: 'Why it can matter' }), WA.h('p', { text: it.why })));
    if (it.fine) grid.appendChild(WA.h('div', null, WA.h('div', { class: 's-h', text: 'Often harmless because' }), WA.h('p', { text: it.fine })));
    if (it.check && it.check.length) {
      var ul = WA.h('ul');
      it.check.forEach(function (c) { ul.appendChild(WA.h('li', { text: c })); });
      grid.appendChild(WA.h('div', null, WA.h('div', { class: 's-h', text: 'What to check' }), ul));
    }
    card.appendChild(grid);
    var ids = (it.findings || []).filter(function (id) { return WA.findingsById[id]; });
    if (ids.length === 1) {
      card.appendChild(WA.h('div', { class: 's-actions' }, WA.h('button', { class: 'btn small', type: 'button', text: 'Show the details',
        onclick: function () { WA.drawer.openFinding(WA.findingsById[ids[0]]); } })));
    } else if (ids.length > 1) {
      var list = WA.h('ul', { class: 's-findings' });
      ids.forEach(function (id) { var li = findingLink(id); if (li) list.appendChild(li); });
      card.appendChild(WA.h('details', { class: 's-actions' }, WA.h('summary', { text: 'Show the ' + ids.length + ' items' }), list));
    }
    return card;
  }

  function periodText(d) {
    var w = WA.windowMs();
    return WA.time.fmt(w.start, 'date') + ' to ' + WA.time.fmt(w.end, 'date') + ' (' + Math.round(d.window.days || (w.end - w.start) / 864e5) + ' days)';
  }

  function legacy(c) {
    c.appendChild(WA.h('div', { class: 'card' }, WA.h('p', { text: 'This data file was made by an older version of windanal and has no summary page. ' +
      'Run the analysis again to get one, or use the views under Details.' }),
      WA.h('a', { href: '#overview', text: 'Open Key figures' })));
  }

  function render(c, d) {
    var s = d.summary;
    if (!s) { legacy(c); return; }
    var important = s.items.filter(function (i) { return i.level === 'check' || i.level === 'look'; });
    var routine = s.items.filter(function (i) { return i.level === 'routine'; });

    c.appendChild(WA.h('section', { class: 'card s-head', 'aria-label': 'In short' },
      WA.h('p', { class: 's-period', text: 'Report for ' + d.host.name + ', ' + periodText(d) + '.' }),
      WA.h('h3', { class: 's-headline', text: s.headline }),
      WA.h('p', { class: 'muted', text: 'This is a starting point for spotting what is unusual on this PC, not a verdict. ' +
        'Most things listed here turn out to be harmless; the notes say why and what to look at.' })));

    var use = WA.h('section', { class: 'card', 'aria-label': 'Normal use' }, WA.h('h3', { text: 'How this PC is normally used' }));
    s.usual_use.sentences.forEach(function (t) { use.appendChild(WA.h('p', { text: t })); });
    var strip = hourStrip(d.activity.usual_hours);
    if (strip) use.appendChild(WA.h('div', null, WA.h('div', { class: 's-h', text: 'Share of days with use, per hour of the day' }), strip));
    use.appendChild(WA.h('a', { href: '#pattern', text: 'More about usual use →' }));
    c.appendChild(use);

    var stood = WA.h('section', { 'aria-label': 'What stood out' }, WA.h('h3', { class: 's-section', text: 'What stood out' }));
    if (!important.length) stood.appendChild(WA.h('p', { class: 'card', text: 'Nothing needs a closer look.' }));
    important.forEach(function (it) { stood.appendChild(itemCard(it)); });
    if (routine.length) {
      var box = WA.h('details', { class: 's-routine' }, WA.h('summary', null, levelChip('routine'), ' ' + routine.length + ' more ' +
        (routine.length === 1 ? 'thing that is' : 'things that are') + ' probably routine'));
      routine.forEach(function (it) { box.appendChild(itemCard(it)); });
      stood.appendChild(box);
    }
    var hid = s.hidden || {}, notes = [];
    if (hid.regular) notes.push(hid.regular + ' regular background ' + (hid.regular === 1 ? 'activity' : 'activities') + ' (seen on many days since the start)');
    if (hid.for_reference) notes.push(hid.for_reference + ' minor ' + (hid.for_reference === 1 ? 'note' : 'notes'));
    var more = (hid.more_important || 0) + (hid.more_routine || 0);
    if (more) notes.push(more + ' further ' + (more === 1 ? 'item' : 'items') + ' of the kinds above');
    if (notes.length) stood.appendChild(WA.h('p', { class: 'muted' }, 'Not listed here: ' + notes.join(', ') + '. ',
      WA.h('a', { href: '#findings', text: 'All findings' }), ' has everything.'));
    c.appendChild(stood);

    if (s.windanal) c.appendChild(WA.h('section', { class: 'card s-quiet', 'aria-label': 'windanal itself' },
      WA.h('h3', { text: 'windanal itself' }), WA.h('p', { text: s.windanal.text })));

    var blind = WA.h('section', { class: 'card', 'aria-label': 'Blind spots' }, WA.h('h3', { text: 'What this report cannot see' }));
    if (s.blind_spots.length) {
      var ul = WA.h('ul');
      s.blind_spots.forEach(function (b) { ul.appendChild(WA.h('li', { text: b })); });
      blind.appendChild(ul);
    } else blind.appendChild(WA.h('p', { text: 'All the usual sources were available.' }));
    blind.appendChild(WA.h('p', { class: 'muted' }, 'Missing data is not proof that nothing happened. ', WA.h('a', { href: '#coverage', text: 'What was logged' })));
    c.appendChild(blind);

    var g = d.glossary || {}, terms = Object.keys(g);
    if (terms.length) {
      var dl = WA.h('dl', { class: 's-glossary' });
      terms.forEach(function (t) { dl.appendChild(WA.h('dt', { text: t })); dl.appendChild(WA.h('dd', { text: g[t] })); });
      c.appendChild(WA.h('details', { class: 'card' }, WA.h('summary', { text: 'Words used in this report' }), dl));
    }
  }

  WA.registerView({ id: 'summary', title: 'Summary', filters: false, render: render });
})(window);
