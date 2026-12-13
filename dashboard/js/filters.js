/* Global filter bar (#filterbar). Edits WA.state: timeRange (set by the timeline brush), categories, severities.
 * Empty categories/severities mean "all". Views react via WA.on('state') / view.onState.
 */
(function (global) {
  'use strict';
  var WA = global.WA, F = WA.filters = {};
  var trEl, catBtn, catPop, sevWrap, resetBtn, catBoxes = {};

  function toggle(list, v) { var i = list.indexOf(v); var n = list.slice(); if (i >= 0) n.splice(i, 1); else n.push(v); return n; }

  F.mount = function (bar) {
    WA.clear(bar);
    bar.appendChild(WA.h('span', { class: 'lbl', text: 'Filters' }));
    trEl = WA.h('span', { class: 'lbl' });
    bar.appendChild(trEl);

    catBtn = WA.h('button', { class: 'btn small', type: 'button', 'aria-haspopup': 'true', 'aria-expanded': 'false' });
    catPop = WA.h('div', { class: 'popover', hidden: true, role: 'group', 'aria-label': 'Categories' });
    WA.CATEGORIES.forEach(function (c) {
      var cb = WA.h('input', { type: 'checkbox', value: c });
      cb.addEventListener('change', function () { WA.setState({ categories: toggle(WA.state.categories, c) }); });
      catBoxes[c] = cb;
      catPop.appendChild(WA.h('label', null, cb, WA.h('span', { class: 'cat-dot', style: { background: WA.catVar(c) }, 'aria-hidden': 'true' }),
        WA.CATEGORY_LABELS[c]));
    });
    catPop.appendChild(WA.h('button', { class: 'btn small', type: 'button', text: 'Clear categories', style: { marginTop: '4px' },
      onclick: function () { WA.setState({ categories: [] }); } }));
    catBtn.addEventListener('click', function (e) {
      e.stopPropagation();
      var open = catPop.hidden;
      catPop.hidden = !open; catBtn.setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('click', function (e) {
      if (!catPop.hidden && !catPop.contains(e.target)) { catPop.hidden = true; catBtn.setAttribute('aria-expanded', 'false'); }
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !catPop.hidden) { catPop.hidden = true; catBtn.focus(); } });
    bar.appendChild(WA.h('span', { class: 'pop-wrap' }, catBtn, catPop));

    sevWrap = WA.h('span', { role: 'group', 'aria-label': 'Severity filter', style: { display: 'inline-flex', gap: '6px' } });
    WA.SEVERITIES.forEach(function (s) {
      var b = WA.h('button', { class: 'chip sev-' + s, type: 'button', dataset: { sev: s }, 'aria-pressed': 'true',
        onclick: function () { WA.setState({ severities: toggle(WA.state.severities, s) }); } }, WA.SEVERITY_GLYPH[s] + ' ' + s);
      sevWrap.appendChild(b);
    });
    bar.appendChild(sevWrap);
    resetBtn = WA.h('button', { class: 'btn small', type: 'button', text: 'Reset filters', onclick: WA.resetFilters });
    bar.appendChild(resetBtn);
    bar.appendChild(WA.h('span', { class: 'lbl', text: 'Time range, categories and severities apply to Overview, Findings, Timeline and event tables.' }));
    F.refresh();
  };

  F.refresh = function () {
    if (!trEl) return;
    var st = WA.state, tr = st.timeRange;
    WA.clear(trEl);
    if (tr) {
      trEl.appendChild(WA.h('span', { class: 'timerange' }, 'Time: ' + WA.time.fmt(tr[0], 'mdt') + ' → ' + WA.time.fmt(tr[1], 'mdt') + ' ',
        WA.h('button', { class: 'btn small', type: 'button', 'aria-label': 'Clear time range', text: '✕', onclick: function () { WA.setState({ timeRange: null }); } })));
    } else trEl.textContent = 'Time: all';
    catBtn.textContent = 'Categories: ' + (st.categories.length ? st.categories.length + ' selected' : 'all') + ' ▾';
    WA.CATEGORIES.forEach(function (c) { catBoxes[c].checked = st.categories.indexOf(c) >= 0; });
    Array.prototype.forEach.call(sevWrap.children, function (b) {
      b.setAttribute('aria-pressed', String(!st.severities.length || st.severities.indexOf(b.dataset.sev) >= 0));
    });
    var active = st.timeRange || st.categories.length || st.severities.length;
    resetBtn.disabled = !active;
  };
  WA.on('state', F.refresh);
  WA.on('data', F.refresh);
})(window);
