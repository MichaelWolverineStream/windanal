/* Reusable virtual-scrolling table (renders only the visible rows).
 *
 *   var t = WA.table.create({
 *     columns: [{ key:'t', title:'Time', width:140, grow:false, align:'right'|'left', sortable:true,
 *                 get: function (item) { return sortable/filterable raw value; },
 *                 text: function (item) { return display string (default String(get(item))); },
 *                 render: function (cellEl, item) { optional custom DOM, use WA.h / textContent only; } }],
 *     rows: [item, ...],            // items are arbitrary (objects, or row indices into WA.events)
 *     rowHeight: 28, maxHeight: 440,
 *     filter: true,                 // show the text filter input
 *     counterLabel: 'rows',         // "N of M rows"
 *     defaultSort: { key:'t', dir:'desc' },
 *     onRowClick: function (item) {},
 *     emptyText: 'No rows' });
 *   container.appendChild(t.el);  t.setRows(newItems);  t.destroy();
 *
 * Cells are filled with textContent (never innerHTML), so data strings are safe by construction.
 */
(function (global) {
  'use strict';
  var WA = global.WA;
  var OVERSCAN = 6;

  function create(opts) {
    var cols = opts.columns, rowH = opts.rowHeight || 28, headH = 30, maxH = opts.maxHeight || 440;
    var items = opts.rows || [], view = [], q = '', sort = opts.defaultSort || null, blobs = null, raf = 0, destroyed = false;
    var totalW = cols.reduce(function (a, c) { return a + (c.width || 120); }, 0);

    var counter = WA.h('span', { class: 'vt-count', 'aria-live': 'polite' });
    var input = opts.filter === false ? null : WA.h('input', { type: 'search', placeholder: 'Filter rows…', 'aria-label': 'Filter table rows' });
    var bar = WA.h('div', { class: 'vt-bar' }, input, counter);
    var head = WA.h('div', { class: 'vt-head', role: 'row', style: { minWidth: totalW + 'px', height: headH + 'px' } });
    var spacer = WA.h('div', { class: 'vt-spacer', style: { minWidth: totalW + 'px' } });
    var rowsEl = WA.h('div', { class: 'vt-rows', role: 'rowgroup', style: { minWidth: totalW + 'px' } });
    spacer.appendChild(rowsEl);
    var empty = WA.h('div', { class: 'vt-empty', text: opts.emptyText || 'No rows.', hidden: true });
    var scroll = WA.h('div', { class: 'vt-scroll', role: 'table', 'aria-label': opts.label || 'Data table', tabindex: '0' }, head, spacer, empty);
    var el = WA.h('div', { class: 'vt' }, bar, scroll);

    function cellStyle(c) { return { width: (c.width || 120) + 'px', flex: (c.grow ? '1 0 ' : '0 0 ') + (c.width || 120) + 'px' }; }
    function getv(c, it) { return c.get ? c.get(it) : (it && it[c.key]); }
    function textOf(c, it) {
      if (c.text) return c.text(it);
      var v = getv(c, it); return v === null || v === undefined ? '' : String(v);
    }

    function renderHead() {
      WA.clear(head);
      cols.forEach(function (c) {
        var sortable = c.sortable !== false;
        var b = WA.h(sortable ? 'button' : 'div', { class: 'vt-hcell' + (sortable ? ' sortable' : '') + (c.align === 'right' ? ' right' : ''),
          style: cellStyle(c), role: 'columnheader', type: sortable ? 'button' : null,
          'aria-sort': sort && sort.key === c.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : null });
        b.appendChild(document.createTextNode(c.title));
        if (sort && sort.key === c.key) b.appendChild(WA.h('span', { class: 'arrow', text: sort.dir === 'asc' ? '▲' : '▼' }));
        if (sortable) b.addEventListener('click', function () {
          sort = sort && sort.key === c.key ? { key: c.key, dir: sort.dir === 'asc' ? 'desc' : 'asc' } : { key: c.key, dir: 'asc' };
          renderHead(); recompute();
        });
        head.appendChild(b);
      });
    }

    function recompute() {
      var idx = [], i, n = items.length;
      if (q) {
        if (!blobs) blobs = items.map(function (it) {
          return cols.map(function (c) { return textOf(c, it); }).join('\u0001').toLowerCase();
        });
        for (i = 0; i < n; i++) if (blobs[i].indexOf(q) >= 0) idx.push(i);
      } else { for (i = 0; i < n; i++) idx.push(i); }
      if (sort) {
        var col = cols.filter(function (c) { return c.key === sort.key; })[0];
        if (col) {
          var vals = new Array(n), dir = sort.dir === 'asc' ? 1 : -1;
          idx.forEach(function (ix) { vals[ix] = getv(col, items[ix]); });
          idx.sort(function (a, b) {
            var x = vals[a], y = vals[b];
            var xn = x === null || x === undefined || x === '', yn = y === null || y === undefined || y === '';
            if (xn || yn) return xn && yn ? a - b : (xn ? 1 : -1);   // nulls always last
            var r = (typeof x === 'number' && typeof y === 'number') ? x - y : String(x).toLowerCase() < String(y).toLowerCase() ? -1 : String(x).toLowerCase() > String(y).toLowerCase() ? 1 : 0;
            return r ? r * dir : a - b;
          });
        }
      }
      view = idx;
      spacer.style.height = view.length * rowH + 'px';
      var h = Math.min(view.length * rowH + headH + 2, maxH);
      scroll.style.height = Math.max(h, headH + rowH * 2 + 2) + 'px';
      empty.hidden = view.length > 0;
      counter.textContent = view.length.toLocaleString('en-US') + ' of ' + items.length.toLocaleString('en-US') + ' ' + (opts.counterLabel || 'rows') +
        (opts.totalNote ? ' ' + opts.totalNote : '');
      scroll.setAttribute('aria-rowcount', String(view.length + 1));
      scroll.scrollTop = 0;
      paint();
    }

    function paint() {
      raf = 0;
      if (destroyed) return;
      var top = scroll.scrollTop, vh = scroll.clientHeight || maxH;
      var first = Math.max(0, Math.floor(top / rowH) - OVERSCAN), last = Math.min(view.length, Math.ceil((top + vh) / rowH) + OVERSCAN);
      rowsEl.style.top = first * rowH + 'px';
      WA.clear(rowsEl);
      var frag = document.createDocumentFragment();
      for (var r = first; r < last; r++) {
        var it = items[view[r]];
        var row = WA.h('div', { class: 'vt-row' + (opts.onRowClick ? ' clickable' : ''), role: 'row', 'aria-rowindex': r + 2,
          style: { height: rowH + 'px' }, tabindex: opts.onRowClick ? '0' : null });
        cols.forEach(function (c) {
          var cell = WA.h('div', { class: 'vt-cell' + (c.align === 'right' ? ' right' : ''), role: 'cell', style: cellStyle(c) });
          if (c.render) c.render(cell, it);
          else { var tx = textOf(c, it); cell.appendChild(WA.h('span', { text: tx, title: tx })); }
          row.appendChild(cell);
        });
        if (opts.onRowClick) {
          row.addEventListener('click', (function (item) { return function () { opts.onRowClick(item); }; })(it));
          row.addEventListener('keydown', (function (item) { return function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); opts.onRowClick(item); } }; })(it));
        }
        frag.appendChild(row);
      }
      rowsEl.appendChild(frag);
    }

    scroll.addEventListener('scroll', function () { if (!raf) raf = requestAnimationFrame(paint); });
    var timer = 0;
    if (input) input.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(function () { q = input.value.trim().toLowerCase(); recompute(); }, 120);
    });
    var ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(function () { if (!raf) raf = requestAnimationFrame(paint); }) : null;
    if (ro) ro.observe(scroll);

    renderHead();
    recompute();
    return {
      el: el,
      setRows: function (rows) { items = rows || []; blobs = null; recompute(); },
      getVisibleCount: function () { return view.length; },
      destroy: function () { destroyed = true; if (ro) ro.disconnect(); clearTimeout(timer); }
    };
  }
  WA.table = { create: create };

  /** Standard columns for tables whose items are row indices into WA.events. */
  WA.table.eventColumns = function () {
    var E = WA.events;
    return [
      { key: 't', title: 'Time (host local)', width: 150, get: function (i) { return E.value('t', i); }, text: function (i) { return WA.time.fmt(E.value('t', i), 'dts'); } },
      { key: 'level', title: 'Level', width: 76, get: function (i) { return E.value('level', i); }, text: function (i) { return WA.LEVEL_NAMES[E.value('level', i)] || ''; } },
      { key: 'category', title: 'Category', width: 120, get: function (i) { return E.value('category', i); },
        render: function (cell, i) {
          var c = E.value('category', i);
          cell.appendChild(WA.h('span', { class: 'cat-dot', style: { background: WA.catVar(c) }, 'aria-hidden': 'true' }));
          cell.appendChild(WA.h('span', { text: WA.CATEGORY_LABELS[c] || c }));
        } },
      { key: 'event_id', title: 'ID', width: 62, align: 'right', get: function (i) { return E.value('event_id', i); } },
      { key: 'channel', title: 'Channel', width: 170, get: function (i) { return E.value('channel', i); } },
      { key: 'summary', title: 'Summary', width: 420, grow: true, get: function (i) { return E.value('summary', i); } },
      { key: 'user', title: 'User', width: 130, get: function (i) { return E.value('user', i); } }
    ];
  };
})(window);
