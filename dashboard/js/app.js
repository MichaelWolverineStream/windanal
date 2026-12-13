/* App bootstrap: header, nav, theme toggle, data file loading, empty state. Loaded last. */
(function (global) {
  'use strict';
  var WA = global.WA;
  // The simple start: summary and usual use. Everything else is "Details", for digging deeper.
  var NAV_MAIN = ['summary', 'pattern'];
  var NAV_DETAILS = ['findings', 'timeline', 'programs', 'network', 'services', 'auth', 'health', 'coverage', 'explorer', 'overview'];
  var loadError = null;

  // ---------------------------------------------------------------- theme
  function storedTheme() { try { return localStorage.getItem('windanal-theme'); } catch (e) { return null; } }
  function applyTheme(t) {
    if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
    updateThemeBtn();
    WA.emit('theme');
  }
  function effectiveTheme() {
    var t = document.documentElement.dataset.theme;
    return t || (global.matchMedia && global.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  }
  function updateThemeBtn() {
    var b = document.getElementById('theme-btn');
    if (b) b.textContent = effectiveTheme() === 'dark' ? '☾ Dark' : '☀ Light';
    if (b) b.setAttribute('aria-label', 'Switch to ' + (effectiveTheme() === 'dark' ? 'light' : 'dark') + ' theme');
  }
  var initial = storedTheme();
  if (initial === 'light' || initial === 'dark') document.documentElement.dataset.theme = initial;
  if (global.matchMedia) global.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function () {
    if (!storedTheme()) { updateThemeBtn(); WA.emit('theme'); }
  });

  // ---------------------------------------------------------------- header
  function metaItem(label, value, title) { return WA.h('div', { title: title || null }, label, WA.h('b', { text: value })); }
  function renderHeader() {
    var host = document.getElementById('host-slot'), meta = document.getElementById('meta-slot');
    WA.clear(host); WA.clear(meta);
    var d = WA.data;
    if (!d) { host.appendChild(WA.h('span', { class: 'host-name', text: 'No data loaded' })); return; }
    host.appendChild(WA.h('span', { class: 'host-name', text: d.host.name }));
    host.appendChild(WA.h('span', { class: 'host-sub', text: [d.host.os_caption, d.host.domain].filter(Boolean).join(' · ') }));
    var w = WA.windowMs();
    meta.appendChild(metaItem('Period', WA.time.fmt(w.start, 'date') + ' – ' + WA.time.fmt(w.end, 'date') + ' (' + d.window.days + ' days)',
      'Recent days compared with the earlier ones start ' + WA.time.fmt(w.baselineEnd) + '. Generated ' + WA.time.fmtIso(d.generated_utc) +
      ' by ' + d.generator.name + ' ' + d.generator.version + '.'));
    meta.appendChild(metaItem('Times shown in', WA.time.zoneLabel(w.end)));
  }

  // ---------------------------------------------------------------- nav
  function navLink(v, cur, cls) {
    return WA.h('a', { href: '#' + v.id, class: cls || null, 'aria-current': v.id === cur ? 'page' : null, dataset: { view: v.id } },
      v.navTitle || v.title, v.placeholder ? WA.h('span', { class: 'soon', text: 'soon' }) : null);
  }
  function renderNav() {
    var nav = document.getElementById('app-nav');
    WA.clear(nav);
    var cur = WA.currentId(), seen = {};
    var main = NAV_MAIN.map(WA.getView).filter(function (v) { return v && (v.id !== 'summary' || !WA.data || WA.data.summary); });
    var details = NAV_DETAILS.map(WA.getView).filter(Boolean);
    main.concat(details).forEach(function (v) { seen[v.id] = 1; });
    details = details.concat(WA.views.filter(function (v) { return !seen[v.id]; }));
    main.forEach(function (v) { nav.appendChild(navLink(v, cur)); });
    nav.appendChild(WA.h('div', { class: 'nav-sep', text: 'Details' }));
    details.forEach(function (v) { nav.appendChild(navLink(v, cur, 'nav-detail')); });
  }
  function markNav() {
    var cur = WA.currentId();
    Array.prototype.forEach.call(document.querySelectorAll('#app-nav a'), function (a) {
      if (a.dataset.view === cur) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
  }

  // ---------------------------------------------------------------- empty state / load errors
  function showEmpty() {
    var host = document.getElementById('view');
    WA.clear(host);
    host.appendChild(WA.h('div', { class: 'empty' },
      WA.h('h2', { text: 'No analysis data loaded' }),
      WA.h('p', { text: 'This dashboard shows data produced by the windanal analyzer. Generate it from a collection folder with:' }),
      WA.h('pre', null, WA.h('code', { text: 'python -m windanal analyze output\\<run>' })),
      WA.h('p', { text: 'The analyzer writes dashboard\\data\\dashboard_data.js next to this page; reload it afterwards. You can also open a dashboard_data.json (or .js) file from any run, including other hosts.' }),
      WA.h('button', { class: 'btn primary', type: 'button', text: 'Open data file…', onclick: function () { document.getElementById('file-input').click(); } })));
  }
  function showLoadError(msg) {
    var box = document.getElementById('load-error');
    WA.clear(box);
    if (msg) box.appendChild(WA.h('div', { class: 'errbox', role: 'alert', text: msg }));
  }

  function loadFromText(text, name) {
    var obj;
    try { obj = WA.parseDataText(text); } catch (e) { loadError = 'Could not parse "' + name + '": ' + e.message; showLoadError(loadError); return; }
    var r = WA.load(obj);
    if (!r.ok) { loadError = 'Cannot load "' + name + '": ' + r.error; showLoadError(loadError); return; }
    loadError = null; showLoadError(null);
  }

  function onData() {
    renderHeader();
    renderNav();
    document.title = (WA.data ? WA.data.host.name + ' – ' : '') + 'windanal';
    WA.mountView(WA.currentId());
  }

  // ---------------------------------------------------------------- boot
  function boot() {
    WA.filters.mount(document.getElementById('filterbar'));
    document.getElementById('theme-btn').addEventListener('click', function () {
      var next = effectiveTheme() === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem('windanal-theme', next); } catch (e) { /* ignore */ }
      applyTheme(next);
    });
    updateThemeBtn();
    var input = document.getElementById('file-input');
    document.getElementById('open-btn').addEventListener('click', function () { input.click(); });
    input.addEventListener('change', function () {
      var f = input.files && input.files[0];
      if (!f) return;
      var fr = new FileReader();
      fr.onload = function () { loadFromText(String(fr.result), f.name); input.value = ''; };
      fr.onerror = function () { showLoadError('Could not read "' + f.name + '".'); };
      fr.readAsText(f);
    });
    if (global.WINDANAL_DATA) {
      var r = WA.load(global.WINDANAL_DATA);
      if (!r.ok) { loadError = 'Embedded data rejected: ' + r.error; showLoadError(loadError); }
    }
    WA.on('data', onData);
    WA.on('views', renderNav);
    WA.on('route', function () { markNav(); if (!WA.data) { showEmpty(); if (loadError) showLoadError(loadError); } });
    renderNav();
    renderHeader();
    document.title = (WA.data ? WA.data.host.name + ' \u2013 ' : '') + 'windanal';
    WA.startRouter();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})(window);
