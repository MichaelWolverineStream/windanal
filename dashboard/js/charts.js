/* ECharts wrapper. Applies the active theme (read from CSS variables so app.css stays the single source),
 * handles resize, re-themes on 'theme', disposes all charts when the view changes ('view:dispose').
 *
 * Usage in a view:
 *   var h = WA.charts.mount(el, function (theme) { return { ...echarts option... }; });
 *   h.chart            // the echarts instance (for dispatchAction/on)
 *   h.update()         // rebuild option from build(theme) (e.g. after state change)
 *
 * SECURITY: ECharts tooltips render HTML. Build tooltip HTML only with WA.charts.tip(...) (which escapes
 * everything through WA.esc) or call WA.esc yourself on every data string.
 */
(function (global) {
  'use strict';
  var WA = global.WA, C = WA.charts = { _live: [] };

  function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
  C.cssVar = css;

  /** Resolved theme colours (hex strings) for the current light/dark mode. */
  C.theme = function () {
    var s = []; for (var i = 1; i <= 8; i++) s.push(css('--series-' + i));
    return {
      ink: css('--ink'), ink2: css('--ink-2'), grid: css('--grid'), axis: css('--axis'), surface: css('--surface-1'), surface2: css('--surface-2'),
      series: s, other: css('--series-other'), accent: css('--accent'), band: css('--band'),
      good: css('--st-good'), warning: css('--st-warning'), serious: css('--st-serious'), critical: css('--st-critical'),
      seq: [css('--seq-1'), css('--seq-2'), css('--seq-3'), css('--seq-4'), css('--seq-5')],
      dark: document.documentElement.dataset.theme === 'dark' ||
        (!document.documentElement.dataset.theme && global.matchMedia && global.matchMedia('(prefers-color-scheme: dark)').matches)
    };
  };
  /** Colour for a data category (fixed mapping; unmapped categories share the neutral gray). */
  C.catColor = function (theme, cat) { var s = WA.CATEGORY_SLOT[cat]; return s ? theme.series[s - 1] : theme.other; };

  /** Escaped tooltip HTML. rows: [{label, value, color?}] ; every string is escaped. */
  C.tip = function (title, rows, foot) {
    var h = '<div style="font-weight:600;margin-bottom:4px">' + WA.esc(title) + '</div>';
    (rows || []).forEach(function (r) {
      h += '<div style="display:flex;gap:10px;justify-content:space-between;align-items:center">' +
        '<span>' + (r.color ? '<span style="display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:6px;background:' + WA.esc(r.color) + '"></span>' : '') +
        WA.esc(r.label) + '</span><b style="font-variant-numeric:tabular-nums">' + WA.esc(r.value) + '</b></div>';
    });
    if (foot) h += '<div style="margin-top:4px;opacity:.75;max-width:360px;white-space:normal">' + WA.esc(foot) + '</div>';
    return h;
  };

  /** Shared option fragments (tooltip chrome, text colours, aria). Merge into your option with C.opt(). */
  C.base = function (t) {
    return {
      animation: false, backgroundColor: 'transparent',
      textStyle: { color: t.ink2, fontFamily: 'system-ui, -apple-system, "Segoe UI", sans-serif' },
      aria: { enabled: true },
      tooltip: {
        confine: true, renderMode: 'html', backgroundColor: t.surface, borderColor: t.axis, borderWidth: 1,
        textStyle: { color: t.ink, fontSize: 12 }, extraCssText: 'box-shadow:0 4px 16px rgba(0,0,0,.25);',
        formatter: function (p) { return WA.esc(p && p.name); }   // safe default: escaped text only
      },
      legend: { show: false }   // charts that need a legend define their own
    };
  };
  C.axisStyle = function (t) {
    return { axisLine: { lineStyle: { color: t.axis } }, axisTick: { lineStyle: { color: t.axis } }, axisLabel: { color: t.ink2 },
      splitLine: { lineStyle: { color: t.grid } }, nameTextStyle: { color: t.ink2 } };
  };

  /** Mount a chart into el. build(theme) -> option. Height comes from el's CSS height. */
  C.mount = function (el, build) {
    var chart = echarts.init(el, null, { renderer: 'canvas' });
    var rec = { chart: chart, el: el, build: build, ro: null };
    function update() { var t = C.theme(); chart.setOption(build(t), true); }
    rec.update = update;
    update();
    if (typeof ResizeObserver !== 'undefined') { rec.ro = new ResizeObserver(function () { if (!chart.isDisposed()) chart.resize(); }); rec.ro.observe(el); }
    C._live.push(rec);
    return { chart: chart, update: update, dispose: function () { C.dispose(rec); } };
  };
  C.dispose = function (rec) {
    if (rec.ro) rec.ro.disconnect();
    if (!rec.chart.isDisposed()) rec.chart.dispose();
    var i = C._live.indexOf(rec); if (i >= 0) C._live.splice(i, 1);
  };
  C.disposeAll = function () { C._live.slice().forEach(C.dispose); };
  C.updateAll = function () { C._live.forEach(function (r) { try { r.update(); } catch (e) { WA.reportError(e); } }); };

  WA.on('view:dispose', C.disposeAll);
  WA.on('theme', C.updateAll);
})(window);
