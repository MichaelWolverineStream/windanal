/* Triage state per finding (WA.triage): status + note, kept in the browser (localStorage) per host and keyed by the
 * finding's fingerprint (rule + entity), so it survives re-analysis (finding ids change, rule + entity do not).
 * Nothing leaves the machine; export/import moves it as a JSON file the user saves.
 *
 *   WA.triage.get(f) -> {status, note, updated}     WA.triage.set(f | [f...], {status?, note?})
 *   WA.triage.exportText() / importText(text) -> {ok, error?, added, updated}
 *   WA.triage.counts(findings) -> {new, investigating, benign, suspicious, malicious, reviewed}
 *   Pure (tested): validate(obj), merge(base, incoming)
 * Emits 'triage' (fingerprints) on every change. Needs investigate.js (WA.inv.fingerprint). */
(function (global) {
  'use strict';
  var WA = global.WA = global.WA || {}, T = WA.triage = {};
  T.STATUSES = [
    { id: 'new', label: 'New', glyph: '○', key: '1' },
    { id: 'investigating', label: 'Investigating', glyph: '◔', key: '2' },
    { id: 'benign', label: 'Benign', glyph: '✓', key: '3' },
    { id: 'suspicious', label: 'Suspicious', glyph: '⚠', key: '4' },
    { id: 'malicious', label: 'Malicious', glyph: '✕', key: '5' }
  ];
  var VALID = {}; T.STATUSES.forEach(function (s) { VALID[s.id] = s; });
  T.REVIEWED = { benign: 1, suspicious: 1, malicious: 1 };
  T.NOTE_MAX = 4000;
  var PREFIX = 'windanal-triage:', host = '', state = { version: 1, host: '', items: {} }, store = null;

  /** Storage backend: localStorage when usable, else an in-memory map (tests inject one with useStorage). */
  function defaultStore() {
    try { if (global.localStorage) { global.localStorage.getItem('x'); return global.localStorage; } } catch (e) { /* blocked */ }
    var m = {};
    return { getItem: function (k) { return Object.prototype.hasOwnProperty.call(m, k) ? m[k] : null; }, setItem: function (k, v) { m[k] = String(v); } };
  }
  T.useStorage = function (s) { store = s; };
  T.label = function (id) { return (VALID[id] || VALID['new']).label; };
  T.glyph = function (id) { return (VALID[id] || VALID['new']).glyph; };

  /** Pure. {ok, error?, value} with only well-formed items kept (unknown statuses dropped, notes capped). */
  T.validate = function (obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { ok: false, error: 'Not a JSON object.' };
    if (obj.version !== 1) return { ok: false, error: 'Unsupported triage file version ' + JSON.stringify(obj.version) + '.' };
    if (!obj.items || typeof obj.items !== 'object' || Array.isArray(obj.items)) return { ok: false, error: 'Missing "items".' };
    var items = {};
    Object.keys(obj.items).forEach(function (k) {
      var v = obj.items[k];
      if (!v || typeof v !== 'object' || typeof k !== 'string' || k.indexOf('|') < 0) return;
      var st = VALID[v.status] ? v.status : null, note = typeof v.note === 'string' ? v.note.slice(0, T.NOTE_MAX) : '';
      if (!st && !note) return;
      items[k] = { status: st || 'new', note: note, updated: typeof v.updated === 'string' ? v.updated : '' };
    });
    return { ok: true, value: { version: 1, host: typeof obj.host === 'string' ? obj.host : '', items: items } };
  };
  /** Pure. Per fingerprint the newer `updated` wins (ties keep base). Returns {items, added, updated}. */
  T.merge = function (base, incoming) {
    var out = {}, added = 0, updated = 0;
    Object.keys(base || {}).forEach(function (k) { out[k] = base[k]; });
    Object.keys(incoming || {}).forEach(function (k) {
      var a = out[k], b = incoming[k];
      if (!a) { out[k] = b; added++; } else if ((b.updated || '') > (a.updated || '')) { out[k] = b; updated++; }
    });
    return { items: out, added: added, updated: updated };
  };

  function persist() {
    try { (store || (store = defaultStore())).setItem(PREFIX + host, JSON.stringify(state)); } catch (e) { WA.reportError && WA.reportError(e); }
  }
  T.load = function (hostName) {
    host = String(hostName || '');
    state = { version: 1, host: host, items: {} };
    var raw = null;
    try { raw = (store || (store = defaultStore())).getItem(PREFIX + host); } catch (e) { raw = null; }
    if (raw) { try { var v = T.validate(JSON.parse(raw)); if (v.ok) state.items = v.value.items; } catch (e) { /* corrupt: start fresh */ } }
  };
  T.get = function (f) {
    var it = state.items[WA.inv.fingerprint(f)];
    return it ? { status: it.status, note: it.note, updated: it.updated } : { status: 'new', note: '', updated: '' };
  };
  T.set = function (fs, patch) {
    var list = Array.isArray(fs) ? fs : [fs], now = new Date().toISOString(), fps = [];
    list.forEach(function (f) {
      var fp = WA.inv.fingerprint(f), cur = state.items[fp] || { status: 'new', note: '', updated: '' };
      var next = { status: patch.status && VALID[patch.status] ? patch.status : cur.status,
        note: patch.note !== undefined ? String(patch.note).slice(0, T.NOTE_MAX) : cur.note, updated: now };
      if (next.status === 'new' && !next.note) delete state.items[fp]; else state.items[fp] = next;
      fps.push(fp);
    });
    persist();
    if (WA.emit) WA.emit('triage', fps);
  };
  T.counts = function (findings) {
    var c = { reviewed: 0 };
    T.STATUSES.forEach(function (s) { c[s.id] = 0; });
    findings.forEach(function (f) { var s = T.get(f).status; c[s]++; if (T.REVIEWED[s]) c.reviewed++; });
    return c;
  };
  T.exportText = function () { return JSON.stringify({ version: 1, host: host, exported_utc: new Date().toISOString(), items: state.items }, null, 1); };
  T.importText = function (text) {
    var obj;
    try { obj = JSON.parse(String(text).replace(/^\ufeff/, '')); } catch (e) { return { ok: false, error: 'Not valid JSON: ' + e.message }; }
    var v = T.validate(obj);
    if (!v.ok) return v;
    var m = T.merge(state.items, v.value.items);
    state.items = m.items;
    persist();
    if (WA.emit) WA.emit('triage', Object.keys(v.value.items));
    return { ok: true, added: m.added, updated: m.updated, host: v.value.host };
  };
  if (WA.on) WA.on('data', function (d) { T.load(d && d.host ? d.host.name : ''); });
})(typeof window !== 'undefined' ? window : this);
