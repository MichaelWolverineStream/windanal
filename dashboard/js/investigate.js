/* Investigation helpers (WA.inv). PURE: no DOM except WA.inv.copyText (marked [DOM]); tested in Node
 * (tests/dashboard/investigate.test.js). Needs core.js (WA.time, WA.events) and attack.js.
 *
 *   decodeBase64(b64) -> byte array            utf16le(bytes) / utf8(bytes) -> string
 *   findEncoded(text) -> [{kind, source, decoded, note}]   PowerShell -EncodedCommand and FromBase64String('…')
 *   highlight(text, indicators) -> [{text, mark, name}]    indicator matches, case-insensitive, merged
 *   shape(entity), fingerprint(f), groupFindings(list, mode), relatedFindings(f, all, opts)
 *   allowlistSnippet(f) -> YAML text            findingMarkdown(f, ctx) -> Markdown text
 *   presenceAt(ms, activity) -> {state, hourClass, unusualHour, localHour}   hourClass(h, activity), usualHours(activity)
 *   eventsAround(t0, t1, minutes) -> row indices      occurrenceSeries(f, evidenceMs, startMs, endMs)
 */
(function (global) {
  'use strict';
  var WA = global.WA = global.WA || {}, I = WA.inv = {};

  // ---------------------------------------------------------------- base64 / text decoding
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  I.decodeBase64 = function (s) {
    var clean = String(s || '').replace(/[^A-Za-z0-9+/]/g, ''), out = [], buf = 0, bits = 0;
    for (var i = 0; i < clean.length; i++) {
      buf = (buf << 6) | B64.indexOf(clean[i]);
      bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); buf &= (1 << bits) - 1; }
    }
    return out;
  };
  I.utf16le = function (b) {
    var s = '';
    for (var i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] | (b[i + 1] << 8));
    return s;
  };
  I.utf8 = function (b) {
    var s = '', i = 0;
    while (i < b.length) {
      var c = b[i++];
      if (c < 0x80) s += String.fromCharCode(c);
      else if (c >= 0xc0 && c < 0xe0 && i < b.length) s += String.fromCharCode(((c & 0x1f) << 6) | (b[i++] & 0x3f));
      else if (c >= 0xe0 && c < 0xf0 && i + 1 < b.length) { s += String.fromCharCode(((c & 0x0f) << 12) | ((b[i] & 0x3f) << 6) | (b[i + 1] & 0x3f)); i += 2; }
      else if (c >= 0xf0 && i + 2 < b.length) {
        var cp = (((c & 0x07) << 18) | ((b[i] & 0x3f) << 12) | ((b[i + 1] & 0x3f) << 6) | (b[i + 2] & 0x3f)) - 0x10000;
        s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff)); i += 3;
      } else s += '\ufffd';
    }
    return s;
  };
  /** Share of characters that are printable text (tabs/newlines count; control characters and U+FFFD do not). */
  I.printable = function (s) {
    if (!s) return 0;
    var ok = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || (c >= 0xa0 && c !== 0xfffd)) ok++;
    }
    return ok / s.length;
  };
  /** Share of ASCII text characters (printable + tab/newline). */
  I.asciiShare = function (s) {
    if (!s) return 0;
    var ok = 0;
    for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ok++; }
    return ok / s.length;
  };
  function asText(bytes, prefer16) {
    if (!bytes.length) return null;
    // UTF-16LE of random bytes lands in CJK ranges, so a UTF-16 decode only counts when it is mostly ASCII (scripts are)
    var u16 = function () { var t = I.utf16le(bytes); return I.asciiShare(t) >= 0.9 ? t : null; };
    var u8 = function () { var t = I.utf8(bytes); return I.printable(t) >= 0.9 && t.indexOf('\ufffd') < 0 ? t : null; };
    var a = prefer16 ? u16() : u8();
    return a !== null ? a : (prefer16 ? u8() : u16());
  }
  function binaryNote(bytes) {
    if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) return 'gzip-compressed data (' + bytes.length + ' bytes), typically inflated with GzipStream';
    if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) return 'Windows executable (MZ header, ' + bytes.length + ' bytes)';
    return 'binary data (' + bytes.length + ' bytes)';
  }
  // PowerShell accepts any prefix of -EncodedCommand (-e, -ec, -en, -enc, ...) and en/em dashes or '/' as the switch character.
  var ENC_RE = /(^|[\s"'])[-\u2013\u2014\u2015/](e|ec|en[a-z]*)\s+["']?([A-Za-z0-9+/]{12,}={0,2})/gi;
  var FROMB64_RE = /FromBase64String\s*\(\s*["']([A-Za-z0-9+/=\s]{12,})["']\s*\)/gi;
  /** Encoded payloads in a command line / script, decoded one level deep (and their own payloads, up to depth 3). */
  I.findEncoded = function (text, depth) {
    var out = [], s = String(text || ''), m, d = depth || 0;
    if (!s || d > 2) return out;
    var enc = new RegExp(ENC_RE.source, 'gi'), fromb64 = new RegExp(FROMB64_RE.source, 'gi');  // own lastIndex: this recurses
    while ((m = enc.exec(s)) !== null) {
      var bytes = I.decodeBase64(m[3]), txt = asText(bytes, true);
      if (txt === null && m[3].length < 40) continue;  // short non-text argument of some other /e… switch
      out.push({ kind: 'encoded command', source: m[0].replace(/^[\s"']/, ''), decoded: txt, note: txt === null ? binaryNote(bytes) : null, depth: d });
      if (txt) out = out.concat(I.findEncoded(txt, d + 1));
    }
    while ((m = fromb64.exec(s)) !== null) {
      var by = I.decodeBase64(m[1]), t2 = asText(by, false);
      out.push({ kind: 'FromBase64String', source: m[0].length > 120 ? m[0].slice(0, 117) + '…' : m[0], decoded: t2, note: t2 === null ? binaryNote(by) : null, depth: d });
      if (t2) out = out.concat(I.findEncoded(t2, d + 1));
    }
    return out;
  };

  // ---------------------------------------------------------------- highlighting
  /** Split text into [{text, mark, name}] with every (case-insensitive) occurrence of an indicator's match marked. */
  I.highlight = function (text, indicators) {
    var s = text === null || text === undefined ? '' : String(text), low = s.toLowerCase(), ranges = [];
    (indicators || []).forEach(function (ind) {
      var m = ind && ind.match ? String(ind.match) : '';
      if (m.length < 2) return;
      var needle = m.toLowerCase(), from = 0, k, n = 0;
      while ((k = low.indexOf(needle, from)) >= 0 && n < 200) { ranges.push([k, k + needle.length, ind.name]); from = k + needle.length; n++; }
    });
    if (!ranges.length) return [{ text: s, mark: false, name: null }];
    ranges.sort(function (a, b) { return a[0] - b[0] || b[1] - a[1]; });
    var merged = [];
    ranges.forEach(function (r) {
      var last = merged[merged.length - 1];
      if (last && r[0] <= last[1]) { if (r[1] > last[1]) last[1] = r[1]; if (last[2].indexOf(r[2]) < 0) last[2].push(r[2]); }
      else merged.push([r[0], r[1], [r[2]]]);
    });
    var out = [], pos = 0;
    merged.forEach(function (r) {
      if (r[0] > pos) out.push({ text: s.slice(pos, r[0]), mark: false, name: null });
      out.push({ text: s.slice(r[0], r[1]), mark: true, name: r[2].join(', ') });
      pos = r[1];
    });
    if (pos < s.length) out.push({ text: s.slice(pos), mark: false, name: null });
    return out;
  };
  /** Number of indicator hits in text. */
  I.hits = function (text, indicators) { return I.highlight(text, indicators).filter(function (x) { return x.mark; }).length; };

  // ---------------------------------------------------------------- identity and grouping
  var GUID_RE = /\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?/gi, SID_RE = /S-1-\d+(-\d+)+/gi;
  var B64TOK_RE = /[A-Za-z0-9+/]{40,}={0,2}/g, HEX_RE = /0x[0-9a-f]+/gi, NUM_RE = /\d{3,}/g;
  /** Entity with GUIDs, SIDs, long base64 tokens, hex and long numbers replaced: near-identical findings share it. */
  I.shape = function (entity) {
    return String(entity || '').replace(GUID_RE, '{guid}').replace(SID_RE, '<sid>').replace(B64TOK_RE, '<b64>')
      .replace(HEX_RE, '<hex>').replace(NUM_RE, '#').replace(/\s+/g, ' ').trim().toLowerCase();
  };
  /** Stable identity of a finding across re-analysis (ids change, rule + entity do not). */
  I.fingerprint = function (f) { return String(f.rule || '') + '|' + String(f.entity || '').trim().toLowerCase(); };
  var SEV_RANK = { high: 3, medium: 2, low: 1, info: 0 };
  /** mode 'rule' | 'shape' -> [{key, label, rule, findings, severity, score, count, t0, t1}] by top score. */
  I.groupFindings = function (list, mode) {
    var by = Object.create(null), order = [];
    list.forEach(function (f) {
      var k = mode === 'rule' ? f.rule : f.rule + '|' + I.shape(f.entity);
      if (!by[k]) { by[k] = { key: k, rule: f.rule, findings: [], severity: f.severity, score: -1, count: 0, t0: null, t1: null }; order.push(k); }
      var g = by[k], a = WA.time.parse(f.t_start), b = WA.time.parse(f.t_end);
      g.findings.push(f);
      if (SEV_RANK[f.severity] > SEV_RANK[g.severity]) g.severity = f.severity;
      g.score = Math.max(g.score, f.score);
      g.count += f.count || 1;
      if (a !== null && (g.t0 === null || a < g.t0)) g.t0 = a;
      if (b !== null && (g.t1 === null || b > g.t1)) g.t1 = b;
    });
    return order.map(function (k) {
      var g = by[k];
      g.label = mode === 'rule' ? g.rule : (g.findings.length > 1 ? I.shape(g.findings[0].entity) : g.findings[0].entity) || g.rule;
      return g;
    }).sort(function (a, b) { return SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.score - a.score; });
  };

  /** Findings related to f: [{finding, reasons}] ranked by number of reasons, then score.
   *  opts: {windowMinutes (15), entitiesOf(f) -> [string] (users/programs seen in its evidence), limit (50)} */
  I.relatedFindings = function (f, all, opts) {
    opts = opts || {};
    var w = (opts.windowMinutes === undefined ? 15 : opts.windowMinutes) * 60000, out = [];
    var keys = {}, mine = {}, shp = I.shape(f.entity), ent = String(f.entity || '').toLowerCase();
    (f.evidence || []).forEach(function (e) { keys[e.type + ':' + e.key] = 1; });
    var ents = opts.entitiesOf ? opts.entitiesOf(f) : [];
    ents.forEach(function (x) { if (x) mine[String(x).toLowerCase()] = 1; });
    var a0 = WA.time.parse(f.t_start), a1 = WA.time.parse(f.t_end);
    if (a0 === null) a0 = a1; if (a1 === null) a1 = a0;
    all.forEach(function (g) {
      if (g === f || g.id === f.id) return;
      var reasons = [];
      if ((g.evidence || []).some(function (e) { return keys[e.type + ':' + e.key]; })) reasons.push('shares evidence');
      if (ent && ent !== '(multiple)' && String(g.entity || '').toLowerCase() === ent) reasons.push('same entity');
      else if (g.rule === f.rule && shp && I.shape(g.entity) === shp) reasons.push('same pattern');
      if (opts.entitiesOf && ents.length) {
        var shared = opts.entitiesOf(g).filter(function (x) { return x && mine[String(x).toLowerCase()]; });
        if (shared.length) reasons.push('same ' + (shared.length === 1 ? 'user/program: ' + shared[0] : 'users/programs'));
      }
      var b0 = WA.time.parse(g.t_start), b1 = WA.time.parse(g.t_end);
      if (b0 === null) b0 = b1; if (b1 === null) b1 = b0;
      if (a0 !== null && b0 !== null && b0 <= a1 + w && b1 >= a0 - w) reasons.push('within ' + Math.round(w / 60000) + ' min');
      if (reasons.length) out.push({ finding: g, reasons: reasons });
    });
    out.sort(function (x, y) { return y.reasons.length - x.reasons.length || y.finding.score - x.finding.score; });
    return out.slice(0, opts.limit || 50);
  };

  // ---------------------------------------------------------------- allowlist snippet (config/allowlist.yaml)
  /** Python-regex-escape (allowlist rules are compiled with Python's re). */
  I.reEscape = function (s) { return String(s).replace(/[\\^$.*+?()[\]{}|]/g, '\\$&'); };
  /** Regex that also matches the finding's near-identical siblings (GUIDs, SIDs, numbers vary). */
  I.shapeRegex = function (entity) {
    var s = String(entity || ''), parts = [], re = /\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|S-1-\d+(?:-\d+)+|[A-Za-z0-9+/]{40,}={0,2}|\d{3,}/gi, m, pos = 0;
    while ((m = re.exec(s)) !== null) {
      parts.push(I.reEscape(s.slice(pos, m.index)));
      var t = m[0];
      parts.push(/^\{?[0-9a-f]{8}-/i.test(t) ? '\\{?[0-9a-fA-F-]{36}\\}?' : /^S-1-/i.test(t) ? 'S-1-[0-9-]+' : /^\d+$/.test(t) ? '\\d+' : '[A-Za-z0-9+/=]+');
      pos = m.index + t.length;
    }
    parts.push(I.reEscape(s.slice(pos)));
    return '(?i)^' + parts.join('') + '$';
  };
  function yq(s) { return "'" + String(s).replace(/'/g, "''") + "'"; }
  /** YAML for config/allowlist.yaml: an exact suppress_findings rule, a pattern variant when the entity has variable
   *  parts, and a known_good program entry when the entity is a program path. */
  I.allowlistSnippet = function (f) {
    var ent = f.entity === null || f.entity === undefined ? '' : String(f.entity), reason = 'reviewed ' + (f.id || '') + ': ' + (f.title || f.rule);
    var lines = ['# Paste into config/allowlist.yaml, then re-run: python -m windanal analyze <collection>', 'suppress_findings:'];
    if (!ent || ent === '(multiple)') lines.push('  - {rule: ' + f.rule + ', reason: ' + yq(reason) + '}   # suppresses every ' + f.rule + ' finding');
    else {
      lines.push('  - {rule: ' + f.rule + ', entity_regex: ' + yq('(?i)^' + I.reEscape(ent) + '$') + ', reason: ' + yq(reason) + '}');
      var sr = I.shapeRegex(ent);
      if (sr !== '(?i)^' + I.reEscape(ent) + '$') lines.push('  # or, for every near-identical entity (GUIDs/SIDs/numbers vary):', '  # - {rule: ' + f.rule + ', entity_regex: ' + yq(sr) + ', reason: ' + yq(reason) + '}');
    }
    if (/^[a-z]:\\.+\.(exe|dll|com|scr|ps1|bat|cmd)$/i.test(ent)) {
      var norm = ent.toLowerCase().replace(/^c:\\users\\[^\\]+\\/, 'c:\\users\\*\\');
      lines.push('known_good:', '  programs:', '    - ' + yq('(?i)^' + I.reEscape(norm) + '$') + '   # also zeroes first-seen/rarity for this program');
    }
    return lines.join('\n') + '\n';
  };

  // ---------------------------------------------------------------- Markdown report
  function code(s) {
    var t = String(s), longest = 0, run = t.match(/`+/g);
    (run || []).forEach(function (r) { longest = Math.max(longest, r.length); });
    var fence = new Array(longest + 2).join('`');
    return fence + (longest ? ' ' + t + ' ' : t) + fence;
  }
  /** ctx: {status, note, evidence: [{t, key, summary}], rule: {title, summary}, decoded: [{kind, decoded}]} */
  I.findingMarkdown = function (f, ctx) {
    ctx = ctx || {};
    var T = WA.time, a = T.parse(f.t_start), b = T.parse(f.t_end), L = [];
    L.push('### ' + f.id + ' – ' + f.title, '');
    L.push('- **Severity:** ' + f.severity + ' (score ' + Math.round(f.score) + ')');
    L.push('- **Rule:** ' + f.rule + (ctx.rule ? ' – ' + ctx.rule.title : ''));
    if (f.entity) L.push('- **Entity:** ' + code(f.entity));
    if (a !== null) L.push('- **Time (host local):** ' + T.fmt(a, 'dts') + (b !== null && b !== a ? ' → ' + T.fmt(b, 'dts') : '') + ' (UTC' + T.fmtOffset(T.offsetAt(a)) + ')');
    L.push('- **Occurrences:** ' + (f.count || 1));
    if (f.attack && f.attack.length) L.push('- **ATT&CK:** ' + f.attack.map(function (id) { var x = WA.attack ? WA.attack.info(id) : null; return id + (x && x.name ? ' ' + x.name : ''); }).join('; '));
    if (ctx.status) L.push('- **Triage:** ' + ctx.status + (ctx.note ? ' – ' + ctx.note.replace(/\s+/g, ' ') : ''));
    L.push('', '**Why:** ' + f.why);
    if (f.indicators && f.indicators.length) L.push('', '**Indicators:** ' + f.indicators.map(function (i) { return i.name + (i.match ? ' (' + code(i.match) + ')' : ''); }).join(', '));
    (ctx.decoded || []).forEach(function (d) { if (d.decoded) L.push('', '**Decoded ' + d.kind + ':**', '', '```', d.decoded.replace(/```/g, '`\u200b``'), '```'); });
    var ev = ctx.evidence || [];
    if (ev.length) {
      L.push('', '**Evidence (' + ev.length + (f.count > ev.length ? ' of ' + f.count : '') + '):**', '');
      ev.slice(0, 50).forEach(function (e) { L.push('- ' + (e.t ? T.fmt(e.t, 'dts') + ' ' : '') + code(e.key) + (e.summary ? ' ' + e.summary : '')); });
    }
    return L.join('\n') + '\n';
  };

  // ---------------------------------------------------------------- presence, context, occurrences
  /** 'usual' | 'occasional' | 'rare' | null for a local hour, from activity.usual_hours (or an older file's active_hours band). */
  I.hourClass = function (h, activity) {
    var uh = activity && activity.usual_hours;
    if (uh && uh.rare) {
      if (uh.source === 'learned' && !uh.enough_data) return null;
      return uh.usual.indexOf(h) >= 0 ? 'usual' : uh.rare.indexOf(h) >= 0 ? 'rare' : 'occasional';
    }
    var ah = activity && activity.active_hours;
    if (!ah || ah.start === undefined || ah.end === undefined || ah.start === ah.end) return null;
    var inside = ah.start < ah.end ? h >= ah.start && h < ah.end : h >= ah.start || h < ah.end;
    return inside ? 'usual' : 'rare';
  };
  /** Usual local hours of activity (older files: the active_hours band). */
  I.usualHours = function (activity) {
    var uh = activity && activity.usual_hours, ah = activity && activity.active_hours, out = [];
    if (uh && uh.usual) return uh.usual.slice();
    if (!ah || ah.start === ah.end) return out;
    for (var h = 0; h < 24; h++) if (I.hourClass(h, activity) === 'usual') out.push(h);
    return out;
  };
  /** User presence at an instant from activity.daily segments: {state: active|locked|sleep|off|unknown|null, hourClass, unusualHour, localHour}. */
  I.presenceAt = function (ms, activity) {
    var res = { state: null, hourClass: null, unusualHour: null, localHour: null, segment: null };
    if (ms === null || ms === undefined || !activity) return res;
    res.localHour = WA.time.parts(ms).h;
    res.hourClass = I.hourClass(res.localHour, activity);
    res.unusualHour = res.hourClass === null ? null : res.hourClass === 'rare';
    (activity.daily || []).some(function (d) {
      return (d.segments || []).some(function (s) {
        var a = WA.time.parse(s.start_utc), b = WA.time.parse(s.end_utc);
        if (a !== null && b !== null && ms >= a && ms < b) { res.state = s.state; res.segment = { start: a, end: b, state: s.state }; return true; }
        return false;
      });
    });
    return res;
  };
  function lowerBound(arr, n, v) { var lo = 0, hi = n; while (lo < hi) { var mid = (lo + hi) >> 1; if (arr[mid] < v) lo = mid + 1; else hi = mid; } return lo; }
  /** Row indices of exported events within [t0 - minutes, t1 + minutes] (rows are time-sorted). */
  I.eventsAround = function (t0, t1, minutes) {
    var E = WA.events, n = E.count();
    if (!n || t0 === null || t0 === undefined) return [];
    if (t1 === null || t1 === undefined) t1 = t0;
    var t = E._d.rows.t, w = minutes * 60000, lo = lowerBound(t, n, t0 - w), hi = lowerBound(t, n, t1 + w + 1), out = [];
    for (var i = lo; i < hi; i++) out.push(i);
    return out;
  };
  function nextDate(s) { var d = new Date(s + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + 1); return d.toISOString().slice(0, 10); }
  /** Per host-local day of the window: [{date, n}]. Uses f.occurrences (all events) when present, else the evidence times.
   *  Returns {days, source: 'all'|'evidence'}. */
  I.occurrenceSeries = function (f, evidenceMs, startMs, endMs) {
    var counts = {}, source = 'all';
    if (f.occurrences && Object.keys(f.occurrences).length) Object.keys(f.occurrences).forEach(function (k) { counts[k] = f.occurrences[k]; });
    else { source = 'evidence'; (evidenceMs || []).forEach(function (ms) { var d = WA.time.fmt(ms, 'date'); counts[d] = (counts[d] || 0) + 1; }); }
    var days = [], d = WA.time.fmt(startMs, 'date'), last = WA.time.fmt(endMs, 'date'), guard = 0;
    while (d && d <= last && guard++ < 400) { days.push({ date: d, n: counts[d] || 0 }); d = nextDate(d); }
    Object.keys(counts).forEach(function (k) { if (!days.length || k < days[0].date || k > last) days.push({ date: k, n: counts[k] }); });
    days.sort(function (x, y) { return x.date < y.date ? -1 : x.date > y.date ? 1 : 0; });
    return { days: days, source: source };
  };

  // ---------------------------------------------------------------- clipboard [DOM]
  /** Copy text; resolves true/false. Falls back to a hidden textarea + execCommand on file:// where the async API is missing. */
  I.copyText = function (text) {
    var s = String(text);
    function fallback() {
      try {
        var ta = document.createElement('textarea');
        ta.value = s; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        var ok = document.execCommand('copy');
        document.body.removeChild(ta);
        return ok;
      } catch (e) { return false; }
    }
    if (global.navigator && navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(s).then(function () { return true; }, function () { return fallback(); });
    }
    return Promise.resolve(fallback());
  };
})(typeof window !== 'undefined' ? window : this);
