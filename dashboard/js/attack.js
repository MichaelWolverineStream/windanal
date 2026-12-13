/* Offline MITRE ATT&CK lookup for the technique ids windanal's rules and catalog use (WA.attack).
 * Generated from the MITRE ATT&CK Enterprise STIX bundle (attack-stix-data, ATT&CK v20.1); see vendor/VENDORED.md.
 * Only names, tactic short names and "revoked by" links are kept. Revoked techniques get their replacement's tactics.
 *   WA.attack.info(id) -> {id, name, fullName, tactics: [{id, name}], revokedBy, known}
 *   WA.attack.tacticsOf(ids) -> tactic short names in matrix order
 * PURE (no DOM), loaded before the views; tests/dashboard/investigate.test.js checks coverage of the rule ids. */
(function (global) {
  'use strict';
  var WA = global.WA = global.WA || {};
  var VERSION = "20.1";
  var TACTICS = [
    ["reconnaissance", "Reconnaissance"],
    ["resource-development", "Resource Development"],
    ["initial-access", "Initial Access"],
    ["execution", "Execution"],
    ["persistence", "Persistence"],
    ["privilege-escalation", "Privilege Escalation"],
    ["stealth", "Stealth"],
    ["defense-impairment", "Defense Impairment"],
    ["credential-access", "Credential Access"],
    ["discovery", "Discovery"],
    ["lateral-movement", "Lateral Movement"],
    ["collection", "Collection"],
    ["command-and-control", "Command and Control"],
    ["exfiltration", "Exfiltration"],
    ["impact", "Impact"]
  ];
  var TECH = {
    "T1003": {"n": "OS Credential Dumping", "t": ["credential-access"]},
    "T1003.001": {"n": "LSASS Memory", "t": ["credential-access"]},
    "T1003.002": {"n": "Security Account Manager", "t": ["credential-access"]},
    "T1006": {"n": "Direct Volume Access", "t": ["stealth"]},
    "T1014": {"n": "Rootkit", "t": ["stealth"]},
    "T1021": {"n": "Remote Services", "t": ["lateral-movement"]},
    "T1021.001": {"n": "Remote Desktop Protocol", "t": ["lateral-movement"]},
    "T1021.002": {"n": "SMB/Windows Admin Shares", "t": ["lateral-movement"]},
    "T1021.006": {"n": "Windows Remote Management", "t": ["lateral-movement"]},
    "T1027": {"n": "Obfuscated Files or Information", "t": ["stealth"]},
    "T1036": {"n": "Masquerading", "t": ["stealth"]},
    "T1036.005": {"n": "Match Legitimate Resource Name or Location", "t": ["stealth"]},
    "T1041": {"n": "Exfiltration Over C2 Channel", "t": ["exfiltration"]},
    "T1047": {"n": "Windows Management Instrumentation", "t": ["execution"]},
    "T1048": {"n": "Exfiltration Over Alternative Protocol", "t": ["exfiltration"]},
    "T1052": {"n": "Exfiltration Over Physical Medium", "t": ["exfiltration"]},
    "T1052.001": {"n": "Exfiltration over USB", "t": ["exfiltration"]},
    "T1053": {"n": "Scheduled Task/Job", "t": ["execution", "persistence", "privilege-escalation"]},
    "T1053.005": {"n": "Scheduled Task", "t": ["execution", "persistence", "privilege-escalation"]},
    "T1055": {"n": "Process Injection", "t": ["stealth", "privilege-escalation"]},
    "T1055.012": {"n": "Process Hollowing", "t": ["stealth", "privilege-escalation"]},
    "T1059": {"n": "Command and Scripting Interpreter", "t": ["execution"]},
    "T1059.001": {"n": "PowerShell", "t": ["execution"]},
    "T1069": {"n": "Permission Groups Discovery", "t": ["discovery"]},
    "T1069.001": {"n": "Local Groups", "t": ["discovery"]},
    "T1070": {"n": "Indicator Removal", "t": ["stealth"]},
    "T1070.001": {"n": "Clear Windows Event Logs", "t": ["defense-impairment"], "r": "T1685.005"},
    "T1070.006": {"n": "Timestomp", "t": ["stealth"]},
    "T1071": {"n": "Application Layer Protocol", "t": ["command-and-control"]},
    "T1071.001": {"n": "Web Protocols", "t": ["command-and-control"]},
    "T1078": {"n": "Valid Accounts", "t": ["stealth", "persistence", "privilege-escalation", "initial-access"]},
    "T1078.001": {"n": "Default Accounts", "t": ["stealth", "persistence", "privilege-escalation", "initial-access"]},
    "T1078.003": {"n": "Local Accounts", "t": ["stealth", "persistence", "privilege-escalation", "initial-access"]},
    "T1087": {"n": "Account Discovery", "t": ["discovery"]},
    "T1087.001": {"n": "Local Account", "t": ["discovery"]},
    "T1091": {"n": "Replication Through Removable Media", "t": ["lateral-movement", "initial-access"]},
    "T1098": {"n": "Account Manipulation", "t": ["persistence", "privilege-escalation"]},
    "T1105": {"n": "Ingress Tool Transfer", "t": ["command-and-control"]},
    "T1110": {"n": "Brute Force", "t": ["credential-access"]},
    "T1110.001": {"n": "Password Guessing", "t": ["credential-access"]},
    "T1136": {"n": "Create Account", "t": ["persistence"]},
    "T1136.001": {"n": "Local Account", "t": ["persistence"]},
    "T1197": {"n": "BITS Jobs", "t": ["stealth", "persistence", "execution"]},
    "T1200": {"n": "Hardware Additions", "t": ["initial-access"]},
    "T1204": {"n": "User Execution", "t": ["execution"]},
    "T1204.002": {"n": "Malicious File", "t": ["execution"]},
    "T1218": {"n": "System Binary Proxy Execution", "t": ["stealth"]},
    "T1218.003": {"n": "CMSTP", "t": ["stealth"]},
    "T1218.005": {"n": "Mshta", "t": ["stealth"]},
    "T1218.007": {"n": "Msiexec", "t": ["stealth"]},
    "T1218.010": {"n": "Regsvr32", "t": ["stealth"]},
    "T1218.011": {"n": "Rundll32", "t": ["stealth"]},
    "T1489": {"n": "Service Stop", "t": ["impact"]},
    "T1490": {"n": "Inhibit System Recovery", "t": ["impact"]},
    "T1531": {"n": "Account Access Removal", "t": ["impact"]},
    "T1543": {"n": "Create or Modify System Process", "t": ["persistence", "privilege-escalation"]},
    "T1543.003": {"n": "Windows Service", "t": ["persistence", "privilege-escalation"]},
    "T1546": {"n": "Event Triggered Execution", "t": ["privilege-escalation", "persistence"]},
    "T1546.003": {"n": "Windows Management Instrumentation Event Subscription", "t": ["privilege-escalation", "persistence"]},
    "T1547": {"n": "Boot or Logon Autostart Execution", "t": ["persistence", "privilege-escalation"]},
    "T1547.001": {"n": "Registry Run Keys / Startup Folder", "t": ["persistence", "privilege-escalation"]},
    "T1547.006": {"n": "Kernel Modules and Extensions", "t": ["persistence", "privilege-escalation"]},
    "T1555": {"n": "Credentials from Password Stores", "t": ["credential-access"]},
    "T1555.004": {"n": "Windows Credential Manager", "t": ["credential-access"]},
    "T1562": {"n": "Impair Defenses", "t": ["defense-impairment"], "r": "T1685"},
    "T1562.001": {"n": "Disable or Modify Tools", "t": ["defense-impairment"], "r": "T1685"},
    "T1562.002": {"n": "Disable Windows Event Logging", "t": ["defense-impairment"], "r": "T1685.001"},
    "T1562.004": {"n": "Disable or Modify System Firewall", "t": ["defense-impairment"], "r": "T1686"},
    "T1564": {"n": "Hide Artifacts", "t": ["stealth"]},
    "T1564.003": {"n": "Hidden Window", "t": ["stealth"]},
    "T1566": {"n": "Phishing", "t": ["initial-access"]},
    "T1566.001": {"n": "Spearphishing Attachment", "t": ["initial-access"]},
    "T1568": {"n": "Dynamic Resolution", "t": ["command-and-control"]},
    "T1568.002": {"n": "Domain Generation Algorithms", "t": ["command-and-control"]},
    "T1570": {"n": "Lateral Tool Transfer", "t": ["lateral-movement"]},
    "T1571": {"n": "Non-Standard Port", "t": ["command-and-control"]},
    "T1620": {"n": "Reflective Code Loading", "t": ["stealth"]},
    "T1685": {"n": "Disable or Modify Tools", "t": ["defense-impairment"]},
    "T1685.001": {"n": "Disable or Modify Windows Event Log", "t": ["defense-impairment"]},
    "T1685.005": {"n": "Clear Windows Event Logs", "t": ["defense-impairment"]},
    "T1686": {"n": "Disable or Modify System Firewall", "t": ["defense-impairment"]}
  };
  var TNAME = {};
  TACTICS.forEach(function (t) { TNAME[t[0]] = t[1]; });
  var A = WA.attack = { version: VERSION, tactics: TACTICS.map(function (t) { return { id: t[0], name: t[1] }; }), techniques: TECH };
  function lookup(id) { return Object.prototype.hasOwnProperty.call(TECH, id) ? TECH[id] : null; }
  A.info = function (id) {
    var s = String(id || ''), e = lookup(s), parent = s.indexOf('.') > 0 ? lookup(s.split('.')[0]) : null;
    if (!e && parent) e = { n: parent.n + ' (sub-technique)', t: parent.t };
    var name = e ? e.n : null;
    return {
      id: s, known: !!e, name: name,
      fullName: name && parent && s.indexOf('.') > 0 && lookup(s) ? parent.n + ': ' + name : name,
      tactics: ((e && e.t) || []).map(function (t) { return { id: t, name: TNAME[t] || t }; }),
      revokedBy: e && e.r ? e.r : null
    };
  };
  A.tacticsOf = function (ids) {
    var seen = {};
    (ids || []).forEach(function (id) { A.info(id).tactics.forEach(function (t) { seen[t.id] = 1; }); });
    return TACTICS.map(function (t) { return t[0]; }).filter(function (t) { return seen[t]; });
  };
  A.tacticName = function (id) { return TNAME[id] || id; };
})(typeof window !== 'undefined' ? window : this);
