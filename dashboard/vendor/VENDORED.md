# Vendored third-party files

| Item | Value |
|---|---|
| Library | Apache ECharts 6.1.0 (`dist/echarts.min.js`, UMD build) |
| Tarball URL | https://registry.npmjs.org/echarts/-/echarts-6.1.0.tgz |
| npm integrity | `sha512-q0yaFPggC9FUdsWH4blavRWFmxdrIodbkoKNAjJudAI6CA9gNPxHtV2RcZNEepZVlk4yvBYkOkbk6HIVpIyHZA==` |
| SHA-256 of `echarts.min.js` | `B66B25AEB4DF84E33199DC21694014D336D222CBD9DEB0E5A7C14BD6AA0D0FD0` |
| Date vendored | 2026-12-13 |
| License | Apache-2.0 (`echarts.LICENSE`, `echarts.NOTICE`) |

**How to update:** run `npm pack echarts@<new-version>` in an empty scratch directory, verify the integrity string, extract, copy `package/dist/echarts.min.js` over `echarts.min.js` (and `package/LICENSE`, `package/NOTICE` to the matching files), then update this table.

## MITRE ATT&CK technique names (`dashboard/js/attack.js`)

| Item | Value |
|---|---|
| Data | Technique names, tactic short names and "revoked-by" links for the technique ids that windanal's rules, event catalog and demo data use |
| Source | MITRE ATT&CK Enterprise STIX bundle, https://github.com/mitre-attack/attack-stix-data (`enterprise-attack/enterprise-attack.json`) |
| ATT&CK version | 20.1 |
| Date extracted | 2026-12-13 |
| Terms | © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation (ATT&CK® Terms of Use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). |

**How to update:** download the bundle, keep every non-deprecated `attack-pattern` whose `mitre-attack` external id is
used under `windanal/detect/`, `windanal/catalog/events.yaml` or `tests/fixtures/make_dashboard_sample.py` (plus parents
of sub-techniques and the targets of `revoked-by` relationships), and regenerate `attack.js` in the same format.
`tests/dashboard/investigate.test.js` fails if a rule uses an id the file does not know.
