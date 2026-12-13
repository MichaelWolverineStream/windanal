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
