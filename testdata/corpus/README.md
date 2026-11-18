# Traffic corpora

Real requests against throwaway servers, kept as access logs with the client
address rewritten to a documentation address, for rule tests
(`internal/packs/corpus_test.go`). Attack and benign traffic are kept apart so
the tests measure false positives as well as detections.

| File | Source | Client address |
|---|---|---|
| `nuclei-nginx.log.gz` | [Nuclei](https://github.com/projectdiscovery/nuclei) community templates (nuclei-templates v10.5.1, MIT) against a stock nginx with nothing installed; almost every request is a 404 | 198.51.100.200 |
| `crs-attack.log.gz` | [OWASP CRS](https://github.com/coreruleset/coreruleset) v4.30.0 regression tests (Apache-2.0) whose stages expect a CRS rule to match, sent byte for byte to a stock nginx | 198.51.100.210 |
| `crs-nearmiss.log.gz` | the CRS v4.30.0 test stages that expect no rule to match (requests a WAF must let through) | 198.51.100.211 |
| `benign-wordpress.log.gz` | a crawl of a fresh WordPress 6.9.1 (25 posts, 8 pages, comments): pages, archives, feeds, sitemaps, REST API, oEmbed, the login page and its assets | 198.51.100.220 |

Regenerate with `make corpus` (Docker, Go and network access needed); pick
sets with `CORPUS_SETS="crs wordpress" make corpus`. Every version is pinned in
`scripts/corpus.sh` (`NUCLEI_TEMPLATES`, `CRS_VERSION`, `WORDPRESS_IMAGE`, …).
