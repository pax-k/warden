# Attack-traffic corpora

`nuclei-nginx.log.gz` is an nginx access log of the
[Nuclei](https://github.com/projectdiscovery/nuclei) community templates
(nuclei-templates v10.5.1, MIT licence) run against a stock nginx with nothing
installed, so almost every request is a 404. The client address is rewritten
to `198.51.100.200`. It holds real scanner requests (paths, payloads,
randomized browser User-Agents) for rule tests: `internal/packs/corpus_test.go`
checks that the default rules catch the scanner within its first requests.

Regenerate with `make corpus` (Docker and network access needed). Pin a
different template release with `NUCLEI_TEMPLATES=v10.5.2 make corpus`, or
pick template tags with `NUCLEI_TAGS=lfi,sqli`.
