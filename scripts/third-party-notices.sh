#!/bin/sh
# Writes THIRD_PARTY_NOTICES: the licences of everything third-party that
# ships in a release. Part 1 is the Go modules linked into the release binary
# (linux, CGO_ENABLED=0, -tags ui, every arch in release-facts.env), part 2
# the dashboard's production npm dependencies, part 3 the bundled data,
# vendored rules and copied source (written by hand below, with the upstream
# licence texts fetched at the pinned refs).
#
#   sh scripts/third-party-notices.sh [OUT]   (default: THIRD_PARTY_NOTICES)
#
# `make notices` runs it; `make check-notices` fails when the committed file
# is out of date. It needs the Go module cache (go list fetches what is
# missing) and web/node_modules (cd web && pnpm install --frozen-lockfile).
# The output is sorted and has no timestamps, so a rerun gives the same file.
set -eu

out=${1:-THIRD_PARTY_NOTICES}
case $out in /*) ;; *) out="$PWD/$out" ;; esac
cd "$(dirname "$0")/.."
. ./release-facts.env
export LC_ALL=C GOWORK=off
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

die() { echo "third-party-notices: $*" >&2; exit 1; }
rule() { echo "================================================================================"; }
sep() { echo "--------------------------------------------------------------------------------"; }
# A licence text without trailing spaces or CRs, always ending in a newline.
text() { awk '{ sub(/[ \t\r]+$/, ""); print }' "$1"; }
# The licence, notice and patents files at the top of a module or package.
licence_files() {
	for f in "$1"/*; do
		[ -f "$f" ] || continue
		basename "$f"
	done | grep -iE '^(licen[cs]e|copying|notice|patents)([-._][^/]*)?$' || true
}

# Upstream licence texts, fetched once at the pinned refs named in part 3
# (the Go licence from golang/go at go1.27.3; shadcn/ui from its main branch).

go_licence() {
	cat <<'TEXT'
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
TEXT
}

nuclei_licence() {
	cat <<'TEXT'
MIT License

Copyright (c) 2025 ProjectDiscovery, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
TEXT
}

cdncheck_licence() {
	cat <<'TEXT'
MIT License

Copyright (c) 2021 ProjectDiscovery, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
TEXT
}

drl_licence() {
	cat <<'TEXT'
# Detection Rule License (DRL) 1.1

Permission is hereby granted, free of charge, to any person obtaining a copy
of this rule set and associated documentation files (the "Rules"), to deal
in the Rules without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Rules, and to permit persons to whom the Rules are furnished to do so,
subject to the following conditions:

If you share the Rules (including in modified form), you must retain the
following if it is supplied within the Rules:

1. identification of the authors(s) ("author" field) of the Rule and any
   others designated to receive attribution, in any reasonable manner
   requested by the Rule author (including by pseudonym if designated).

2. a URI or hyperlink to the Rule set or explicit Rule to the extent
   reasonably practicable

3. indicate the Rules are licensed under this Detection Rule License, and
   include the text of, or the URI or hyperlink to, this Detection Rule
   License to the extent reasonably practicable

If you use the Rules (including in modified form) on data, messages based on
matches with the Rules must retain the following if it is supplied within the
Rules:

1. identification of the authors(s) ("author" field) of the Rule and any
   others designated to receive attribution, in any reasonable manner
   requested by the Rule author (including by pseudonym if designated).

THE RULES ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE RULES OR THE USE OR OTHER DEALINGS IN THE
RULES.
TEXT
}

reversinglabs_licence() {
	cat <<'TEXT'
Copyright (c) 2020 ReversingLabs

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
TEXT
}

bartblaze_licence() {
	cat <<'TEXT'
MIT License

Copyright (c) 2020 Bart

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
TEXT
}

shadcn_licence() {
	cat <<'TEXT'
MIT License

Copyright (c) 2023 shadcn

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
TEXT
}

header() {
	cat <<'EOF'
THIRD_PARTY_NOTICES

warden is licensed under the Apache License 2.0 (see LICENSE and NOTICE).
A warden release also contains software and data written by others. This
file lists each of them with its licence:

  Part 1. Go modules linked into the warden binary
  Part 2. npm packages bundled into the dashboard
  Part 3. Bundled data, vendored rules and copied source

Generated by scripts/third-party-notices.sh (make notices). Do not edit.

EOF
}

# Part 1: the modules go list reports for ./cmd/warden as the release builds
# it. internal/web embeds the built dashboard (-tags ui); its error when
# internal/web/dist is not built is expected and ignored, any other fails.
go_part() {
	for arch in $WARDEN_ARCHES; do
		GOOS=linux GOARCH=$arch CGO_ENABLED=0 go list -e -tags ui -deps \
			-f '{{if .Error}}{{if ne .ImportPath "github.com/pax-k/warden/internal/web"}}ERROR {{.ImportPath}}: {{.Error}}{{end}}{{end}}{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' \
			./cmd/warden
	done >"$work/go.raw"
	if grep '^ERROR' "$work/go.raw" >&2; then die "go list failed"; fi
	grep -v '^$' "$work/go.raw" | sort -u >"$work/go.txt"
	[ -s "$work/go.txt" ] || die "go list found no modules"

	goversion=$(awk '$1 == "go" { print $2 }' go.mod)
	rule
	echo "Part 1. Go modules linked into the warden binary"
	rule
	echo
	echo "The release binary is built for linux ($WARDEN_ARCHES) with"
	echo "CGO_ENABLED=0 and -tags ui. It links the Go standard library and the"
	echo "modules below, as listed by go list -deps ./cmd/warden."
	echo
	sep
	echo "Go standard library and runtime (go.mod: go $goversion)"
	echo "https://go.dev"
	echo
	echo "== LICENSE =="
	go_licence
	echo
	while read -r path version dir; do
		[ -n "$dir" ] && [ -d "$dir" ] || die "$path $version: not in the module cache (run go mod download)"
		files=$(licence_files "$dir")
		[ -n "$files" ] || die "$path $version: no licence file in $dir"
		sep
		echo "$path $version"
		echo
		for f in $files; do
			echo "== $f =="
			text "$dir/$f"
			echo
		done
	done <"$work/go.txt"
}

# Part 2: pnpm's list of the production dependencies (web/package.json
# dependencies and what they pull in), with each package's licence files.
web_part() {
	[ -d web/node_modules ] || die "web/node_modules is missing: run cd web && pnpm install --frozen-lockfile"
	pnpm --dir web licenses list --prod --json >"$work/web.json" || die "pnpm licenses list failed"
	rule
	echo "Part 2. npm packages bundled into the dashboard"
	rule
	echo
	echo "The dashboard (web/, embedded with -tags ui) is built from these"
	echo "packages: the dependencies in web/package.json and the packages they"
	echo "depend on. The build keeps only the code the dashboard uses."
	echo
	node - "$work/web.json" <<'EOF'
const fs = require("node:fs");
const path = require("node:path");
const data = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const re = /^(licen[cs]e|copying|notice|patents)([-._][^/]*)?$/i;
const clean = (s) => s.split(/\r?\n/).map((l) => l.replace(/[ \t\r]+$/, "")).join("\n").replace(/\n*$/, "\n");
const noEmail = (s) => String(s).replace(/\s*<[^>]*>/g, "").replace(/\s*\([^)]*@[^)]*\)/g, "").trim();
const entries = [];
for (const [licence, pkgs] of Object.entries(data)) {
	for (const p of pkgs) {
		p.versions.forEach((version, i) => entries.push({ name: p.name, version, licence, dir: p.paths[i] }));
	}
}
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
entries.sort((a, b) => cmp(a.name, b.name) || cmp(a.version, b.version));
let out = "";
for (const e of entries) {
	const files = fs.readdirSync(e.dir).filter((f) => re.test(f) && fs.statSync(path.join(e.dir, f)).isFile()).sort(cmp);
	out += "-".repeat(80) + "\n" + `${e.name} ${e.version}\nLicence: ${e.licence}\n\n`;
	if (files.length === 0) {
		const pkg = JSON.parse(fs.readFileSync(path.join(e.dir, "package.json"), "utf8"));
		const author = typeof pkg.author === "object" ? pkg.author?.name : pkg.author;
		const repo = typeof pkg.repository === "object" ? pkg.repository?.url : pkg.repository;
		out += `The package has no licence file; its package.json declares ${e.licence}.\n`;
		if (author) out += `Author: ${noEmail(author)}\n`;
		if (repo) out += `Source: ${repo}\n`;
		out += "\n";
		continue;
	}
	for (const f of files) out += `== ${f} ==\n` + clean(fs.readFileSync(path.join(e.dir, f), "utf8")) + "\n";
}
process.stdout.write(out);
EOF
}

# Part 3, by hand: what make cve-pack, make yara-packs and go generate
# vendor, and what is copied into the source tree. Keep it in step with
# moduleDataNotes in cmd/warden/modules.go and the pack headers.
data_part() {
	rule
	echo "Part 3. Bundled data, vendored rules and copied source"
	rule
	echo
	cat <<'EOF'
--------------------------------------------------------------------------------
packs/nuclei-cves.yaml
Source: ProjectDiscovery nuclei-templates v10.5.1
        https://github.com/projectdiscovery/nuclei-templates
Licence: MIT
The request paths of the HTTP CVE templates, generated by make cve-pack.

EOF
	nuclei_licence
	cat <<'EOF'

--------------------------------------------------------------------------------
modules/enricher/cdncheck/snapshot.json.gz (compiled into the binary)
Source: ProjectDiscovery cdncheck v1.4.0, sources_data.json
        https://github.com/projectdiscovery/cdncheck
Licence: MIT
CDN, WAF and cloud address ranges, written by go generate in that package.

EOF
	cdncheck_licence
	cat <<'EOF'

--------------------------------------------------------------------------------
modules/enricher/warninglist/lists.json (compiled into the binary)
Source: MISP warninglists at commit 40e2b570fda2e5443a2d6fa1d1db16c37ab0a956
        https://github.com/MISP/misp-warninglists
Licence: CC0 1.0 Universal (public domain dedication)
        https://creativecommons.org/publicdomain/zero/1.0/
A subset of the lists (CDNs, crawlers, scanners), written by go generate in
that package. CC0 asks for no notice; it is listed here for its source.

--------------------------------------------------------------------------------
packs/yara-signature-base.yaml
Source: Neo23x0 signature-base at commit 78d979eef87786a613659ee82e55abdd45572a78
        https://github.com/Neo23x0/signature-base
Licence: Detection Rule License (DRL) 1.1
        https://github.com/Neo23x0/signature-base/blob/master/LICENSE
YARA rules, generated by make yara-packs. Each rule keeps its author and
licence meta, and every finding names them.

EOF
	drl_licence
	cat <<'EOF'

--------------------------------------------------------------------------------
packs/yara-reversinglabs-linux.yaml
Source: ReversingLabs YARA rules at commit e0a0be54aa1e11ccfd6854e4f19e9476f328fd84
        https://github.com/reversinglabs/reversinglabs-yara-rules
Licence: MIT
YARA rules, generated by make yara-packs. Each rule keeps its author and
licence meta.

EOF
	reversinglabs_licence
	cat <<'EOF'

--------------------------------------------------------------------------------
packs/yara-bartblaze.yaml
Source: bartblaze Yara-rules at commit 5cc871d82361de8a80d387ec8bbd01fe4258b4a9
        https://github.com/bartblaze/Yara-rules
Licence: MIT
YARA rules, generated by make yara-packs. Each rule keeps its author and
licence meta.

EOF
	bartblaze_licence
	cat <<'EOF'

--------------------------------------------------------------------------------
web/src/components/ui (compiled into the dashboard)
Source: shadcn/ui
        https://github.com/shadcn-ui/ui
Licence: MIT
Components copied into the source tree with the shadcn CLI.

EOF
	shadcn_licence
	cat <<'EOF'

--------------------------------------------------------------------------------
Geist and Geist Mono fonts (bundled into the dashboard)
Source: the npm packages @fontsource-variable/geist and
        @fontsource-variable/geist-mono (https://github.com/vercel/geist-font)
Licence: SIL Open Font License 1.1
The full licence text is under those packages in part 2.

--------------------------------------------------------------------------------
world-atlas land-110m.json (bundled into the dashboard)
Source: the npm package world-atlas (https://github.com/topojson/world-atlas),
        made from Natural Earth vector data (https://www.naturalearthdata.com)
Licence: Natural Earth data is in the public domain; the package is ISC
The ISC text is under world-atlas in part 2.
EOF
}

{
	header
	go_part
	web_part
	data_part
} >"$work/notices"
mv "$work/notices" "$out"
