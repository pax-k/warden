package scan

import (
	"strings"
	"testing"
)

const yrSample = `import "math"
import "hash"
// a comment with rule fake { condition: true }
/* rule fake2 { } */
private rule IsPHP { condition: uint32(0) == 0x68703f3c }
global private rule Small { condition: filesize < 1MB }

rule WEBSHELL_Packed : tag1 tag2 {
  meta:
    description = "packed \"php\" with a } brace"
    author = "Jane Doe (https://example.org)"
    license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
    score = 70
    severity = "low"
    hash = "abc"
    author = "second value is ignored"
  strings:
    $re = /eval\s*\(\s*\$_(POST|GET)\}/ nocase
    $hex = { 3C 3F [2-4] ( 70 68 | 50 48 ) // php
             ?? }
    $s = "}{" xor(0x01-0xff) wide
    $b = "x" base64("!@#$%^&*(){}[].,|ABCDEFGHIJ\x09LMNOPQRSTUVWXYZabcdefghijklmnopqrstu")
  condition:
    IsPHP and math.entropy(0, filesize) > 7.0 and for any of ($*) : ( # > 0 ) and filesize / 2 > 10
      and hash.md5(0, 10) matches /[a-f}]{32}/
}

rule Linux_Miner
{
    meta:
        author = "ReversingLabs"
    condition:
        uint32(0) == 0x464C457F
}
`

func TestYRRules(t *testing.T) {
	rs, err := yrRules(yrSample)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range rs {
		names = append(names, r.Name)
	}
	if got := strings.Join(names, ","); got != "IsPHP,Small,WEBSHELL_Packed,Linux_Miner" {
		t.Fatalf("rules %s", got)
	}
	if !rs[0].Private || !rs[1].Private || rs[2].Private {
		t.Fatal("private flags")
	}
	m := rs[2].Meta
	if m["description"] != `packed "php" with a } brace` || m["author"] != "Jane Doe (https://example.org)" || m["score"] != "70" {
		t.Fatalf("meta %v", m)
	}
	if src := yrSample[rs[3].Start:rs[3].End]; !strings.HasPrefix(src, "rule Linux_Miner") || !strings.HasSuffix(src, "}") {
		t.Fatalf("span %q", src)
	}
	if src := yrSample[rs[1].Start:rs[1].End]; !strings.HasPrefix(src, "global private rule Small") {
		t.Fatalf("span %q", src)
	}

	got, err := CheckYR(yrSample, "pack author", "MIT")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "WEBSHELL_Packed" || got[0].Severity.String() != "low" ||
		got[1].Author != "ReversingLabs" || got[1].License != "MIT" || got[1].Severity.String() != "high" {
		t.Fatalf("%+v", got)
	}
}

func TestYRRulesRefused(t *testing.T) {
	for name, src := range map[string]string{
		"include":        `include "other.yar"` + "\nrule a { condition: true }",
		"open comment":   "rule a { condition: true } /* ",
		"open rule":      "rule a { condition: true ",
		"open string":    "rule a { meta: x = \"abc\n condition: true }",
		"open regex":     "rule a { strings: $a = /abc\n condition: $a }",
		"open hex":       "rule a { strings: $a = { 41 42 condition: $a }",
		"no condition":   "rule a { meta: x = 1 }",
		"bad section":    "rule a { foo: x condition: true }",
		"twice":          "rule a { condition: true } rule a { condition: false }",
		"junk":           "rule a { condition: true } 42",
		"brace in cond":  "rule a { condition: { } }",
		"no name":        "rule { condition: true }",
		"meta no value":  "rule a { meta: x = \n condition: true }",
		"only private":   "private rule a { condition: true }",
		"long author":    "rule a { meta: author = \"" + strings.Repeat("x", 400) + "\" condition: true }",
		"bad name":       "rule " + strings.Repeat("a", 70) + " { condition: true }",
		"same id":        "rule A_b { condition: true } rule a_B { condition: true }",
		"empty":          "  ",
		"no author/lic":  "rule a { condition: true }",
		"import no name": "import math rule a { condition: true }",
	} {
		author, lic := "x", "MIT"
		if name == "no author/lic" {
			author, lic = "", ""
		}
		if _, err := CheckYR(src, author, lic); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzYRRules(f *testing.F) {
	f.Add(yrSample)
	f.Add("rule a { strings: $a = { 41 } condition: $a }")
	f.Fuzz(func(t *testing.T, src string) {
		rs, err := yrRules(src)
		if err != nil {
			return
		}
		for _, r := range rs {
			if r.Start < 0 || r.End > len(src) || r.Start >= r.End {
				t.Fatalf("span %d-%d of %d", r.Start, r.End, len(src))
			}
		}
	})
}
