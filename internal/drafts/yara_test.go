package drafts_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/drafts"
	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/internal/store"

	_ "github.com/pax-k/warden/internal/scan" // the yara section
)

const yaraDraft = `yara:
  author: chat:test
  license: MIT
  source: |
    rule php_eval_cookie {
      meta:
        description = "eval of a cookie"
      strings:
        $a = /eval\s*\(\s*\$_COOKIE\s*\[/
      condition:
        $a
    }
`

// I8c: a YARA draft is checked by yargo, stored with its clean scan
// pending (the daemon never scans), and approved as a pack of its own in
// monitor that warden scan loads.
func TestYaraDraft(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rules.d")
	withEngine(t, func(e *core.Engine) {
		ctx := context.Background()
		s := drafts.New(e, dir, nil)
		// A loaded YARA pack: its id and rule ids are taken.
		e.SetPacks(nil, map[string]string{"warden-webshells-php-x": "monitor"}, []core.PackInfo{{ID: "warden-webshells", Rules: []string{"warden-webshells-php-x"}}})
		d, err := s.Create(ctx, yaraDraft, "from the sample the operator pasted", "chat:test")
		if err != nil {
			t.Fatal(err)
		}
		var res drafts.Result
		if d.RuleID != "php-eval-cookie" || json.Unmarshal(d.Result, &res) != nil || res.Scope != "files" || !res.Pending {
			t.Fatalf("draft %+v (%s)", d, d.Result)
		}
		for text, want := range map[string]string{
			strings.Replace(yaraDraft, "    }\n", "    }\n    rule two { strings: $b = \"abc\" condition: $b }\n", 1):              "exactly one rule",
			"yara:\n  author: a\n  license: MIT\n  source: |\n    import \"pe\"\n    rule x { condition: pe.is_pe }\n":             "outside",
			"yara:\n  author: a\n  source: |\n    rule xyz { strings: $b = \"abc\" condition: $b }\n":                              "licence",
			"yara:\n  author: a\n  license: MIT\n  source: |\n    rule warden_webshells { strings: $b = \"abc\" condition: $b }\n": "already has",
		} {
			if _, err := s.Create(ctx, text, "", "chat:test"); !errors.Is(err, drafts.ErrInput) || !strings.Contains(err.Error(), want) {
				t.Errorf("%q: %v, want %q", text, err, want)
			}
		}

		if _, err := s.Approve(ctx, d.ID); err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(filepath.Dir(dir), "packs.d", "php-eval-cookie.yaml")
		p, err := packs.LoadAny(f)
		if err != nil {
			t.Fatal(err)
		}
		if p.Meta.ID != "php-eval-cookie" || p.Meta.Mode != packs.ModeMonitor || !slices.Equal(p.RuleIDs(), []string{"php-eval-cookie"}) {
			t.Fatalf("pack %+v %v", p.Meta, p.RuleIDs())
		}
		if mode, ok := e.RuleMode("php-eval-cookie"); !ok || mode != "monitor" {
			t.Fatalf("mode: %q %v", mode, ok)
		}
		got, _ := e.Store().GetDraft(ctx, d.ID)
		if got.Status != store.DraftApproved {
			t.Fatalf("status %s", got.Status)
		}
		if _, err := s.Retire(ctx, d.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pack left after retire: %v", err)
		}
	})
}
