package rulestest

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/packs"
	"github.com/pax-k/warden/pkg/clock"
)

// Fixtures runs the tests: of a pack or rule file offline and prints the
// outcome. With generate, it writes what the rules produced as each test's
// expectation instead of checking it. It returns the number of failed tests.
func Fixtures(ctx context.Context, w io.Writer, file string, generate bool) (int, error) {
	p, err := packs.LoadAny(file)
	if err != nil {
		return 0, err
	}
	if len(p.Tests) == 0 {
		// A pack of data sections that test themselves on load (yara
		// samples) needs no log tests.
		if n := selfTested(p); n > 0 {
			fmt.Fprintf(w, "%s v%d: no log tests; its sections checked %d samples of their own when it loaded\n", p.Meta.ID, p.Meta.Version, n)
			return 0, nil
		}
		if why := testedElsewhere(p); why != "" {
			fmt.Fprintf(w, "%s v%d: no tests here: %s\n", p.Meta.ID, p.Meta.Version, why)
			return 0, nil
		}
		return 0, fmt.Errorf("%s has no tests: section", file)
	}
	parsers, err := packs.FixtureParsers(ctx, clock.Real{})
	if err != nil {
		return 0, err
	}
	results := packs.RunFixtures(ctx, p, parsers)
	if generate {
		if err := packs.WriteExpectations(file, results); err != nil {
			return 0, err
		}
		for _, r := range results {
			fmt.Fprintf(w, "  wrote  %s (%d lines): %s\n", r.Name, r.Lines, describeGot(r.Got))
		}
		fmt.Fprintf(w, "updated %d tests in %s; review the diff before committing\n", len(results), file)
		return 0, nil
	}
	failed := 0
	fmt.Fprintf(w, "%s v%d: %d tests\n", p.Meta.ID, p.Meta.Version, len(p.Tests))
	for _, r := range results {
		switch {
		case r.Err != nil:
			failed++
			fmt.Fprintf(w, "  ERROR  %s: %v\n", r.Name, r.Err)
		case len(r.Failures) > 0:
			failed++
			fmt.Fprintf(w, "  FAIL   %s (%d lines)\n", r.Name, r.Lines)
			for _, f := range r.Failures {
				fmt.Fprintf(w, "         - %s\n", f)
			}
		default:
			fmt.Fprintf(w, "  ok     %s (%d lines): %s\n", r.Name, r.Lines, describeGot(r.Got))
		}
	}
	return failed, nil
}

func describeGot(g packs.Expect) string {
	ids := make([]string, 0, len(g.Rules))
	for id, n := range g.Rules {
		if n > 0 {
			ids = append(ids, fmt.Sprintf("%s×%d", id, n))
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return "no rule fired"
	}
	return fmt.Sprintf("%s; %d incidents", strings.Join(ids, ", "), *g.Incidents)
}

// CoverageRow is one rule and how many tests show it firing.
type CoverageRow struct {
	Rule     string
	Source   string
	Fixtures int
	Note     string
}

// Coverage lists every firing rule (built-in packs, cfg.Rules.Dirs packs and
// the rule_files of configured detectors), found through each pack section's
// detectors (module.RuleLister), with the number of tests that make it fire.
func Coverage(ctx context.Context, cfg *config.Config) ([]CoverageRow, error) {
	var sets []*packs.Pack
	var rows []CoverageRow
	for _, p := range packs.Builtin() {
		sets = append(sets, p)
	}
	add := func(file string) {
		p, err := packs.LoadAny(file)
		if err != nil {
			rows = append(rows, CoverageRow{Source: file, Note: "does not load: " + err.Error()})
			return
		}
		sets = append(sets, p)
	}
	for _, dir := range cfg.Rules.Dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
		sort.Strings(files)
		for _, f := range files {
			if !strings.HasPrefix(filepath.Base(f), ".") {
				add(f)
			}
		}
	}
	// Any configured detector that reads rule files or inline rules
	// (detector.threshold today): no switch on the module name.
	for _, s := range cfg.Detectors {
		var tc struct {
			Rules     []map[string]any `yaml:"rules"`
			RuleFiles []string         `yaml:"rule_files"`
		}
		if err := s.Cfg().Decode(&tc); err != nil {
			return nil, err
		}
		for _, g := range tc.RuleFiles {
			files, _ := filepath.Glob(g)
			sort.Strings(files)
			for _, f := range files {
				add(f)
			}
		}
		for _, r := range tc.Rules {
			rows = append(rows, CoverageRow{Rule: fmt.Sprint(r["id"]), Source: "config (" + s.DisplayName() + ")", Note: "inline rules cannot carry tests; move them to a rule file or pack"})
		}
	}
	for _, p := range sets {
		count := map[string]int{}
		for _, t := range p.Tests {
			if t.Expect == nil {
				continue
			}
			for id, n := range t.Expect.Rules {
				if n > 0 {
					count[id]++
				}
			}
		}
		for _, id := range packs.FiringRuleIDs(p) {
			rows = append(rows, CoverageRow{Rule: id, Source: p.Source, Fixtures: count[id]})
		}
	}
	return rows, nil
}

// FormatCoverage prints coverage rows and returns how many rules have no test.
func FormatCoverage(w io.Writer, rows []CoverageRow) int {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tTESTS\tSOURCE")
	missing := 0
	for _, r := range rows {
		tests := fmt.Sprint(r.Fixtures)
		if r.Fixtures == 0 {
			tests = "NONE"
			missing++
		}
		src := r.Source
		if r.Note != "" {
			src += "  (" + r.Note + ")"
		}
		rule := r.Rule
		if rule == "" {
			rule = "?"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", rule, tests, src)
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\n%d of %d rules have no test\n", missing, len(rows))
	return missing
}

// testedElsewhere is why a pack whose every section can't be tested here
// (yara with engine yr: only yr runs it) has no tests, or "".
func testedElsewhere(p *packs.Pack) string {
	why := ""
	for _, s := range p.Sections {
		te, ok := s.Rules.(interface{ TestedElsewhere() string })
		if !ok || te.TestedElsewhere() == "" {
			return ""
		}
		why = te.TestedElsewhere()
	}
	return why
}

// selfTested counts the samples a pack's sections ran on load, or 0 when a
// section compiles to detectors (those need log tests) or has none.
func selfTested(p *packs.Pack) int {
	n := 0
	for _, s := range p.Sections {
		if units, err := s.Rules.Units(p.Meta.ID); err != nil || len(units) > 0 {
			return 0
		}
		st, ok := s.Rules.(interface{ SelfTested() int })
		if !ok || st.SelfTested() == 0 {
			return 0
		}
		n += st.SelfTested()
	}
	return n
}
