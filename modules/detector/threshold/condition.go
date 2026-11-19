package threshold

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"
)

// Condition is a compiled `when:` (G6b). Match gets the event as a map:
// kind, src_ip, user, source, raw, fields, and each field by name.
type Condition interface {
	Match(env map[string]any) bool
}

// Lang compiles a `when:` source into a Condition.
type Lang func(src string) (Condition, error)

// DefaultLang is the language of a rule with no `lang:`.
const DefaultLang = "expr"

var (
	langMu sync.RWMutex
	langs  = map[string]Lang{DefaultLang: compileExpr}
)

// RegisterLang adds a condition language for `lang:` (a section or module
// that brings its own). It panics on a duplicate, which is a build bug.
func RegisterLang(name string, l Lang) {
	langMu.Lock()
	defer langMu.Unlock()
	if _, dup := langs[name]; dup || name == "" || l == nil {
		panic(fmt.Sprintf("threshold: bad or duplicate condition language %q", name))
	}
	langs[name] = l
}

// compileWhen compiles src in lang (empty: DefaultLang).
func compileWhen(lang, src string) (Condition, error) {
	if lang == "" {
		lang = DefaultLang
	}
	langMu.RLock()
	l, ok := langs[lang]
	names := make([]string, 0, len(langs))
	for n := range langs {
		names = append(names, n)
	}
	langMu.RUnlock()
	if !ok {
		sort.Strings(names)
		return nil, fmt.Errorf("unknown lang %q (known: %s)", lang, strings.Join(names, ", "))
	}
	return l(src)
}

// exprCond is an expr-lang program.
type exprCond struct{ p *vm.Program }

func compileExpr(src string) (Condition, error) {
	p, err := expr.Compile(src, expr.Env(map[string]any{}), expr.AsBool(), expr.AllowUndefinedVariables())
	if err != nil {
		return nil, err
	}
	return exprCond{p}, nil
}

func (c exprCond) Match(env map[string]any) bool {
	out, err := expr.Run(c.p, env)
	b, _ := out.(bool)
	return err == nil && b
}
