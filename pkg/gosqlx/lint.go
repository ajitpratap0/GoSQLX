// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gosqlx

import (
	"fmt"
	"sync"

	"github.com/ajitpratap0/GoSQLX/internal/jinja"
	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	lintrules "github.com/ajitpratap0/GoSQLX/pkg/linter/rules"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// LintResult represents the result of linting a SQL string.
type LintResult struct {
	Violations []linter.Violation
}

// defaultLinter returns the process-wide linter used by Lint, built once on
// first use. Sharing is safe because the Linter and every built-in rule are
// stateless after construction: rule Check methods read only immutable
// configuration set in their constructors and allocate all per-call state
// (visitors, violation slices) locally; LintString keeps its Context,
// tokenizer, parser and AST local to the call. Never call SetDialect (or
// otherwise mutate) the returned Linter; Lint has no dialect option. Any rule
// added to allRules must preserve this invariant.
var defaultLinter = sync.OnceValue(func() *linter.Linter {
	return linter.New(allRules()...)
})

// Lint checks SQL for style, safety, and performance issues using all 30 built-in
// lint rules (L001-L030). Returns violations found and any error encountered.
//
// SQL that does not tokenize or parse is reported as an error wrapping
// ErrTokenize or ErrSyntax, so a caller that only checks err cannot mistake
// invalid SQL for clean SQL. The returned *LintResult is still non-nil in that
// case and holds the violations of the text and token rules, which run on
// invalid input; callers that want only those can ignore the error.
//
// This is a convenience wrapper around the pkg/linter package that uses a
// shared, lazily-built linter with all rules enabled using sensible defaults.
// For fine-grained control over which rules to enable or their configuration,
// use pkg/linter directly.
//
// Thread Safety: safe for concurrent use.
//
// Example:
//
//	result, err := gosqlx.Lint("SELECT * FROM users")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	for _, v := range result.Violations {
//	    fmt.Printf("[%s] %s: %s\n", v.Rule, v.RuleName, v.Message)
//	}
func Lint(sql string) (*LintResult, error) {
	l := defaultLinter()
	return lintResult(l.LintString(sql, "<input>"))
}

// lintResult converts a linter.FileResult into the Lint return values: a rule
// failure returns no result; invalid SQL returns the result together with an
// error wrapping ErrTokenize or ErrSyntax.
func lintResult(fileResult linter.FileResult) (*LintResult, error) {
	if fileResult.Error != nil {
		return nil, fileResult.Error
	}
	res := &LintResult{Violations: fileResult.Violations}
	switch {
	case fileResult.TokenizeError != nil:
		return res, newWrap(ErrTokenize, fileResult.TokenizeError)
	case fileResult.ParseError != nil:
		return res, newWrap(ErrSyntax, fileResult.ParseError)
	}
	return res, nil
}

// dialectLinters caches one linter per dialect for LintWithDialect. Only
// canonical names returned by sqlkeywords.ResolveDialect are ever stored, so the cache
// is bounded by the size of sqlkeywords.AllDialects(). Each cached
// Linter has its dialect set exactly once, before it is published, and is never
// mutated afterwards, so sharing it follows the same invariant as defaultLinter.
var dialectLinters sync.Map // linterKey -> *linter.Linter

type linterKey struct {
	dialect sqlkeywords.SQLDialect
	host    models.HostSyntax
}

func linterFor(key linterKey) *linter.Linter {
	if cached, ok := dialectLinters.Load(key); ok {
		if l, ok := cached.(*linter.Linter); ok {
			return l
		}
	}
	l := linter.New(allRules()...)
	if key.dialect != "" {
		l.SetDialect(key.dialect)
	}
	if key.host != 0 {
		l.SetHostSyntax(key.host)
	}
	actual, _ := dialectLinters.LoadOrStore(key, l)
	if shared, ok := actual.(*linter.Linter); ok {
		return shared
	}
	return l
}

// LintWithDialect is like Lint but tokenizes and parses the SQL with the given
// dialect, so the AST-based rules (L011-L030) also run on dialect-specific
// syntax such as SQL Server's TOP or [bracketed] identifiers. An empty dialect
// behaves exactly like Lint, including its error for invalid SQL. An unknown
// dialect returns an error wrapping ErrUnsupportedDialect, matching
// ParseWithDialect.
//
// Thread Safety: safe for concurrent use.
func LintWithDialect(sql string, dialect sqlkeywords.SQLDialect) (*LintResult, error) {
	if dialect == "" {
		return Lint(sql)
	}
	d, err := sqlkeywords.ResolveDialect(string(dialect))
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedDialect, dialect)
	}
	return lintResult(linterFor(linterKey{dialect: d}).LintString(sql, "<input>"))
}

// LintWithOptions is Lint with the options WithDialect, WithParameters and WithJinja;
// other options do not affect linting. An unknown dialect returns an error
// wrapping ErrUnsupportedDialect.
//
// Thread Safety: safe for concurrent use.
//
// Example:
//
//	result, err := gosqlx.LintWithOptions("SELECT id FROM users WHERE id = %s",
//	    gosqlx.WithDialect("mysql"), gosqlx.WithParameters())
func LintWithOptions(sql string, opts ...Option) (*LintResult, error) {
	cfg := applyOptions(opts)
	if cfg.host == 0 && !cfg.jinja {
		return LintWithDialect(sql, sqlkeywords.SQLDialect(cfg.dialect))
	}
	key := linterKey{host: cfg.host}
	if cfg.dialect != "" {
		d, err := sqlkeywords.ResolveDialect(cfg.dialect)
		if err != nil {
			return nil, fmt.Errorf("%w: %q", ErrUnsupportedDialect, cfg.dialect)
		}
		key.dialect = d
	}
	l := linterFor(key)
	if cfg.jinja {
		return lintResult(jinja.Lint(l, sql, "<input>"))
	}
	return lintResult(l.LintString(sql, "<input>"))
}

// allRules keeps the SDK's 120-column L005 limit.
func allRules() []linter.Rule {
	core := lintrules.DefaultCoreConfig()
	core.MaxLineLength = 120
	return lintrules.FullRules(core)
}
