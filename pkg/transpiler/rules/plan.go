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

package rules

import (
	"errors"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// planEntry is one rewrite of a Plan: gated entries run only when the scan
// finds a node their step accepts; the others look at the statement type and
// cost nothing on statements they do not apply to.
type planEntry struct {
	gated *step
	plain func(ast.Statement) error
}

func gated(s step) planEntry                      { return planEntry{gated: &s} }
func plain(f func(ast.Statement) error) planEntry { return planEntry{plain: f} }

// Plan holds the rewrites that depend on the source and target dialect rather
// than on a fixed pair. Rewrites are keyed by what the target lacks (ILIKE,
// FETCH FIRST, typed literals, auto-increment spelling, ...) or by what only
// the source spells (ClickHouse ==, SQLite INSERT OR ..., vendor column types),
// so every source dialect benefits from each rule.
//
// A Plan is immutable and shared between goroutines. Its per-statement state
// lives in a Scanner: the caller feeds it every node of a traversal it makes
// anyway (the transpiler's row-limit pass) and then applies the rewrites whose
// construct was seen, so a statement without any of them costs no extra
// traversal.
type Plan struct {
	entries []planEntry
	steps   []*step
}

// NewPlan returns the plan for a dialect pair, or nil when it has no rewrites.
func NewPlan(from, to keywords.SQLDialect) *Plan {
	var entries []planEntry

	// Source-keyed rewrites.
	switch from {
	case keywords.DialectSQLite:
		entries = append(entries, plain(SQLiteInsertConflict(to)))
	case keywords.DialectClickHouse:
		entries = append(entries, gated(clickHouseStep))
		if to != keywords.DialectClickHouse {
			entries = append(entries, gated(clickHouseLagLeadStep(to)))
		}
	}
	// Types that mean something else in the target, read before the type
	// rewrites below rename them (meaning_types.go).
	if s, ok := meaningTypeStep(from, to); ok {
		entries = append(entries, gated(s))
	}
	if to == keywords.DialectBigQuery && from != to {
		entries = append(entries, gated(bigQueryCastStep()))
	}
	if ts, ok := columnTypeSteps(from, to); ok {
		entries = append(entries, plain(ts.create), gated(ts.cast))
	}
	if from == keywords.DialectMySQL || from == keywords.DialectMariaDB {
		if f := StripMySQLDisplayWidth(to); f != nil {
			entries = append(entries, plain(f))
		}
	}
	if from == keywords.DialectMySQL && to != keywords.DialectMySQL {
		entries = append(entries, plain(ValuesRowsPlain))
	}

	// Arithmetic both dialects accept but evaluate differently (#1050). They
	// run before the target-keyed rewrites below respell CURRENT_DATE and DATE
	// literals, so they see the operands as the source wrote them.
	if s, ok := dateArithStep(from, to); ok {
		entries = append(entries, gated(s))
	}
	if s, ok := exactSlashStep(from, to); ok {
		entries = append(entries, gated(s))
	}
	if s, ok := intDivStep(from, to); ok {
		entries = append(entries, gated(s))
	}
	if s, ok := intSlashStep(from, to); ok {
		entries = append(entries, gated(s))
	}

	// String aggregate ordering and separator spelling (string_agg.go), and
	// Oracle TRUNC(CURRENT_DATE) for targets without a support table (the
	// hazard walk rewrites it for the others).
	if s, ok := stringAggStep(from, to); ok {
		entries = append(entries, gated(s))
	}
	if from == keywords.DialectOracle && (to == keywords.DialectRedshift || to == keywords.DialectBigQuery) {
		entries = append(entries, gated(oracleTodayStep(to)))
	}

	// Target-keyed rewrites.
	entries = append(entries, gated(portableStep(to)), plain(AutoIncrementTo(to)))
	if from != to {
		// Before bareDateTimeStep, which drops the renamed call's parentheses.
		if s, ok := localTimeStep(from, to); ok {
			entries = append(entries, gated(s))
		}
		if s, ok := bareDateTimeStep(to); ok {
			entries = append(entries, gated(s))
		}
		if to == keywords.DialectPostgreSQL && (from == keywords.DialectMySQL || from == keywords.DialectMariaDB) {
			entries = append(entries, gated(stringDateStep(from)))
		}
		if s, ok := intervalSpellingStep(from, to); ok {
			entries = append(entries, gated(s))
		}
		if to == keywords.DialectPostgreSQL && (from == keywords.DialectMySQL || from == keywords.DialectMariaDB) {
			entries = append(entries, gated(jsonAggStep(from)))
		}
		if to == keywords.DialectSQLite {
			entries = append(entries, gated(substringStep()))
			if from == keywords.DialectMySQL || from == keywords.DialectMariaDB {
				entries = append(entries, gated(mysqlTrimStep()))
			}
			if from == keywords.DialectMySQL || from == keywords.DialectMariaDB || from == keywords.DialectClickHouse {
				entries = append(entries, gated(isNullStep()))
			}
		}
	}
	if from != to && lagLeadDefaultTarget(to) {
		entries = append(entries, gated(lagLeadDefaultStep(to)))
	}
	switch to {
	case keywords.DialectMySQL, keywords.DialectMariaDB:
		entries = append(entries, gated(iLikeStepFor(to)), gated(mysqlCastStep(from, to)))
		if from != keywords.DialectMySQL && from != keywords.DialectMariaDB {
			entries = append(entries, gated(valuesFunctionStep(to)))
		}
		if to == keywords.DialectMySQL {
			entries = append(entries, gated(valuesStep))
		}
	case keywords.DialectSQLite:
		entries = append(entries, gated(iLikeStepFor(to)), plain(StartTransactionToBegin(to)), gated(typedFuncStep))
		if from != to {
			entries = append(entries, gated(sqliteDateCastStep(from)))
		}
	case keywords.DialectOracle:
		entries = append(entries, gated(iLikeStepFor(to)), gated(boolStep(to)), gated(oracleCurrentDateStep))
	case keywords.DialectClickHouse:
		if from != to {
			entries = append(entries, gated(lagLeadNullStep), plain(GroupByUseNulls))
		}
	case keywords.DialectSQLServer:
		entries = append(entries,
			gated(iLikeStepFor(to)),
			plain(StartTransactionToBegin(to)),
			gated(typedCastStep),
			gated(extractStep),
			gated(currentDateStep),
			gated(intervalStep),
			gated(boolStep(to)),
		)
	}
	if f := columnDefaults(from, to); f != nil {
		entries = append(entries, plain(f))
	}
	p := &Plan{entries: entries}
	for _, e := range entries {
		if e.gated != nil {
			p.steps = append(p.steps, e.gated)
		}
	}
	return p
}

// scannerSlots is the number of constructs a Scanner tracks without
// allocating.
const scannerSlots = 16

// Scanner records which of a Plan's constructs a statement contains. The zero
// value is not usable; get one from Plan.Scanner.
type Scanner struct {
	plan      *Plan
	hit       [scannerSlots]bool
	more      []bool
	remaining int
}

// Scanner returns a scanner for one statement.
func (p *Plan) Scanner() Scanner {
	s := Scanner{plan: p, remaining: len(p.steps)}
	if len(p.steps) > scannerSlots {
		s.more = make([]bool, len(p.steps))
	}
	return s
}

func (s *Scanner) slot(i int) *bool {
	if s.more != nil {
		return &s.more[i]
	}
	return &s.hit[i]
}

// Observe records the node n. It is safe to call with nil.
func (s *Scanner) Observe(n ast.Node) {
	if s.remaining == 0 || n == nil {
		return
	}
	for i, st := range s.plan.steps {
		if h := s.slot(i); !*h && st.pred(n) {
			*h = true
			s.remaining--
		}
	}
}

// Apply runs the plan on stmt: the rewrites whose construct was observed, and
// the ones that look at the statement type alone, in plan order. A refused type
// does not stop it: the error is then a TypeErrors.
func (s *Scanner) Apply(stmt ast.Statement) error {
	if stmt == nil {
		return nil
	}
	gi := 0
	var refused TypeErrors
	for _, e := range s.plan.entries {
		if e.gated != nil {
			present := *s.slot(gi)
			gi++
			if !present {
				continue
			}
			if err := e.gated.apply(stmt); err != nil && !refused.take(err) {
				return err
			}
			continue
		}
		if err := e.plain(stmt); err != nil && !refused.take(err) {
			return err
		}
	}
	return refused.orNil()
}

// take adds the types err refuses, and reports whether it refuses any.
func (e *TypeErrors) take(err error) bool {
	more, ok := errors.AsType[TypeErrors](err)
	*e = append(*e, more...)
	return ok
}

// Run observes every node of stmt in a traversal of its own and applies the
// plan. The transpiler instead feeds Observe from a traversal it makes anyway;
// Run serves callers and tests that have none.
func (p *Plan) Run(stmt ast.Statement) error {
	if stmt == nil {
		return nil
	}
	s := p.Scanner()
	ast.Inspect(stmt, func(n ast.Node) bool {
		s.Observe(n)
		return true
	})
	return s.Apply(stmt)
}
