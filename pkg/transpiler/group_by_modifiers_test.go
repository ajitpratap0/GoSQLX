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

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTranspileGroupByModifiersFailClosed pins the trailing GROUP BY
// modifiers: every parser reads GROUP BY a WITH ROLLUP (main did too), so
// only the hazard table keeps transpile from printing it for an engine that
// rejects it (Oracle: ORA-03048; PostgreSQL, SQLite: syntax error).
func TestTranspileGroupByModifiersFailClosed(t *testing.T) {
	const (
		rollup = `SELECT a, count(*) FROM t GROUP BY a WITH ROLLUP`
		cube   = `SELECT a, count(*) FROM t GROUP BY a WITH CUBE`
		totals = `SELECT a, count(*) FROM t GROUP BY a WITH TOTALS`
	)
	refused := []struct {
		sql      string
		from, to keywords.SQLDialect
		name     string
	}{
		{rollup, ch, ora, "WITH ROLLUP"},
		{cube, ch, ora, "WITH CUBE"},
		{rollup, my, ora, "WITH ROLLUP"},
		{rollup, ch, pg, "WITH ROLLUP"},
		{rollup, ms, sl, "WITH ROLLUP"},
		{cube, ch, my, "WITH CUBE"},
		{cube, ms, mar, "WITH CUBE"},
		{totals, ch, pg, "WITH TOTALS"},
		{totals, ch, ms, "WITH TOTALS"},
	}
	for _, tc := range refused {
		out, err := Transpile(tc.sql, tc.from, tc.to)
		var uc *UnsupportedConstructError
		if !errors.As(err, &uc) {
			t.Errorf("%s -> %s %q: got %q, %v; want *UnsupportedConstructError", tc.from, tc.to, tc.sql, out, err)
			continue
		}
		if !strings.Contains(uc.Construct, tc.name) || uc.Target != tc.to {
			t.Errorf("%s -> %s: construct %q target %s, want %q for %s", tc.from, tc.to, uc.Construct, uc.Target, tc.name, tc.to)
		}
		// ROLLUP and CUBE have an equivalent the transpiler does not write;
		// the message must not claim there is none.
		if tc.name != "WITH TOTALS" {
			if msg := err.Error(); strings.Contains(msg, "no safe equivalent") || !strings.Contains(msg, "not translated automatically") {
				t.Errorf("%s -> %s: message %q, want it to say the modifier is not translated automatically", tc.from, tc.to, msg)
			}
		}
	}
	// Targets without a support table get no hazard check, so the modifiers
	// pass through unchanged there (documented in the changelog).
	for _, to := range []keywords.SQLDialect{keywords.DialectBigQuery, keywords.DialectRedshift, keywords.DialectGeneric} {
		if got, err := Transpile(cube, ch, to); err != nil || got != cube {
			t.Errorf("%s -> %s %q: got %q, %v; want it unchanged (no support table)", ch, to, cube, got, err)
		}
	}
	kept := []struct {
		sql      string
		from, to keywords.SQLDialect
	}{
		{rollup, ch, my},
		{rollup, ch, mar},
		{rollup, my, ms},
		{cube, ch, ms},
	}
	for _, tc := range kept {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil || got != tc.sql {
			t.Errorf("%s -> %s %q: got %q, %v; want it unchanged", tc.from, tc.to, tc.sql, got, err)
		}
	}
	// To ClickHouse, the subtotal rows' grouping columns are NULL as in the
	// source (ClickHouse otherwise returns 0 or '').
	if got, err := Transpile(cube, ms, ch); err != nil || got != cube+" SETTINGS group_by_use_nulls = 1" {
		t.Errorf("%s -> %s %q: got %q, %v; want group_by_use_nulls added", ms, ch, cube, got, err)
	}
}

// TestTranspileQueryGrammarTargetGates pins the verification-report repros
// for query grammar: the target's re-parse now rejects a form its engine
// rejects, so transpile fails instead of printing it, and still passes the
// form through where the target engine accepts it.
func TestTranspileQueryGrammarTargetGates(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		ok       bool
	}{
		{`SELECT a FROM t GROUP BY ()`, pg, sl, false},
		{`SELECT a FROM t GROUP BY ()`, pg, my, false},
		{`SELECT a FROM t GROUP BY ()`, pg, ora, true},
		{`SELECT * FROM t WHERE x = ANY (VALUES (1), (2))`, pg, sl, false},
		{`SELECT * FROM t WHERE x = ANY (VALUES (1), (2))`, pg, ora, false},
		{`SELECT * FROM t WHERE x > ALL (VALUES (1), (2))`, pg, ora, false},
		{`SELECT * FROM t WHERE x = ANY (VALUES (1), (2))`, pg, mar, true},
		{`SELECT * FROM t1, t2 FOR SHARE OF t1 FOR UPDATE OF t2`, my, ora, false},
		{`SELECT * FROM t1, t2 FOR SHARE OF t1 FOR UPDATE OF t2`, my, pg, true},
		{`SELECT a FROM t PROCEDURE ANALYSE()`, mar, my, false},
		{`MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN UPDATE SET (a, b) = (s.a, s.b)`, pg, ora, false},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if (err == nil) != tc.ok {
			t.Errorf("%s -> %s %q: got %q, %v; want ok=%v", tc.from, tc.to, tc.sql, got, err, tc.ok)
		}
	}
}
