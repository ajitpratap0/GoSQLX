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
// modifiers that have no equivalent in the target: every parser reads
// GROUP BY a WITH ROLLUP (main did too), so only the hazard table keeps
// transpile from printing it for an engine that rejects it. SQLite has no
// ROLLUP or CUBE in any form; MySQL and MariaDB have no CUBE (MySQL's CUBE()
// needs the HeatWave secondary engine); WITH TOTALS is ClickHouse's alone.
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
		{rollup, ms, sl, "WITH ROLLUP"},
		{rollup, my, sl, "WITH ROLLUP"},
		{cube, ch, my, "WITH CUBE"},
		{cube, ms, mar, "WITH CUBE"},
		{cube, ch, sl, "WITH CUBE"},
		{totals, ch, pg, "WITH TOTALS"},
		{totals, ch, ms, "WITH TOTALS"},
		// ROLLUP is rewritten for PostgreSQL, but WITH TOTALS still has no
		// equivalent.
		{`SELECT a, count(*) FROM t GROUP BY a WITH ROLLUP WITH TOTALS`, ch, pg, "WITH TOTALS"},
		// GROUP BY ALL names no grouping columns to put under ROLLUP();
		// Snowflake has GROUP BY ALL but no WITH ROLLUP / WITH CUBE.
		{`SELECT a, count(*) FROM t GROUP BY ALL WITH ROLLUP`, ch, sf, "WITH ROLLUP"},
		{`SELECT a, count(*) FROM t GROUP BY ALL WITH CUBE`, ch, sf, "WITH CUBE"},
		// Oracle reads neither a position (ORA-03162 for ROLLUP(1) on Oracle
		// 23ai, group_by_position_enabled FALSE) nor, in 19c, a select-list
		// alias as a GROUP BY key, so those keys stay refused as before #1042
		// instead of moving into ROLLUP() / CUBE().
		{`SELECT a, SUM(v) FROM t GROUP BY 1 WITH ROLLUP`, my, ora, "WITH ROLLUP"},
		{`SELECT a, b, SUM(v) FROM t GROUP BY a, 2 WITH CUBE`, ms, ora, "WITH CUBE"},
		{`SELECT a AS x, count(*) FROM t GROUP BY x WITH ROLLUP`, my, ora, "WITH ROLLUP"},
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
		// ROLLUP and CUBE can be written by hand as UNION ALL of the
		// grouping levels; the message must not claim there is no equivalent.
		if tc.name != "WITH TOTALS" {
			if msg := err.Error(); strings.Contains(msg, "no safe equivalent") || !strings.Contains(msg, "not translated automatically") {
				t.Errorf("%s -> %s: message %q, want it to say the modifier is not translated automatically", tc.from, tc.to, msg)
			}
		}
	}
	// Targets without a support table get no hazard check and no rewrite,
	// so the modifiers pass through unchanged there (documented in the
	// changelog).
	for _, to := range []keywords.SQLDialect{keywords.DialectBigQuery, keywords.DialectRedshift, keywords.DialectGeneric} {
		if got, err := Transpile(cube, ch, to); err != nil || got != cube {
			t.Errorf("%s -> %s %q: got %q, %v; want it unchanged (no support table)", ch, to, cube, got, err)
		}
	}
}

// TestTranspileGroupByRollupCubeMatrix is the source x target matrix for the
// trailing GROUP BY modifiers (#1042). WITH ROLLUP over the whole GROUP BY
// list is ROLLUP() over the same list, and WITH CUBE is CUBE(): checked on
// live engines (PostgreSQL 17, Oracle 23ai, Azure SQL Edge, MySQL 8.4,
// MariaDB 11, ClickHouse) with the same rows, NULL subtotal rows included.
// Targets that accept the WITH form keep it; PostgreSQL, Oracle and Snowflake
// (from its documentation) get the function form; the rest refuse.
func TestTranspileGroupByRollupCubeMatrix(t *testing.T) {
	const (
		rollup   = `SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`
		cube     = `SELECT a, b, count(*) FROM t GROUP BY a, b WITH CUBE`
		totals   = `SELECT a, b, count(*) FROM t GROUP BY a, b WITH TOTALS`
		rollupFn = `SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b)`
		cubeFn   = `SELECT a, b, count(*) FROM t GROUP BY CUBE(a, b)`
		refuse   = "refuse"
		same     = "same"
	)
	var (
		bq  = keywords.DialectBigQuery
		rs  = keywords.DialectRedshift
		gen = keywords.DialectGeneric
	)
	targets := []keywords.SQLDialect{pg, my, mar, sl, ms, ora, sf, ch, bq, rs, gen}
	forms := []struct {
		sql     string
		sources []keywords.SQLDialect
		want    map[keywords.SQLDialect]string
	}{
		{rollup, []keywords.SQLDialect{my, mar, ms, ch}, map[keywords.SQLDialect]string{
			pg: rollupFn, ora: rollupFn, sf: rollupFn,
			my: same, mar: same, ms: same, ch: same,
			sl: refuse,
			bq: same, rs: same, gen: same,
		}},
		{cube, []keywords.SQLDialect{ms, ch}, map[keywords.SQLDialect]string{
			pg: cubeFn, ora: cubeFn, sf: cubeFn,
			ms: same, ch: same,
			my: refuse, mar: refuse, sl: refuse,
			bq: same, rs: same, gen: same,
		}},
		{totals, []keywords.SQLDialect{ch}, map[keywords.SQLDialect]string{
			ch: same,
			pg: refuse, my: refuse, mar: refuse, sl: refuse, ms: refuse, ora: refuse, sf: refuse,
			bq: same, rs: same, gen: same,
		}},
	}
	for _, f := range forms {
		for _, from := range f.sources {
			for _, to := range targets {
				want, ok := f.want[to]
				if !ok {
					t.Fatalf("no expectation for %s in %q", to, f.sql)
				}
				got, err := Transpile(f.sql, from, to)
				switch want {
				case refuse:
					var uc *UnsupportedConstructError
					if !errors.As(err, &uc) {
						t.Errorf("%s -> %s %q: got %q, %v; want *UnsupportedConstructError", from, to, f.sql, got, err)
					}
					continue
				case same:
					want = f.sql
				}
				if err != nil || got != want {
					t.Errorf("%s -> %s %q:\n got  %q, %v\n want %q", from, to, f.sql, got, err, want)
				}
			}
		}
	}
}

// TestTranspileGroupByRollupRewriteShapes pins where the WITH ROLLUP / WITH
// CUBE rewrite applies: in every SELECT of the statement, with the clauses
// around GROUP BY kept, and only when the whole GROUP BY list is plain
// expressions (that is what the trailing modifier covers).
func TestTranspileGroupByRollupRewriteShapes(t *testing.T) {
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		{`SELECT a, SUM(v) FROM t GROUP BY a WITH ROLLUP HAVING SUM(v) > 20 ORDER BY a`, my, pg,
			`SELECT a, SUM(v) FROM t GROUP BY ROLLUP(a) HAVING SUM(v) > 20 ORDER BY a`},
		{`SELECT a, b, SUM(v), GROUPING(a) FROM t GROUP BY a, b WITH ROLLUP`, my, ora,
			`SELECT a, b, SUM(v), GROUPING(a) FROM t GROUP BY ROLLUP(a, b)`},
		{`SELECT a + 1, SUM(v) FROM t GROUP BY a + 1 WITH ROLLUP`, mar, pg,
			`SELECT a + 1, SUM(v) FROM t GROUP BY ROLLUP(a + 1)`},
		{`SELECT x.a, SUM(x.v) FROM (SELECT a, v FROM t) x GROUP BY x.a WITH ROLLUP ORDER BY x.a LIMIT 5`, my, pg,
			`SELECT x.a, SUM(x.v) FROM (SELECT a, v FROM t) x GROUP BY ROLLUP(x.a) ORDER BY x.a LIMIT 5`},
		{`SELECT * FROM (SELECT a, count(*) AS n FROM t GROUP BY a WITH ROLLUP) AS s`, my, pg,
			`SELECT * FROM (SELECT a, count(*) AS n FROM t GROUP BY ROLLUP(a)) s`},
		{`WITH c AS (SELECT a, count(*) AS n FROM t GROUP BY a WITH CUBE) SELECT * FROM c`, ms, pg,
			`WITH c AS (SELECT a, count(*) AS n FROM t GROUP BY CUBE(a)) SELECT * FROM c`},
		{`SELECT a, count(*) FROM t GROUP BY a WITH ROLLUP UNION ALL SELECT b, count(*) FROM u GROUP BY b WITH ROLLUP`, my, sf,
			`SELECT a, count(*) FROM t GROUP BY ROLLUP(a) UNION ALL SELECT b, count(*) FROM u GROUP BY ROLLUP(b)`},
		{`SELECT a, count(*) FROM t WHERE a IN (SELECT a FROM u GROUP BY a WITH ROLLUP) GROUP BY a`, my, pg,
			`SELECT a, count(*) FROM t WHERE a IN (SELECT a FROM u GROUP BY ROLLUP(a)) GROUP BY a`},
		// PostgreSQL reads ROLLUP(1) as the first select column (the same
		// rows as MySQL GROUP BY 1 WITH ROLLUP, checked on PostgreSQL 17);
		// the Oracle guard is Oracle's alone.
		{`SELECT a, SUM(v) FROM t GROUP BY 1 WITH ROLLUP`, my, pg,
			`SELECT a, SUM(v) FROM t GROUP BY ROLLUP(1)`},
		// Oracle: a qualified name, or an alias that names its own column,
		// is still a column key.
		{`SELECT t.a AS x, count(*) FROM t GROUP BY t.a WITH ROLLUP`, my, ora,
			`SELECT t.a AS x, count(*) FROM t GROUP BY ROLLUP(t.a)`},
		{`SELECT a AS a, count(*) FROM t GROUP BY a WITH ROLLUP`, my, ora,
			`SELECT a AS a, count(*) FROM t GROUP BY ROLLUP(a)`},
		// The reverse direction: a GROUP BY that is one ROLLUP() over plain
		// expressions is exactly WITH ROLLUP, which MariaDB needs (it has no
		// ROLLUP() function form).
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b)`, pg, mar,
			`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`},
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b) LIMIT 3`, pg, mar,
			`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP LIMIT 3`},
		{`SELECT a, count(*) FROM t GROUP BY ROLLUP(a)`, ms, mar,
			`SELECT a, count(*) FROM t GROUP BY a WITH ROLLUP`},
		// Not one plain ROLLUP(): no exact WITH ROLLUP equivalent, so the
		// output is unchanged (as before #1042).
		{`SELECT a, b, count(*) FROM t GROUP BY a, ROLLUP(b)`, pg, mar,
			`SELECT a, b, count(*) FROM t GROUP BY a, ROLLUP(b)`},
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, (a, b))`, pg, mar,
			`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, (a, b))`},
		// MariaDB refuses WITH ROLLUP with ORDER BY (error 1221), so there is
		// no MariaDB form to write; the output is unchanged from v1.18.2 and
		// MariaDB still rejects it (a known limit, see CLI_GUIDE).
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b) ORDER BY a`, pg, mar,
			`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b) ORDER BY a`},
		// The source already is MariaDB: no target-side rewrite.
		{`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`, mar, mar,
			`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`},
		// MySQL 8.4 runs ROLLUP() itself; PostgreSQL to MySQL is unchanged.
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b)`, pg, my,
			`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b)`},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil || got != tc.want {
			t.Errorf("%s -> %s %q:\n got  %q, %v\n want %q", tc.from, tc.to, tc.sql, got, err, tc.want)
		}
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
