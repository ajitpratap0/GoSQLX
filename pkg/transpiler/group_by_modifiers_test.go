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

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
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
		// Oracle and SQL Server read no position, and a placeholder cannot be
		// written twice.
		{`SELECT a + ?, SUM(v) FROM t GROUP BY 1 WITH ROLLUP`, my, ora, "GROUP BY position"},
		{`SELECT *, SUM(v) FROM t GROUP BY 2`, my, ms, "GROUP BY position"},
		{`SELECT 'x', SUM(v) FROM t GROUP BY 1`, my, ms, "GROUP BY position"},
		{`SELECT a, SUM(v) FROM t GROUP BY 2`, my, ms, "GROUP BY position"},
		// BigQuery and Redshift have ROLLUP() / CUBE() but neither trailing
		// modifier (from their documentation): GROUP BY ALL leaves nothing
		// to rewrite, and WITH TOTALS has no equivalent.
		{`SELECT a, count(*) FROM t GROUP BY ALL WITH ROLLUP`, ch, bq, "WITH ROLLUP"},
		{totals, ch, bq, "WITH TOTALS"},
		{totals, ch, rs, "WITH TOTALS"},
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
	// The generic target has no support table, so the modifiers pass
	// through unchanged there (documented in the changelog).
	if got, err := Transpile(cube, ch, keywords.DialectGeneric); err != nil || got != cube {
		t.Errorf("%s -> generic %q: got %q, %v; want it unchanged (no support table)", ch, cube, got, err)
	}
}

// TestTranspileGroupByRollupCubeMatrix is the source x target matrix for the
// trailing GROUP BY modifiers (#1042). WITH ROLLUP over the whole GROUP BY
// list is ROLLUP() over the same list, and WITH CUBE is CUBE(): checked on
// live engines (PostgreSQL 17, Oracle 23ai, Azure SQL Edge, MySQL 8.4,
// MariaDB 11, ClickHouse with Nullable keys) with the same rows, NULL subtotal
// rows included (TestClickHouseGroupingFormsTranslated).
// Targets that accept the WITH form keep it; PostgreSQL, Oracle, Snowflake,
// BigQuery and Redshift (the last three from their documentation) get the
// function form; the rest refuse.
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
			bq: rollupFn, rs: rollupFn, gen: same,
		}},
		{cube, []keywords.SQLDialect{ms, ch}, map[keywords.SQLDialect]string{
			pg: cubeFn, ora: cubeFn, sf: cubeFn,
			ms: same, ch: same,
			my: refuse, mar: refuse, sl: refuse,
			bq: cubeFn, rs: cubeFn, gen: same,
		}},
		{totals, []keywords.SQLDialect{ch}, map[keywords.SQLDialect]string{
			ch: same,
			pg: refuse, my: refuse, mar: refuse, sl: refuse, ms: refuse, ora: refuse, sf: refuse,
			bq: refuse, rs: refuse, gen: refuse,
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
					// To ClickHouse, the subtotal rows' grouping columns are
					// NULL as in the source (ClickHouse otherwise returns 0
					// or '').
					if to == ch && from != ch {
						want += " SETTINGS group_by_use_nulls = 1"
					}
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
			`SELECT a, SUM(v) FROM t GROUP BY ROLLUP(a) HAVING SUM(v) > 20 ORDER BY a NULLS FIRST`},
		{`SELECT a, b, SUM(v), GROUPING(a) FROM t GROUP BY a, b WITH ROLLUP`, my, ora,
			`SELECT a, b, SUM(v), GROUPING(a) FROM t GROUP BY ROLLUP(a, b)`},
		{`SELECT a + 1, SUM(v) FROM t GROUP BY a + 1 WITH ROLLUP`, mar, pg,
			`SELECT a + 1, SUM(v) FROM t GROUP BY ROLLUP(a + 1)`},
		{`SELECT x.a, SUM(x.v) FROM (SELECT a, v FROM t) x GROUP BY x.a WITH ROLLUP ORDER BY x.a LIMIT 5`, my, pg,
			`SELECT x.a, SUM(x.v) FROM (SELECT a, v FROM t) x GROUP BY ROLLUP(x.a) ORDER BY x.a NULLS FIRST LIMIT 5`},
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
		// is a column key.
		{`SELECT t.a AS x, count(*) FROM t GROUP BY t.a WITH ROLLUP`, my, ora,
			`SELECT t.a AS x, count(*) FROM t GROUP BY ROLLUP(t.a)`},
		{`SELECT a AS a, count(*) FROM t GROUP BY a WITH ROLLUP`, my, ora,
			`SELECT a AS a, count(*) FROM t GROUP BY ROLLUP(a)`},
		// Oracle 23ai reads a select-list alias in GROUP BY and inside
		// ROLLUP() / CUBE(), and a name that is both an alias and a column
		// is the column there, as in MySQL (checked on live engines).
		{`SELECT a AS x, count(*) FROM t GROUP BY x WITH ROLLUP`, my, ora,
			`SELECT a AS x, count(*) FROM t GROUP BY ROLLUP(x)`},
		{`SELECT a + 1 AS x, count(*) FROM t GROUP BY x WITH CUBE`, ms, ora,
			`SELECT a + 1 AS x, count(*) FROM t GROUP BY CUBE(x)`},
		{`SELECT b AS a, count(*) FROM t GROUP BY a, b WITH ROLLUP`, my, ora,
			`SELECT b AS a, count(*) FROM t GROUP BY ROLLUP(a, b)`},
		// The reverse direction: a GROUP BY that is one ROLLUP() over plain
		// expressions is exactly WITH ROLLUP, which MariaDB needs (it has no
		// ROLLUP() function form).
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b)`, pg, mar,
			`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP`},
		{`SELECT a, b, count(*) FROM t GROUP BY ROLLUP(a, b) LIMIT 3`, pg, mar,
			`SELECT a, b, count(*) FROM t GROUP BY a, b WITH ROLLUP LIMIT 3`},
		{`SELECT a, count(*) FROM t GROUP BY ROLLUP(a)`, ms, mar,
			`SELECT a, count(*) FROM t GROUP BY a WITH ROLLUP`},
		// Not one plain ROLLUP() (a, ROLLUP(b) or ROLLUP(a, (a, b))): no
		// WITH ROLLUP equivalent, refused for MariaDB (see
		// TestTranspileGroupingFormsTargetSupport).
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

// TestTranspileGroupingFormsTargetSupport is the support table for the
// standard grouping forms (#1042): every GoSQLX target parser reads ROLLUP(),
// CUBE(), GROUPING SETS and GROUPING(), so only this table keeps transpile
// from printing a form the target engine rejects. Each refusal and each
// still-allowed form was run on the live engine (PostgreSQL 17, MySQL 8.4,
// MariaDB 11, SQL Server, Oracle 23ai, ClickHouse, SQLite 3.54); BigQuery,
// Redshift and Snowflake rows follow their documentation. want is the output,
// or "refuse: <construct>" for an *UnsupportedConstructError naming it.
func TestTranspileGroupingFormsTargetSupport(t *testing.T) {
	const (
		rollupFn = `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a, b)`
		cubeFn   = `SELECT a, b, SUM(v) FROM t GROUP BY CUBE(a, b)`
		sets     = `SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS((a), (b), ())`
		mixed    = `SELECT a, b, SUM(v) FROM t GROUP BY a, ROLLUP(b)`
		mixedCub = `SELECT a, b, SUM(v) FROM t GROUP BY a, CUBE(b)`
		twoExt   = `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a), CUBE(b)`
		twoRoll  = `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a), ROLLUP(b)`
		extFirst = `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a), b`
		mixedSet = `SELECT a, b, SUM(v) FROM t GROUP BY a, GROUPING SETS((b), ())`
		nested   = `SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(ROLLUP(a), (b))`
		rowItem  = `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a, (a, b))`
		rollupOB = `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a, b) ORDER BY a, b`
		useNulls = ` SETTINGS group_by_use_nulls = 1`
		withOB   = `SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH ROLLUP ORDER BY a, b`
		grpRoll  = `SELECT a, b, SUM(v), GROUPING(a) FROM t GROUP BY ROLLUP(a, b)`
		grpWith  = `SELECT a, b, SUM(v), GROUPING(a) FROM t GROUP BY a, b WITH ROLLUP`
		grpPlain = `SELECT a, SUM(v), GROUPING(a) FROM t GROUP BY a`
		posPlain = `SELECT a, SUM(v) FROM t GROUP BY 1`
		posWith  = `SELECT a, SUM(v) FROM t GROUP BY 1 WITH ROLLUP`
		posFn    = `SELECT a, SUM(v) FROM t GROUP BY ROLLUP(1)`
		posSets  = `SELECT a, SUM(v) FROM t GROUP BY GROUPING SETS((1), ())`
		cubeOB   = `SELECT a, b, SUM(v) FROM t GROUP BY CUBE(a, b) ORDER BY 1`
		rowOB    = `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a, (a, b)) ORDER BY a`
		rowKey   = `SELECT a, b, SUM(v) FROM t GROUP BY (a, b)`
		rowFlat  = `SELECT a, b, SUM(v) FROM t GROUP BY a, b`
		rowConst = `SELECT b, a, SUM(v) FROM t GROUP BY (1, a)`
		srcConst = `SELECT SUM(v) FROM t GROUP BY 1`
		srcFn    = `SELECT SUM(v) FROM t GROUP BY ROLLUP(1)`
		srcSets  = `SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS((a, b), (1))`

		cRollup   = "refuse: GROUP BY ROLLUP(...)"
		cCube     = "refuse: GROUP BY CUBE(...)"
		cSets     = "refuse: GROUP BY GROUPING SETS"
		cMixed    = "refuse: combined with other GROUP BY keys"
		cNested   = "refuse: inside GROUPING SETS"
		cRow      = "refuse: row value inside ROLLUP"
		cOrderBy  = "refuse: with ORDER BY"
		cGrouping = "refuse: GROUPING()"
		cNoRollup = "refuse: GROUPING() without ROLLUP"
		cPosition = "refuse: GROUP BY position"
		cConstant = "refuse: GROUP BY position inside ROLLUP, CUBE or GROUPING SETS"
		cRowConst = "refuse: a row value GROUP BY key holding a constant"
		cRowWith  = "refuse: a row value GROUP BY key with WITH ROLLUP"
		cSrcConst = "refuse: integer GROUP BY key"
		cRowPos   = "refuse: integer inside a row value GROUP BY key"
	)
	cases := []struct {
		sql      string
		from, to keywords.SQLDialect
		want     string
	}{
		// SQLite has no grouping forms and no GROUPING().
		{rollupFn, pg, sl, cRollup},
		{cubeFn, pg, sl, cCube},
		{sets, pg, sl, cSets},
		{grpPlain, pg, sl, cGrouping},
		{posPlain, pg, sl, posPlain},

		// MySQL 8.4: ROLLUP() alone, over single values, with ORDER BY and
		// positions; no CUBE() (HeatWave only, error 3889), no GROUPING SETS,
		// no other key beside ROLLUP(); GROUPING() only with ROLLUP (1111).
		{rollupFn, pg, my, rollupFn},
		// The ORDER BY keys get PostgreSQL's NULL placement (null_ordering.go).
		{rollupOB, pg, my, `SELECT a, b, SUM(v) FROM t GROUP BY ROLLUP(a, b) ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a, CASE WHEN b IS NULL THEN 1 ELSE 0 END, b`},
		{posFn, pg, my, posFn},
		{grpRoll, pg, my, grpRoll},
		{cubeFn, pg, my, cCube},
		{sets, pg, my, cSets},
		{mixed, pg, my, cMixed},
		{twoRoll, ora, my, cMixed},
		{rowItem, pg, my, cRow},
		{grpPlain, pg, my, cNoRollup},
		{withOB, mar, my, withOB},

		// MariaDB 11: only the trailing WITH ROLLUP, never with ORDER BY
		// (1221), and no GROUPING().
		{rollupFn, pg, mar, `SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH ROLLUP`},
		{posFn, pg, mar, posWith},
		{cubeFn, pg, mar, cCube},
		{sets, pg, mar, cSets},
		{mixed, pg, mar, cRollup},
		{rowItem, pg, mar, cRollup},
		{rollupOB, pg, mar, cOrderBy},
		// A form MariaDB lacks is refused for itself even with ORDER BY:
		// sorting outside would not help (CUBE: error 1630).
		{cubeOB, ora, mar, cCube},
		{rowOB, pg, mar, cRollup},
		{withOB, my, mar, cOrderBy},
		{grpWith, my, mar, cGrouping},
		{grpRoll, pg, mar, cGrouping},
		{grpPlain, pg, mar, cGrouping},
		{`SELECT * FROM (SELECT a, SUM(v) AS s FROM t GROUP BY a WITH ROLLUP) AS x ORDER BY a`, my, mar,
			`SELECT * FROM (SELECT a, SUM(v) AS s FROM t GROUP BY a WITH ROLLUP) x ORDER BY a`},

		// ClickHouse: each form alone, never beside another key or nested,
		// with group_by_use_nulls so subtotal rows hold NULL as in the source.
		{rollupFn, pg, ch, rollupFn + useNulls},
		{cubeFn, pg, ch, cubeFn + useNulls},
		{sets, pg, ch, sets + useNulls},
		{rowItem, pg, ch, rowItem + useNulls},
		{rollupOB, pg, ch, rollupOB + useNulls},
		{grpPlain, pg, ch, grpPlain},
		{mixed, pg, ch, cMixed},
		{mixedSet, pg, ch, cMixed},
		{twoExt, ora, ch, cMixed},
		{nested, pg, ch, cNested},

		// The position becomes its expression, because
		// Oracle 23ai (group_by_position_enabled FALSE) and SQL Server read
		// an integer GROUP BY key as a constant, not a position: ORA-03162,
		// error 164.
		{posPlain, my, ora, `SELECT a, SUM(v) FROM t GROUP BY a`},
		{posWith, my, ora, `SELECT a, SUM(v) FROM t GROUP BY ROLLUP(a)`},
		{posFn, pg, ora, `SELECT a, SUM(v) FROM t GROUP BY ROLLUP(a)`},
		{posSets, pg, ora, `SELECT a, SUM(v) FROM t GROUP BY GROUPING SETS((a), ())`},
		{posPlain, my, ms, `SELECT a, SUM(v) FROM t GROUP BY a`},
		{posWith, my, ms, `SELECT a, SUM(v) FROM t GROUP BY a WITH ROLLUP`},
		{posFn, pg, ms, `SELECT a, SUM(v) FROM t GROUP BY ROLLUP(a)`},
		{`SELECT a + 1, SUM(v) FROM t GROUP BY a + 1`, my, ora, `SELECT a + 1, SUM(v) FROM t GROUP BY a + 1`},
		{mixed, pg, ora, mixed},
		{nested, pg, ora, nested},
		{mixed, pg, ms, mixed},
		{nested, pg, ms, nested},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(GROUPING SETS((a)), (b))`, pg, ms, cNested},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(GROUPING SETS((a)), (b))`, pg, ora, cNested},
		{grpPlain, pg, ms, grpPlain},

		// PostgreSQL and Snowflake read every form, positions included.
		{posWith, my, pg, `SELECT a, SUM(v) FROM t GROUP BY ROLLUP(1)`},
		{mixed, ora, pg, mixed},
		{mixed, pg, sf, mixed},
		{mixedSet, pg, sf, mixedSet},

		// BigQuery: one ROLLUP / CUBE / GROUPING SETS as the whole GROUP BY,
		// ordinals included.
		{`SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH ROLLUP`, my, bq, rollupFn},
		{`SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH CUBE`, ms, bq, cubeFn},
		{posWith, my, bq, `SELECT a, SUM(v) FROM t GROUP BY ROLLUP(1)`},
		{sets, pg, bq, sets},
		{nested, pg, bq, nested},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(GROUPING SETS((a)), (b))`, pg, bq, cNested},
		{grpRoll, pg, bq, grpRoll},
		{mixed, pg, bq, cMixed},
		{twoExt, pg, bq, cMixed},

		// Redshift: plain keys followed by one ROLLUP() or CUBE() (partial
		// ROLLUP / CUBE), no constant inside an aggregation extension.
		{`SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH ROLLUP`, my, rs, rollupFn},
		{`SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH CUBE`, ms, rs, cubeFn},
		{mixed, pg, rs, mixed},
		{mixedCub, pg, rs, mixedCub},
		{nested, pg, rs, nested},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(GROUPING SETS((a)), (b))`, pg, rs,
			`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(GROUPING SETS((a)), (b))`},
		{posPlain, my, rs, posPlain},
		{extFirst, pg, rs, cMixed},
		{twoExt, pg, rs, cMixed},
		{mixedSet, pg, rs, cMixed},
		{posWith, my, rs, cConstant},
		{posFn, pg, rs, `SELECT a, SUM(v) FROM t GROUP BY ROLLUP(a)`},

		// A row value GROUP BY key is written as its elements for MySQL,
		// MariaDB (error 1241), SQLite ("row value misused") and SQL Server
		// (error 102): the same groups on every engine. PostgreSQL, Oracle
		// and ClickHouse read the row; Snowflake, BigQuery and Redshift copy
		// it as before (documentation only, plain GROUP BY not walked).
		{rowKey, pg, my, rowFlat},
		{rowKey, ora, mar, rowFlat},
		{rowKey, ch, sl, rowFlat},
		{rowKey, pg, ms, rowFlat},
		{rowKey, pg, ora, rowKey},
		{rowKey, pg, ch, rowKey},
		// BigQuery, Redshift and Snowflake document no row value GROUP BY
		// key, so it is written as its elements for them too.
		{rowKey, pg, bq, rowFlat},
		{rowKey, my, bq, rowFlat},
		{rowKey, pg, rs, rowFlat},
		{rowKey, ora, sf, rowFlat},
		{`SELECT x FROM (SELECT a AS x, b, SUM(v) FROM t GROUP BY (a, b)) s`, ora, rs,
			`SELECT x FROM (SELECT a AS x, b, SUM(v) FROM t GROUP BY a, b) s`},
		{rowConst, pg, bq, `SELECT b, a, SUM(v) FROM t GROUP BY 1, a`},
		{rowConst, ch, rs, cRowConst},
		{`SELECT a, b, SUM(v) FROM t GROUP BY (a, b), ROLLUP(v)`, pg, bq, cMixed},
		{`SELECT a, b, SUM(v) FROM t GROUP BY ((a, b), v) ORDER BY a`, pg, my,
			`SELECT a, b, SUM(v) FROM t GROUP BY a, b, v ORDER BY CASE WHEN a IS NULL THEN 1 ELSE 0 END, a`},
		{`SELECT a, b, SUM(v) FROM t GROUP BY (a, b), ROLLUP(v)`, pg, ms,
			`SELECT a, b, SUM(v) FROM t GROUP BY a, b, ROLLUP(v)`},
		{`SELECT a, b, SUM(v) FROM t GROUP BY (a, b), ROLLUP(v)`, pg, my, cMixed},
		// An integer in the row is a position in PostgreSQL but a constant in
		// Oracle and ClickHouse, so only PostgreSQL's row is written out.
		{rowConst, pg, my, `SELECT b, a, SUM(v) FROM t GROUP BY 1, a`},
		{rowConst, pg, ms, cPosition},
		{rowConst, ora, my, cRowConst},
		{rowConst, ch, mar, cRowConst},
		// An integer inside a row key is a position in PostgreSQL only
		// (Oracle and ClickHouse: a constant).
		{rowConst, ora, pg, cRowPos},
		{rowConst, ch, pg, cRowPos},
		{rowConst, ora, ch, rowConst},
		{rowConst, ch, ora, rowConst},
		// WITH ROLLUP over a row has one level for the whole row.
		{`SELECT a, b, SUM(v) FROM t GROUP BY (a, b) WITH ROLLUP`, ch, my, cRowWith},

		// Oracle (group_by_position_enabled FALSE) reads an integer GROUP BY
		// key as a constant, also inside ROLLUP, CUBE and GROUPING SETS; SQL
		// Server rejects it (error 164). Every other target reads it as a
		// select-list position, which would change the query.
		{srcConst, ora, pg, cSrcConst},
		{srcConst, ora, my, cSrcConst},
		{srcConst, ora, mar, cSrcConst},
		{srcConst, ora, sl, cSrcConst},
		{srcConst, ora, ch, cSrcConst},
		{srcConst, ora, sf, cSrcConst},
		{srcConst, ora, bq, cSrcConst},
		{srcConst, ora, rs, cSrcConst},
		{posPlain, ora, pg, cSrcConst},
		{srcFn, ora, pg, cSrcConst},
		{srcFn, ora, my, cSrcConst},
		{srcFn, ora, mar, cSrcConst},
		{srcFn, ora, ch, cSrcConst},
		{`SELECT SUM(v) FROM t GROUP BY CUBE(1)`, ora, sf, cSrcConst},
		{srcSets, ora, pg, cSrcConst},
		{srcSets, ora, bq, cSrcConst},
		{srcSets, ora, sf, cSrcConst},
		{srcSets, ora, rs, cConstant},
		{srcConst, ms, pg, cSrcConst},
		{srcConst, ms, my, cSrcConst},
		{srcFn, ms, mar, cSrcConst},
		{srcSets, ms, ch, cSrcConst},
		// Both read it as a constant / reject it: the target rule applies.
		{srcConst, ora, ms, cPosition},
		{srcConst, ms, ora, cPosition},
		// Other keys from Oracle are copied; a ClickHouse integer key is a
		// position as in the target.
		{`SELECT a + 1, SUM(v) FROM t GROUP BY a + 1, 'x'`, ora, pg, `SELECT a + 1, SUM(v) FROM t GROUP BY a + 1, 'x'`},
		{posPlain, ch, pg, posPlain},
		{posPlain, sf, my, posPlain},

		// Snowflake: plain keys, then one ROLLUP, CUBE or GROUPING SETS,
		// over column aliases, positions and expressions; a grouping set is
		// one item or a parenthesized list. Nested grouping forms, row values
		// inside them and other mixes are not documented and are refused.
		{rollupFn, pg, sf, rollupFn},
		{cubeFn, pg, sf, cubeFn},
		{sets, pg, sf, sets},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS((a, b), (a), ())`, pg, sf,
			`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS((a, b), (a), ())`},
		{posFn, pg, sf, posFn},
		{mixedCub, pg, sf, mixedCub},
		{grpRoll, pg, sf, grpRoll},
		{nested, pg, sf, cNested},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(GROUPING SETS((a)), (b))`, pg, sf, cNested},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(CUBE(a), (b))`, ora, sf, cNested},
		{rowItem, pg, sf, cRow},
		{`SELECT a, b, SUM(v) FROM t GROUP BY CUBE(a, (a, b))`, pg, sf, cRow},
		{`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(((a, b)), (b))`, pg, sf, cRow},
		{extFirst, pg, sf, cMixed},
		{twoExt, pg, sf, cMixed},
		{twoRoll, ora, sf, cMixed},

		// The checks reach every SELECT of the statement.
		{`SELECT x.a FROM (SELECT a, b, SUM(v) FROM t GROUP BY CUBE(a, b)) x`, pg, my, cCube},
		{`SELECT a FROM t UNION ALL SELECT a FROM u GROUP BY a, ROLLUP(b)`, pg, ch, cMixed},
		// A GROUPING() in a subquery belongs to that subquery's GROUP BY.
		{`SELECT a, (SELECT GROUPING(b) FROM u GROUP BY ROLLUP(b) LIMIT 1) FROM t GROUP BY a WITH ROLLUP`, mar, my,
			`SELECT a, (SELECT GROUPING(b) FROM u GROUP BY ROLLUP(b) LIMIT 1) FROM t GROUP BY a WITH ROLLUP`},
	}
	for _, tc := range cases {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if name, ok := strings.CutPrefix(tc.want, "refuse: "); ok {
			var uc *UnsupportedConstructError
			if !errors.As(err, &uc) || uc.Target != tc.to || !strings.Contains(uc.Construct, name) {
				t.Errorf("%s -> %s %q: got %q, %v; want a refusal naming %q", tc.from, tc.to, tc.sql, got, err, name)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s -> %s %q:\n got  %q, %v\n want %q", tc.from, tc.to, tc.sql, got, err, tc.want)
		}
	}
}

// TestGroupingPrefilterEquivalence pins the GROUP BY prefilter that
// skips the grouping walk for BigQuery and Redshift, which have no other
// target table: the filtered and unfiltered pipelines agree on every grouping
// form, in any letter case, and on SQL without one.
func TestGroupingPrefilterEquivalence(t *testing.T) {
	sqls := []string{
		`SELECT a, b, SUM(v) FROM t GROUP BY a, b WITH ROLLUP`,
		`select a, sum(v) from t group by a with cube`,
		`SELECT a, count(*) FROM t GrOuP BY ALL WITH ROLLUP`,
		`SELECT a, count(*) FROM t GROUP BY a WITH TOTALS`,
		`SELECT a, b, SUM(v) FROM t GROUP BY a, ROLLUP(b)`,
		`SELECT a, b, SUM(v) FROM t GROUP BY GROUPING SETS(GROUPING SETS((a)), (b))`,
		`SELECT a, b, SUM(v) FROM t GROUP BY (a, b)`,
		`SELECT a, SUM(v) FROM t GROUP BY 1 WITH ROLLUP`,
		`SELECT x FROM (SELECT a AS x FROM t GROUP BY a WITH ROLLUP) s`,
		`SELECT a, SUM(v) FROM t WHERE a > 1 ORDER BY a LIMIT 3`,
		`SELECT u.a, COUNT(*) FROM t JOIN u ON t.id = u.id HAVING COUNT(*) > 1`,
		`SELECT u.a, COUNT(*) FROM t JOIN u ON t.id = u.id GROUP BY u.a HAVING COUNT(*) > 1 ORDER BY 2`,
		`SELECT a, GROUPING(a) FROM t GROUP BY a`,
		`SELECT a, SUM(v) FROM t GROUP BY ROLLUP(1)`,
		`SELECT a, b, SUM(v) FROM t GROUP BY a, b, ROLLUP(v)`,
		`SELECT a, b, SUM(v) FROM t GROUP BY Cube(a), b`,
	}
	froms := []keywords.SQLDialect{pg, my, mar, ms, ora, sl, sf, ch, bq, rs}
	for _, sql := range sqls {
		for _, from := range froms {
			for _, to := range []keywords.SQLDialect{bq, rs} {
				checkPrefilterEquivalent(t, sql, from, to)
			}
		}
	}
}

// TestGroupingOrderByRefusalNamesForm pins the name of the ORDER BY refusal
// (MariaDB error 1221): it names the grouping form the SELECT holds, so a
// CUBE(...) is never reported as ROLLUP(...).
func TestGroupingOrderByRefusalNamesForm(t *testing.T) {
	g := groupingTargets[dMariaDB]
	g.rollup, g.cube = true, true // a row with both functions but no ORDER BY beside them
	for sql, want := range map[string]string{
		`SELECT a, SUM(v) FROM t GROUP BY CUBE(a) ORDER BY a`:   "GROUP BY CUBE(...) with ORDER BY",
		`SELECT a, SUM(v) FROM t GROUP BY ROLLUP(a) ORDER BY a`: "GROUP BY ROLLUP(...) with ORDER BY",
	} {
		tree, err := parser.ParseWithDialect(sql, keywords.DialectPostgreSQL)
		if err != nil {
			t.Fatal(err)
		}
		s, ok := tree.Statements[0].(*ast.SelectStatement)
		if !ok {
			t.Fatalf("got %T", tree.Statements[0])
		}
		e := groupingRefusal(s, g, keywords.DialectPostgreSQL, true)
		ast.ReleaseAST(tree)
		if e == nil || e.Construct != want {
			t.Errorf("%q: got %+v, want %q", sql, e, want)
		}
	}
	// Through Transpile, MariaDB has no CUBE(): it is refused as CUBE.
	_, err := Transpile(`SELECT a, b, SUM(v) FROM t GROUP BY CUBE(a, b) ORDER BY a`, ora, mar)
	var uc *UnsupportedConstructError
	if !errors.As(err, &uc) || uc.Construct != "GROUP BY CUBE(...)" {
		t.Errorf("CUBE with ORDER BY to MariaDB: got %v", err)
	}
}

// TestGroupingWalkSkippedWithoutGroupBy pins the fast path for BigQuery and
// Redshift, which have no target table besides the grouping rows: a
// statement without GROUP BY (or WITH TOTALS) is not walked, so it costs no
// more than before the grouping rows, while a GROUP BY statement is walked
// (its row value keys are flattened).
func TestGroupingWalkSkippedWithoutGroupBy(t *testing.T) {
	for _, to := range []keywords.SQLDialect{bq, rs} {
		for _, sql := range []string{
			`SELECT a, b FROM t WHERE a > 1 ORDER BY a LIMIT 3`,
			`SELECT u.a, COUNT(*) FROM t JOIN u ON t.id = u.id HAVING COUNT(*) > 1`,
		} {
			if targetCheckNeeded(sql, to) {
				t.Errorf("%s: %q is walked", to, sql)
			}
			filtered := testing.AllocsPerRun(20, func() { _, _ = transpile(sql, pg, to, true) })
			walked := testing.AllocsPerRun(20, func() { _, _ = transpile(sql, pg, to, false) })
			if filtered >= walked {
				t.Errorf("%s: %q: %v allocs with the prefilter, %v with the walk; want fewer", to, sql, filtered, walked)
			}
		}
		for _, sql := range []string{
			`SELECT a, b, SUM(v) FROM t GROUP BY (a, b)`,
			`select a from t group by a`,
			`SELECT a, count(*) FROM t GROUP BY a WITH TOTALS`,
		} {
			if !targetCheckNeeded(sql, to) {
				t.Errorf("%s: %q is not walked", to, sql)
			}
		}
	}
}

// TestGroupingRefusalPositionWithoutLocatedKey pins where a grouping refusal
// is reported when its GROUP BY holds no located node (an integer key, GROUP
// BY ALL): at the SELECT that holds it, also in multi-line SQL and in a
// subquery, never at a fixed line 1, column 1.
func TestGroupingRefusalPositionWithoutLocatedKey(t *testing.T) {
	cases := []struct {
		sql       string
		from, to  keywords.SQLDialect
		line, col int
	}{
		{"SELECT 1;\n\n  SELECT a, b\n  FROM t\n  GROUP BY 1, 2 WITH ROLLUP", my, rs, 3, 3},
		{"\n\nSELECT a, count()\nFROM t\nGROUP BY ALL WITH ROLLUP", ch, pg, 3, 1},
		{"SELECT x FROM (\n  SELECT a, b\n  FROM t\n  GROUP BY 1, 2 WITH ROLLUP) s", my, rs, 2, 3},
	}
	for _, tc := range cases {
		_, err := Transpile(tc.sql, tc.from, tc.to)
		var uc *UnsupportedConstructError
		if !errors.As(err, &uc) {
			t.Errorf("%s -> %s %q: got %v, want a refusal", tc.from, tc.to, tc.sql, err)
			continue
		}
		if uc.Pos.Line != tc.line || uc.Pos.Column != tc.col {
			t.Errorf("%s -> %s %q: refused at %d:%d, want %d:%d", tc.from, tc.to, tc.sql,
				uc.Pos.Line, uc.Pos.Column, tc.line, tc.col)
		}
	}
}
