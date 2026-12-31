// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSourceOpNullSafe(t *testing.T) {
	const prefix = "SELECT * FROM t WHERE "
	wantTranspiled(t, "SELECT 2 <=> TRUE", dMySQL, dSQLite, "SELECT 2 IS 1")
	wantRefusal(t, "SELECT x <=> '' FROM t", dMySQL, dOracle, "<=>")
	for _, tc := range []struct {
		to              keywords.SQLDialect
		equal, distinct string
	}{
		{dPostgres, "a IS NOT DISTINCT FROM b", "a IS DISTINCT FROM b"},
		{dBigQuery, "a IS NOT DISTINCT FROM b", "a IS DISTINCT FROM b"},
		{dSnowflake, "a IS NOT DISTINCT FROM b", "a IS DISTINCT FROM b"},
		{dSQLServer, "EXISTS (SELECT a INTERSECT SELECT b)", "EXISTS (SELECT a EXCEPT SELECT b)"},
		{dOracle, "DECODE(a, b, 1, 0) = 1", "DECODE(a, b, 1, 0) = 0"},
		{dRedshift, "CASE WHEN a = b OR (a IS NULL AND b IS NULL) THEN TRUE ELSE FALSE END", "NOT (CASE WHEN a = b OR (a IS NULL AND b IS NULL) THEN TRUE ELSE FALSE END)"},
		{dClickHouse, "coalesce(a = b OR (a IS NULL AND b IS NULL), 0)", "NOT (coalesce(a = b OR (a IS NULL AND b IS NULL), 0))"},
		{dMySQL, "a <=> b", "NOT (a <=> b)"},
		{dMariaDB, "a <=> b", "NOT (a <=> b)"},
		{dSQLite, "a IS b", "a IS NOT b"},
	} {
		for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLite} {
			if from == dSQLite {
				wantTranspiled(t, prefix+"a IS NOT b", from, tc.to, prefix+tc.distinct)
				wantTranspiled(t, prefix+"a IS b", from, tc.to, prefix+tc.equal)
			} else {
				wantTranspiled(t, prefix+"a <=> b", from, tc.to, prefix+tc.equal)
			}
		}
	}
	wantTranspiled(t, "SELECT a <=> b FROM t JOIN u ON t.k <=> u.k", dMySQL, dClickHouse, "SELECT coalesce(a = b OR (a IS NULL AND b IS NULL), 0) FROM t INNER JOIN u ON isNotDistinctFrom(t.k, u.k)")
	wantTranspiled(t, "SELECT a IS b + 1 FROM t", dSQLite, dPostgres, "SELECT a IS NOT DISTINCT FROM b + 1 FROM t")
	wantTranspiled(t, "SELECT a IS NOT FALSE FROM t", dSQLite, dPostgres, "SELECT CASE WHEN NOT (a <> 0) THEN 1 ELSE 0 END = 0 FROM t")
	wantTranspiled(t, "SELECT a <=> NULL FROM t", dMySQL, dSQLServer, "SELECT CASE WHEN EXISTS (SELECT a INTERSECT SELECT NULL) THEN 1 ELSE 0 END FROM t")
	wantRefusal(t, "SELECT MAX(a) <=> 1 FROM t", dMariaDB, dSQLServer, "<=>")
	for _, to := range []keywords.SQLDialect{dClickHouse, dRedshift} {
		wantRefusal(t, "SELECT RAND() <=> 1", dMySQL, to, "<=>")
	}
}

func TestSourceOpSQLite(t *testing.T) {
	wantTranspiled(t, `SELECT x FROM t WHERE x IN "foo.bar"`, dSQLite, dPostgres, `SELECT x FROM t WHERE x IN (SELECT * FROM "foo.bar")`)
	for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dBigQuery, dSnowflake, dRedshift, dClickHouse, dOracle, dSQLServer} {
		for _, tc := range []struct{ in, out string }{
			{"x == y", "x = y"},
			{"NULL IN ()", "1 = 0"}, {"NULL NOT IN ()", "1 = 1"}, {"x NOTNULL", "x IS NOT NULL"},
			{"x NOT NULL", "x IS NOT NULL"}, {"x IN u", "x IN (SELECT * FROM u)"}, {"x NOT IN main.u", "x NOT IN (SELECT * FROM main.u)"},
		} {
			wantTranspiled(t, "SELECT * FROM t WHERE "+tc.in, dSQLite, to, "SELECT * FROM t WHERE "+tc.out)
		}
	}
	wantTranspiled(t, "SELECT 'a NOT NULL', x NOT NULL, y IS NOT NULL FROM t", dSQLite, dPostgres, "SELECT 'a NOT NULL', x IS NOT NULL, y IS NOT NULL FROM t")
	wantRefusal(t, "SELECT x IN f(1) FROM t", dSQLite, dPostgres, "IN table function")
}

func TestSourceOpLogic(t *testing.T) {
	wantTranspiled(t, "SELECT * FROM t WHERE !a XOR b IS NULL", dMySQL, dSQLServer, "SELECT * FROM t WHERE ((NOT (a <> 0)) AND NOT (b IS NULL)) OR (NOT (NOT (a <> 0)) AND (b IS NULL))")
	wantTranspiled(t, "SELECT * FROM t WHERE !TRUE", dMySQL, dOracle, "SELECT * FROM t WHERE NOT (1 <> 0)")
	if sourceOperatorsNeeded("SELECT a FROM t WHERE x != 0", dMySQL) {
		t.Error("ordinary inequality enabled an extra walk")
	}
	const prefix = "SELECT * FROM t WHERE "
	for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
		for _, to := range []keywords.SQLDialect{dPostgres, dBigQuery, dSnowflake, dRedshift, dClickHouse, dSQLite, dOracle, dSQLServer} {
			want := "(x = 1) <> (y = 2)"
			num := "(a <> 0) <> (NULL <> 0)"
			bang := "NOT (0 <> 0)"
			flag := "NOT (a <> 0)"
			if to == dPostgres || to == dRedshift {
				flag = "NOT a"
			}
			if to == dOracle || to == dSQLServer {
				want = "((x = 1) AND NOT (y = 2)) OR (NOT (x = 1) AND (y = 2))"
				num = "((a <> 0) AND NOT (NULL <> 0)) OR (NOT (a <> 0) AND (NULL <> 0))"
				bang = "CASE WHEN NOT (0 <> 0) THEN 1 WHEN NOT (NOT (0 <> 0)) THEN 0 END"
				wantRefusal(t, prefix+"RAND() XOR b", from, to, "XOR")
			}
			wantTranspiled(t, prefix+"(x = 1) XOR y = 2", from, to, prefix+want)
			wantTranspiled(t, prefix+"a XOR NULL", from, to, prefix+num)
			wantTranspiled(t, prefix+"!a OR !(x = 2)", from, to, prefix+flag+" OR NOT (x = 2)")
			wantTranspiled(t, "SELECT !0 FROM t", from, to, "SELECT "+bang+" FROM t")
		}
	}
}

func TestSourceOpSelectModifiers(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
		for _, to := range []keywords.SQLDialect{dPostgres, dSQLite, dClickHouse, dSQLServer, dOracle, dRedshift, dBigQuery, dSnowflake} {
			for _, m := range []string{"SQL_NO_CACHE", "sql_cache", "SQL_SMALL_RESULT", "SQL_BIG_RESULT", "SQL_BUFFER_RESULT"} {
				wantTranspiled(t, "SELECT "+m+" a FROM t", from, to, "SELECT a FROM t")
			}
			wantRefusal(t, "SELECT SQL_CALC_FOUND_ROWS a FROM t", from, to, "SQL_CALC_FOUND_ROWS")
		}
	}
	wantTranspiled(t, "SELECT SQL_CACHE a FROM t", dMySQL, dMariaDB, "SELECT SQL_CACHE a FROM t")
	wantTranspiled(t, "SELECT 'SQL_CACHE' FROM t", dMariaDB, dPostgres, "SELECT 'SQL_CACHE' FROM t")
}

func TestSourceOpArrayMembership(t *testing.T) {
	_, err := Transpile("SELECT a = ANY(arr), x <> ALL(tags) FROM t", dPostgres, dSQLite)
	all, ok := errors.AsType[*UnsupportedConstructsError](err)
	if !ok || len(all.Errors) != 2 || all.Errors[0].Pos.Column >= all.Errors[1].Pos.Column {
		t.Fatalf("expected both array refusals in order, got %v", err)
	}
	const prefix = "SELECT * FROM t WHERE x "
	wantTranspiled(t, "SELECT x <> ALL(ARRAY[1, NULL]) FROM t", dPostgres, dClickHouse, "SELECT CASE WHEN x IN (1) THEN 0 ELSE NULL END FROM t")
	wantRefusal(t, "SELECT RANDOM() = ANY(ARRAY[1])", dPostgres, dClickHouse, "ANY")
	wantRefusal(t, "SELECT x = ANY(ARRAY['']) FROM t", dPostgres, dOracle, "ANY")
	for _, to := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer, dOracle, dSQLite, dClickHouse, dRedshift, dSnowflake, dBigQuery} {
		in, notIn := "x IN (1, 2, 3)", "x NOT IN (-1, 2)"
		if to == dClickHouse {
			in = "CASE WHEN x IS NULL THEN NULL ELSE " + in + " END"
			notIn = "CASE WHEN x IS NULL THEN NULL ELSE " + notIn + " END"
		}
		wantTranspiled(t, prefix+"= ANY(ARRAY[1, 2, 3])", dPostgres, to, "SELECT * FROM t WHERE "+in)
		wantTranspiled(t, prefix+"<> ALL(ARRAY[-1, 2])", dPostgres, to, "SELECT * FROM t WHERE "+notIn)
		for _, expr := range []string{"= ANY(tags)", "= ANY($1)", "= ANY(ARRAY[1, a])", "<> ALL(ARRAY[$1])", "= ALL(ARRAY[1])", "= ANY(ARRAY[])"} {
			wantRefusal(t, prefix+expr, dPostgres, to, "ANY / ALL (array)")
		}
	}
	wantTranspiled(t, prefix+"= ANY(ARRAY['x', NULL])", dPostgres, dMySQL, prefix+"IN ('x', NULL)")
}

func TestSourceOpLiteralShifts(t *testing.T) {
	const base = "DATE '1994-01-01'"
	for _, from := range []keywords.SQLDialect{dGeneric, dPostgres, dMySQL, dMariaDB, dOracle, dSnowflake, dRedshift, dBigQuery, dClickHouse} {
		interval := "INTERVAL '3' MONTH"
		switch from {
		case dPostgres, dGeneric, dSnowflake, dRedshift:
			interval = "INTERVAL '3 months'"
		case dBigQuery, dClickHouse, dMySQL, dMariaDB:
			interval = "INTERVAL 3 MONTH"
		}
		sql := "SELECT " + base + " + " + interval + " FROM t"
		wantTranspiled(t, sql, from, dSQLite, "SELECT date('1994-01-01', '+3 months') FROM t")
		if from != dOracle {
			wantTranspiled(t, sql, from, dOracle, "SELECT DATE '1994-01-01' + INTERVAL '3' MONTH FROM t")
		}
	}
	for _, from := range []keywords.SQLDialect{dGeneric, dPostgres} {
		for _, tc := range []struct{ expr, sqlite, oracle string }{
			{"- INTERVAL '1 year'", "-1 years", "- INTERVAL '1' YEAR"},
			{"- INTERVAL '-2 months'", "+2 months", "+ INTERVAL '2' MONTH"},
			{"+ INTERVAL '5 days'", "+5 days", "+ NUMTODSINTERVAL(5, 'DAY')"},
			{"- INTERVAL '2 weeks'", "-14 days", "- NUMTODSINTERVAL(14, 'DAY')"},
		} {
			sql := "SELECT " + base + " " + tc.expr
			wantTranspiled(t, sql, from, dSQLite, "SELECT date('1994-01-01', '"+tc.sqlite+"')")
			wantTranspiled(t, sql, from, dOracle, "SELECT "+base+" "+tc.oracle+" FROM DUAL")
		}
		for _, to := range []keywords.SQLDialect{dSQLite, dOracle} {
			for _, expr := range []string{
				"d + INTERVAL '3 months'",
				"DATE '2024-01-29' + INTERVAL '1 month'",
				"DATE '2024-02-29' - INTERVAL '1 year'",
				"DATE '2024-02-30' + INTERVAL '1 month'",
				"TIMESTAMP '2024-01-01 12:34:00' + INTERVAL '1 month'",
				base + " + INTERVAL '0.5 months'",
				base + " + INTERVAL '99999999999999999999 years'",
				"DATE '9999-12-01' + INTERVAL '1 month'",
			} {
				wantRefusal(t, "SELECT "+expr+" FROM t", from, to, "INTERVAL")
			}
		}
	}
	wantTranspiled(t, "SELECT DATE '2023-02-28' + INTERVAL '1 month'", dPostgres, dOracle, "SELECT DATE '2023-02-28' + INTERVAL '1' MONTH FROM DUAL")
	wantRefusal(t, "SELECT "+base+" + INTERVAL '100 months'", dPostgres, dOracle, "INTERVAL")
	wantRefusal(t, "SELECT DATE '1970-01-01' - INTERVAL 1 MONTH", dClickHouse, dSQLite, "INTERVAL")
	wantRefusal(t, "SELECT DATE '1000-01-01' - INTERVAL 1 MONTH", dMySQL, dOracle, "INTERVAL")
	wantRefusal(t, "SELECT "+base+" + INTERVAL n MONTH FROM t", dMySQL, dSQLite, "INTERVAL")
}
