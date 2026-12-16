// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFoldedSigns checks that a sign written directly before a numeric
// literal folds into the literal, and that nothing else does.
func TestFoldedSigns(t *testing.T) {
	same := []struct{ a, b string }{
		{"SELECT a FROM t WHERE x = -1", "SELECT a FROM t WHERE x = 1"},
		{"SELECT a FROM t WHERE x = +1", "SELECT a FROM t WHERE x = 1"},
		{"SELECT a FROM t WHERE x = - 1", "SELECT a FROM t WHERE x = 1"},
		{"SELECT a FROM t WHERE x=-1", "SELECT a FROM t WHERE x=1"},
		{"SELECT a FROM t WHERE x <> -2.5e3", "SELECT a FROM t WHERE x <> 7"},
		{"SELECT a FROM t WHERE x > -.5", "SELECT a FROM t WHERE x > 0.5"},
		{"SELECT a FROM t WHERE x IN (-1, 2, -3)", "SELECT a FROM t WHERE x IN (1)"},
		{"SELECT a + -1 FROM t", "SELECT a + 1 FROM t"},
		{"SELECT a - -1 FROM t", "SELECT a - 1 FROM t"},
		{"SELECT a * -1 FROM t", "SELECT a * 1 FROM t"},
		{"SELECT -1, abs(-2) FROM t", "SELECT 1, abs(2) FROM t"},
		{"SELECT a FROM t WHERE x BETWEEN -10 AND -1", "SELECT a FROM t WHERE x BETWEEN 1 AND 10"},
		{"SELECT a FROM t WHERE x NOT BETWEEN -10 AND -1", "SELECT a FROM t WHERE x NOT BETWEEN 1 AND 10"},
		{"SELECT a FROM t WHERE x NOT LIKE -1", "SELECT a FROM t WHERE x NOT LIKE 1"},
		{"SELECT CASE WHEN a THEN -1 ELSE -2 END FROM t", "SELECT CASE WHEN a THEN 1 ELSE 2 END FROM t"},
		{"SELECT a FROM t WHERE x = 1 AND y = -1 OR z = -1", "SELECT a FROM t WHERE x = 1 AND y = 1 OR z = 1"},
		{"SELECT a FROM t WHERE NOT -1", "SELECT a FROM t WHERE NOT 1"},
		{"INSERT INTO t (a, b) VALUES (-1, 'x'), (2, 'y')", "INSERT INTO t (a, b) VALUES (1, 'z')"},
		{"UPDATE t SET a = -1 WHERE id = -7", "UPDATE t SET a = 1 WHERE id = 7"},
		{"SELECT a FROM t ORDER BY -1", "SELECT a FROM t ORDER BY 1"},
	}
	for _, d := range foldedDialects {
		for _, c := range same {
			if a, b := folded(t, c.a, d), folded(t, c.b, d); a != b {
				t.Errorf("%q: folded(%q) = %q, folded(%q) = %q, want equal", d, c.a, a, c.b, b)
			}
		}
	}
	// A double sign keeps the outer one: - -1 is -(-1), not 1.
	if got, want := folded(t, "SELECT a FROM t WHERE x = - -1", ""), "SELECT a FROM t WHERE x = -?"; got != want {
		t.Errorf("double sign: got %q want %q", got, want)
	}

	distinct := []struct{ a, b string }{
		{"SELECT -a FROM t", "SELECT a FROM t"},
		{"SELECT -(1) FROM t", "SELECT (1) FROM t"},
		{"SELECT a - 1 FROM t", "SELECT a + 1 FROM t"},
		{"SELECT a-1 FROM t", "SELECT a+1 FROM t"},
		{"SELECT date - 1 FROM t", "SELECT date + 1 FROM t"},
		{"SELECT key - 1 FROM t", "SELECT key + 1 FROM t"},
		{"SELECT 2 - 1 FROM t", "SELECT 2 + 1 FROM t"},
		{"SELECT f(a) - 1 FROM t", "SELECT f(a) + 1 FROM t"},
		{"SELECT a FROM t WHERE x = -$1", "SELECT a FROM t WHERE x = $1"},
		{"SELECT a FROM t WHERE x = -?", "SELECT a FROM t WHERE x = ?"},
		{"SELECT a FROM t WHERE x = -'1'", "SELECT a FROM t WHERE x = '1'"},
		{"SELECT a - -1 FROM t", "SELECT a + -1 FROM t"},
	}
	for _, d := range foldedDialects {
		for _, c := range distinct {
			if a, b := folded(t, c.a, d), folded(t, c.b, d); a == b {
				t.Errorf("%q: folded(%q) = folded(%q) = %q, want distinct", d, c.a, c.b, a)
			}
		}
	}

	// A signed type modifier is part of the type, not data: NUMERIC(5,-2)
	// (PostgreSQL 15+) is a different type from NUMERIC(5,2).
	if a, b := folded(t, "SELECT x::numeric(5,-2) FROM t", keywords.DialectPostgreSQL), folded(t, "SELECT x::numeric(5,2) FROM t", keywords.DialectPostgreSQL); a == b {
		t.Errorf("signed type modifier folded: %q", a)
	}
}

// TestFoldedKeywordOperands checks that a sign after a keyword folds only
// where the keyword is a keyword. Engines accept most keywords as column
// names where an operand stands, and there the sign is binary: on MySQL 8.4,
// SQLite 3.54 and SQL Server, SELECT offset - 1, offset + 1 FROM (SELECT 5
// AS offset) t returns 4 and 6; ClickHouse returns the same for limit,
// where, select and most other keywords, and PostgreSQL 17 for interval.
func TestFoldedKeywordOperands(t *testing.T) {
	foldedPairs(t, foldedDialects, [][2]string{
		{"SELECT offset - 1 FROM t", "SELECT offset + 1 FROM t"},
		{"SELECT a, offset - 1 FROM t", "SELECT a, offset + 1 FROM t"},
		{"SELECT a FROM t WHERE x = offset - 1", "SELECT a FROM t WHERE x = offset + 1"},
		{"SELECT a FROM t ORDER BY offset - 1", "SELECT a FROM t ORDER BY offset + 1"},
		{"SELECT limit - 1 FROM t", "SELECT limit + 1 FROM t"},
		{"SELECT t.limit - 1 FROM t", "SELECT t.limit + 1 FROM t"},
		{"SELECT a FROM t WHERE where - 1 = 0", "SELECT a FROM t WHERE where + 1 = 0"},
		{"SELECT a FROM t WHERE x = 1 AND and - 1 = 0", "SELECT a FROM t WHERE x = 1 AND and + 1 = 0"},
		// The keyword right after another keyword that ends in an operand
		// position is still a column (ORDER BY by - 1 in SQLite).
		{"SELECT a FROM t ORDER BY by - 1", "SELECT a FROM t ORDER BY by + 1"},
		{"SELECT a FROM t ORDER BY a, by - 1", "SELECT a FROM t ORDER BY a, by + 1"},
		{"SELECT a FROM t ORDER BY a LIMIT limit - 1", "SELECT a FROM t ORDER BY a LIMIT limit + 1"},
		{"SELECT a FROM t ORDER BY offset - 1 LIMIT 1 OFFSET -2", "SELECT a FROM t ORDER BY offset + 1 LIMIT 1 OFFSET -2"},
	}, false)
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectClickHouse} {
		for _, kw := range []string{"default", "using", "by", "into"} {
			foldedPairs(t, []keywords.SQLDialect{d}, [][2]string{{"SELECT " + kw + " - 1 FROM t", "SELECT " + kw + " + 1 FROM t"}}, false)
		}
	}
	// INTERVAL is reserved only in MySQL and MariaDB.
	var notMySQL []keywords.SQLDialect
	for _, d := range foldedDialects {
		if d != keywords.DialectMySQL && d != keywords.DialectMariaDB {
			notMySQL = append(notMySQL, d)
		}
	}
	foldedPairs(t, notMySQL, [][2]string{{"SELECT interval - 1 FROM t", "SELECT interval + 1 FROM t"}}, false)
	// Where the keyword can only be the keyword, the sign still folds.
	// ClickHouse reads SELECT distinct - 1 and sum(all - 1) as modifiers.
	foldedPairs(t, foldedDialects, [][2]string{
		{"SELECT a FROM t LIMIT -1", "SELECT a FROM t LIMIT 1"},
		{"SELECT a FROM t ORDER BY a LIMIT 10 OFFSET -1", "SELECT a FROM t ORDER BY a LIMIT 10 OFFSET 1"},
		{"SELECT -1", "SELECT 1"},
		{"SELECT (SELECT -1) FROM t", "SELECT (SELECT 1) FROM t"},
		{"SELECT DISTINCT -1 FROM t", "SELECT DISTINCT 1 FROM t"},
		{"SELECT 1 UNION ALL SELECT -1", "SELECT 1 UNION ALL SELECT 1"},
		{"SELECT count(DISTINCT -1) FROM t", "SELECT count(DISTINCT 1) FROM t"},
		{"CREATE TABLE t (a INT DEFAULT -1)", "CREATE TABLE t (a INT DEFAULT 1)"},
		{"SELECT a FROM t WHERE x = 1 AND -1 = y", "SELECT a FROM t WHERE x = 1 AND 1 = y"},
	}, true)
	// FROM, TO and RETURNING after a value introduce an operand. PostgreSQL
	// 17 runs each of these; ClickHouse runs IS [NOT] DISTINCT FROM -1 and
	// SUBSTRING(s FROM -1 FOR 3).
	foldedPairs(t, foldedDialects, [][2]string{
		{"SELECT a IS DISTINCT FROM -1 FROM t", "SELECT a IS DISTINCT FROM 1 FROM t"},
		{"SELECT a FROM t WHERE a IS NOT DISTINCT FROM +1", "SELECT a FROM t WHERE a IS NOT DISTINCT FROM 1"},
		{"SELECT a FROM t WHERE a is distinct from - 1", "SELECT a FROM t WHERE a is distinct from 1"},
		{"SELECT substring(s FROM -1 FOR 3) FROM t", "SELECT substring(s FROM 1 FOR 3) FROM t"},
		{"SET statement_timeout TO -1", "SET statement_timeout TO 1"},
		{"set x to -1", "set x to 1"},
		{"DELETE FROM t WHERE a = -1 RETURNING -1", "DELETE FROM t WHERE a = 1 RETURNING 1"},
		{"INSERT INTO t VALUES (1) RETURNING a, -1", "INSERT INTO t VALUES (1) RETURNING a, 1"},
		{"INSERT INTO t VALUES (1) returning +1", "INSERT INTO t VALUES (1) returning 1"},
	}, true)
	// Where an operand starts they are column names: ClickHouse returns 4
	// for SELECT from - 1, to - 1, returning - 1 and SELECT DISTINCT
	// from - 1 over a column holding 5, SQL Server for returning - 1.
	foldedPairs(t, foldedDialects, [][2]string{
		{"SELECT from - 1 FROM t", "SELECT from + 1 FROM t"},
		{"SELECT DISTINCT from - 1 FROM t", "SELECT DISTINCT from + 1 FROM t"},
		{"SELECT a, from - 1 FROM t", "SELECT a, from + 1 FROM t"},
		{"SELECT to - 1 FROM t", "SELECT to + 1 FROM t"},
		{"SELECT a FROM t WHERE x = to - 1", "SELECT a FROM t WHERE x = to + 1"},
		{"SELECT returning - 1 FROM t", "SELECT returning + 1 FROM t"},
		{"DELETE FROM t RETURNING returning - 1", "DELETE FROM t RETURNING returning + 1"},
		{"DELETE FROM t RETURNING t.returning - 1", "DELETE FROM t RETURNING t.returning + 1"},
		{`DELETE FROM t RETURNING a, "returning" - 1`, `DELETE FROM t RETURNING a, "returning" + 1`},
	}, false)
	// SYMMETRIC and ASYMMETRIC are reserved in PostgreSQL, where PostgreSQL
	// 17 returns true for 2 BETWEEN SYMMETRIC -1 AND 3 and for
	// 2 BETWEEN symmetric - 1 AND 3 over a column symmetric = 5: the word is
	// always the keyword there. Elsewhere it is a column (ClickHouse returns
	// 0 for the latter, SQL Server reports an unknown column).
	foldedPairs(t, []keywords.SQLDialect{"", keywords.DialectPostgreSQL}, [][2]string{
		{"SELECT a FROM t WHERE a BETWEEN SYMMETRIC -1 AND 1", "SELECT a FROM t WHERE a BETWEEN SYMMETRIC 1 AND 1"},
		{"SELECT a FROM t WHERE a NOT BETWEEN asymmetric +1 AND 1", "SELECT a FROM t WHERE a NOT BETWEEN asymmetric 1 AND 1"},
	}, true)
	var notPG []keywords.SQLDialect
	for _, d := range foldedDialects {
		if d != "" && d != keywords.DialectPostgreSQL {
			notPG = append(notPG, d)
		}
	}
	foldedPairs(t, notPG, [][2]string{
		{"SELECT a FROM t WHERE a BETWEEN symmetric - 1 AND 1", "SELECT a FROM t WHERE a BETWEEN symmetric + 1 AND 1"},
	}, false)
	foldedPairs(t, foldedDialects, [][2]string{
		{"SELECT symmetric - 1 FROM t", "SELECT symmetric + 1 FROM t"},
		{"SELECT a FROM t WHERE x = 1 AND symmetric - 1 = 0", "SELECT a FROM t WHERE x = 1 AND symmetric + 1 = 0"},
	}, false)
	// INTERVAL is reserved in MySQL and MariaDB (SELECT interval - 1 is a
	// syntax error there), so a sign after it is unary.
	foldedPairs(t, []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB}, [][2]string{
		{"SELECT DATE_ADD(d, INTERVAL -1 DAY) FROM t", "SELECT DATE_ADD(d, INTERVAL 1 DAY) FROM t"},
		{"SELECT INTERVAL -1 DAY", "SELECT INTERVAL 1 DAY"},
	}, true)
}

// TestFoldedCounts checks the signed counts that follow TOP, FETCH FIRST and
// NEXT, a window frame unit and a cursor FETCH or MOVE. The sign there is
// unary and folds; where the same word is a column name, it is binary and
// stays. Live engines: ClickHouse runs SELECT TOP -1 and SELECT DISTINCT TOP
// -1 and rejects SELECT top - 1 (TOP there is always the clause); SQL Server
// rejects both top - 1 and TOP -1 (TOP is reserved); PostgreSQL 17 and
// ClickHouse return 4, 5, 6 for SELECT first - 1, next - 1, rows - 1 over
// columns 5, 6 and 7; PostgreSQL runs FETCH FIRST +1 ROWS ONLY, ROWS, RANGE
// and GROUPS +1 PRECEDING, OVER (ROWS +1 PRECEDING), and FETCH -1, MOVE -1,
// FETCH RELATIVE -1, FORWARD +1, BACKWARD -1 and MOVE ABSOLUTE -1 on a
// cursor; SQL Server runs FETCH NEXT +1 ROWS ONLY and FETCH ABSOLUTE -1 and
// RELATIVE -1 on a cursor.
func TestFoldedCounts(t *testing.T) {
	top := []keywords.SQLDialect{keywords.DialectSQLServer, keywords.DialectClickHouse, keywords.DialectRedshift}
	foldedPairs(t, top, [][2]string{
		{"SELECT TOP -1 a FROM t", "SELECT TOP 1 a FROM t"},
		{"SELECT TOP +1 a FROM t", "SELECT TOP 1 a FROM t"},
		{"select top -1 a from t", "select top 1 a from t"},
		{"SELECT DISTINCT TOP -1 a FROM t", "SELECT DISTINCT TOP 1 a FROM t"},
		{"SELECT a FROM t UNION ALL SELECT TOP -1 a FROM u", "SELECT a FROM t UNION ALL SELECT TOP 1 a FROM u"},
	}, true)
	var notTop []keywords.SQLDialect
	for _, d := range foldedDialects {
		if !containsDialect(top, d) {
			notTop = append(notTop, d)
		}
	}
	foldedPairs(t, notTop, [][2]string{
		{"SELECT top - 1 FROM t", "SELECT top + 1 FROM t"},
		{"SELECT DISTINCT top - 1 FROM t", "SELECT DISTINCT top + 1 FROM t"},
	}, false)
	// TOP is a count only right after SELECT, DISTINCT or ALL.
	foldedPairs(t, foldedDialects, [][2]string{
		{"SELECT a, top - 1 FROM t", "SELECT a, top + 1 FROM t"},
		{"SELECT a FROM t WHERE top - 1 = 0", "SELECT a FROM t WHERE top + 1 = 0"},
		{`SELECT "top" - 1 FROM t`, `SELECT "top" + 1 FROM t`},
	}, false)
	foldedPairs(t, foldedDialects, [][2]string{
		{"SELECT a FROM t ORDER BY a OFFSET 0 ROWS FETCH NEXT -1 ROWS ONLY", "SELECT a FROM t ORDER BY a OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY"},
		{"SELECT a FROM t ORDER BY a FETCH FIRST +1 ROWS ONLY", "SELECT a FROM t ORDER BY a FETCH FIRST 1 ROWS ONLY"},
		{"SELECT a FROM t ORDER BY a ASC FETCH FIRST -1 ROW ONLY", "SELECT a FROM t ORDER BY a FETCH FIRST 1 ROW ONLY"},
		{"SELECT sum(a) OVER (ORDER BY a ROWS -1 PRECEDING) FROM t", "SELECT sum(a) OVER (ORDER BY a ROWS 1 PRECEDING) FROM t"},
		{"SELECT sum(a) OVER (ORDER BY a ASC ROWS +1 PRECEDING) FROM t", "SELECT sum(a) OVER (ORDER BY a ROWS 1 PRECEDING) FROM t"},
		{"SELECT sum(a) OVER (ORDER BY a DESC RANGE -1 PRECEDING) FROM t", "SELECT sum(a) OVER (ORDER BY a DESC RANGE 1 PRECEDING) FROM t"},
		{"SELECT sum(a) OVER (PARTITION BY b ORDER BY a GROUPS -1 PRECEDING) FROM t", "SELECT sum(a) OVER (PARTITION BY b ORDER BY a GROUPS 1 PRECEDING) FROM t"},
		{"SELECT sum(a) OVER (ROWS +1 PRECEDING) FROM t", "SELECT sum(a) OVER (ROWS 1 PRECEDING) FROM t"},
		{"SELECT sum(a) OVER (ORDER BY a ROWS BETWEEN -1 PRECEDING AND +2 FOLLOWING) FROM t", "SELECT sum(a) OVER (ORDER BY a ROWS BETWEEN 1 PRECEDING AND 2 FOLLOWING) FROM t"},
		{"FETCH -1 FROM c", "FETCH 1 FROM c"},
		{"CLOSE d; FETCH -1 FROM c", "CLOSE d; FETCH 1 FROM c"},
		{"MOVE -1 FROM c", "MOVE 1 FROM c"},
		{"FETCH RELATIVE -1 FROM c", "FETCH RELATIVE 1 FROM c"},
		{"FETCH ABSOLUTE -1 FROM c", "FETCH ABSOLUTE 1 FROM c"},
		{"FETCH FORWARD +1 FROM c", "FETCH FORWARD 1 FROM c"},
		{"FETCH BACKWARD -1 FROM c", "FETCH BACKWARD 1 FROM c"},
		{"move absolute -1 from c", "move absolute 1 from c"},
	}, true)
	// The same words as column names: the sign is binary.
	var distinct [][2]string
	for _, w := range []string{"first", "next", "rows", "range", "groups", "relative", "absolute", "forward", "backward", "move"} {
		distinct = append(distinct,
			[2]string{"SELECT " + w + " - 1 FROM t", "SELECT " + w + " + 1 FROM t"},
			[2]string{"SELECT a, (" + w + " - 1) FROM t", "SELECT a, (" + w + " + 1) FROM t"},
			[2]string{"SELECT a FROM t WHERE x = " + w + " - 1", "SELECT a FROM t WHERE x = " + w + " + 1"})
	}
	distinct = append(distinct,
		[2]string{"SELECT a FROM t ORDER BY a NULLS FIRST, b - 1", "SELECT a FROM t ORDER BY a NULLS FIRST, b + 1"},
		[2]string{"SELECT a FROM t FETCH NEXT 5 ROWS ONLY", "SELECT a FROM t FETCH NEXT 5 ROWS ONLY; SELECT 1"})
	foldedPairs(t, foldedDialects, distinct, false)
}

// TestFoldedDDLFunctionArguments checks that in DDL a signed number in the
// arguments of a function call, such as abs(-1) in a DEFAULT, folds like any
// signed literal, while a type modifier keeps its sign.
func TestFoldedDDLFunctionArguments(t *testing.T) {
	foldedPairs(t, foldedDialects, [][2]string{
		{"CREATE TABLE t (a INT DEFAULT abs(-1))", "CREATE TABLE t (a INT DEFAULT abs(-2))"},
		{"CREATE TABLE t (a INT DEFAULT abs(-1))", "CREATE TABLE t (a INT DEFAULT abs(+2))"},
		{"CREATE TABLE t (a INT DEFAULT abs(-1))", "CREATE TABLE t (a INT DEFAULT abs(-7.5))"},
		{"CREATE TABLE t (a INT, CHECK (a > round(-1.5, 2)))", "CREATE TABLE t (a INT, CHECK (a > round(-3.5, 1)))"},
		{"CREATE INDEX i ON t (substr(a, -1))", "CREATE INDEX i ON t (substr(a, 2))"},
	}, true)
	foldedPairs(t, foldedDialects, [][2]string{
		{"CREATE TABLE t (a NUMERIC(5,-2))", "CREATE TABLE t (a NUMERIC(5,2))"},
		{"CREATE TABLE t (a VARCHAR(10))", "CREATE TABLE t (a VARCHAR(20))"},
		// Without a sign the arguments stay as in the default mode.
		{"CREATE TABLE t (a INT DEFAULT abs(1))", "CREATE TABLE t (a INT DEFAULT abs(2))"},
		{"CREATE TABLE t (a INT, b NUMERIC(5,-2))", "CREATE TABLE t (a INT, b NUMERIC(5,2))"},
		{"ALTER TABLE t ADD b DECIMAL(5,-2)", "ALTER TABLE t ADD b DECIMAL(5,2)"},
		// Nested types keep their modifiers.
		{"CREATE TABLE t (a Nullable(Decimal(10,2)))", "CREATE TABLE t (a Nullable(Decimal(12,4)))"},
		{"CREATE TABLE t (a Map(String, Decimal(10,2)))", "CREATE TABLE t (a Map(String, Decimal(12,4)))"},
	}, false)
	for sql, want := range map[string]string{
		"CREATE TABLE t (a NUMERIC(5,-2))":       "CREATE TABLE t(a NUMERIC(?, -?))",
		"CREATE TABLE t (a VARCHAR(10))":         "CREATE TABLE t(a VARCHAR(10))",
		"CREATE TABLE t (a INT DEFAULT abs(-1))": "CREATE TABLE t(a INT DEFAULT abs(?))",
		"SELECT CAST(a AS NUMERIC(5,-2)) FROM t": "SELECT CAST(a AS NUMERIC(?, -?)) FROM t",
	} {
		if got := folded(t, sql, ""); got != want {
			t.Errorf("folded(%q) = %q, want %q", sql, got, want)
		}
	}
}

// TestFoldedJSONKeyExists checks the PostgreSQL key-exists operator '?':
// a pyformat operand after it folds like the other parameter styles, while a
// '?' that stands where an operand starts is a parameter, after which '%' is
// modulo.
func TestFoldedJSONKeyExists(t *testing.T) {
	pg := []keywords.SQLDialect{keywords.DialectPostgreSQL, ""}
	foldedPairs(t, pg, [][2]string{
		{"SELECT * FROM t WHERE data ? %s", "SELECT * FROM t WHERE data ? $1"},
		{"SELECT * FROM t WHERE data ? %(key)s", "SELECT * FROM t WHERE data ? $1"},
		{"SELECT * FROM t WHERE data ? %s", "SELECT * FROM t WHERE data ? 'k'"},
		{"SELECT * FROM t WHERE f(data) ? %s", "SELECT * FROM t WHERE f(data) ? $1"},
	}, true)
	foldedPairs(t, pg, [][2]string{
		{"SELECT ? % s FROM t", "SELECT ? FROM t"},
		{"SELECT a FROM t WHERE x = ? % s", "SELECT a FROM t WHERE x = ?"},
	}, false)
	for _, d := range pg {
		if got, want := folded(t, "SELECT ? % s FROM t", d), "SELECT ? % s FROM t"; got != want {
			t.Errorf("%q: folded = %q, want %q", d, got, want)
		}
	}
}
