// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// foldedDialects lists every dialect the folded tests cover; "" is the
// default (no dialect) tokenizer.
var foldedDialects = []keywords.SQLDialect{
	"", keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectMySQL,
	keywords.DialectMariaDB, keywords.DialectSQLite, keywords.DialectSQLServer,
	keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectBigQuery,
	keywords.DialectClickHouse,
}

func folded(t *testing.T, sql string, d keywords.SQLDialect) string {
	t.Helper()
	n, err := fingerprint.NormalizeWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d})
	if err != nil {
		t.Fatalf("folded Normalize(%q, %q): %v", sql, d, err)
	}
	return n
}

func tokensNormal(t *testing.T, sql string, d keywords.SQLDialect) string {
	t.Helper()
	n, err := fingerprint.NormalizeWithOptions(sql, fingerprint.Options{Dialect: d})
	if err != nil {
		t.Fatalf("Normalize(%q, %q): %v", sql, d, err)
	}
	return n
}

// placeholderStyle renders the i-th bind parameter in one style. only lists
// the dialects in which the style is a bind parameter; nil means all. skip
// lists dialects in which the same spelling is something else and must keep
// its default normal form.
type placeholderStyle struct {
	name   string
	render func(i int) string
	only   []keywords.SQLDialect
	skip   []keywords.SQLDialect
	// loose lists dialects outside only whose tokenizer reads part of the
	// spelling as a bind of its own; their result is not pinned here.
	loose []keywords.SQLDialect
}

var placeholderStyles = []placeholderStyle{
	{name: "question", render: func(int) string { return "?" }},
	{name: "dollar", render: func(i int) string { return fmt.Sprintf("$%d", i) },
		// Snowflake $1 is a staged-file column position, not a bind.
		skip: []keywords.SQLDialect{keywords.DialectSnowflake}},
	{name: "colon_number", render: func(i int) string { return fmt.Sprintf(":%d", i) }},
	{name: "colon_name", render: func(i int) string { return fmt.Sprintf(":p%d", i) }},
	{name: "at_name", render: func(i int) string { return fmt.Sprintf("@p%d", i) },
		// Snowflake @name is a stage reference, not a bind; in PostgreSQL
		// and Redshift @ is the absolute-value operator.
		skip: []keywords.SQLDialect{keywords.DialectSnowflake, keywords.DialectPostgreSQL, keywords.DialectRedshift}},
	{name: "pyformat", render: func(int) string { return "%s" }},
	{name: "pyformat_named", render: func(i int) string { return fmt.Sprintf("%%(p%d)s", i) }},
	{name: "psycopg_binary", render: func(int) string { return "%b" }},
	{name: "question_number", render: func(i int) string { return fmt.Sprintf("?%d", i) }},
	{name: "colon_quoted", render: func(i int) string { return fmt.Sprintf(`:"Bind %d"`, i) },
		// Where "..." is a string, :"x" is no bind.
		skip: []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectBigQuery}},
	{name: "clickhouse_typed", render: func(i int) string { return fmt.Sprintf("{p%d:UInt32}", i) },
		only: []keywords.SQLDialect{keywords.DialectClickHouse},
		// Oracle and SQLite read :UInt32 as a named bind.
		loose: []keywords.SQLDialect{keywords.DialectOracle, keywords.DialectSQLite}},
	{name: "mysql_quoted_variable", render: func(i int) string { return fmt.Sprintf("@'p%d'", i) },
		only: []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB}},
}

func styleSQL(s placeholderStyle) string {
	return fmt.Sprintf("SELECT a FROM t WHERE x = %s AND y IN (%s, %s) ORDER BY a LIMIT %s",
		s.render(1), s.render(2), s.render(3), s.render(4))
}

func containsDialect(ds []keywords.SQLDialect, d keywords.SQLDialect) bool {
	for _, x := range ds {
		if x == d {
			return true
		}
	}
	return false
}

// TestFoldedPlaceholderStyles checks every bind-parameter style in every
// dialect: where it is a bind it folds to the same normal form as '?', where
// it is not it keeps its default (version-2) normal form.
func TestFoldedPlaceholderStyles(t *testing.T) {
	const want = "SELECT a FROM t WHERE x = ? AND y IN (?) ORDER BY a LIMIT ?"
	for _, s := range placeholderStyles {
		sql := styleSQL(s)
		for _, d := range foldedDialects {
			t.Run(s.name+"/"+string(d), func(t *testing.T) {
				got := folded(t, sql, d)
				binds := (s.only == nil || containsDialect(s.only, d)) && !containsDialect(s.skip, d)
				if binds {
					if got != want {
						t.Fatalf("folded(%q) = %q, want %q", sql, got, want)
					}
					return
				}
				if containsDialect(s.loose, d) {
					return
				}
				if base := tokensNormal(t, sql, d); got != base {
					t.Fatalf("folded(%q) = %q, want the default normal form %q", sql, got, base)
				}
			})
		}
	}
}

// TestFoldedStylesShareFingerprint checks the issue's example directly: the
// same query in different parameter styles has one folded fingerprint.
func TestFoldedStylesShareFingerprint(t *testing.T) {
	queries := map[keywords.SQLDialect][]string{
		keywords.DialectPostgreSQL: {"SELECT * FROM users WHERE id = $1", "SELECT * FROM users WHERE id = %s", "SELECT * FROM users WHERE id = %(id)s", "SELECT * FROM users WHERE id = :id", "SELECT * FROM users WHERE id = : id"},
		keywords.DialectMySQL:      {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = %s", "SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = @`id`", "SELECT * FROM users WHERE id = @'id'", `SELECT * FROM users WHERE id = @"id"`},
		keywords.DialectMariaDB:    {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = @`id`"},
		keywords.DialectSQLServer:  {"SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = ?"},
		keywords.DialectOracle:     {"SELECT * FROM users WHERE id = :1", "SELECT * FROM users WHERE id = :id", `SELECT * FROM users WHERE id = :"Id"`},
		keywords.DialectSQLite:     {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = ?1", "SELECT * FROM users WHERE id = :id", "SELECT * FROM users WHERE id = @id", "SELECT * FROM users WHERE id = $1", "SELECT * FROM users WHERE id = $id"},
		keywords.DialectSnowflake:  {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = :1", "SELECT * FROM users WHERE id = :id"},
		"":                         {"SELECT a INTO :v FROM t", "SELECT a INTO ? FROM t", "SELECT a INTO @v FROM t"},
		keywords.DialectBigQuery:   {"SELECT * FROM users WHERE id = ?", "SELECT * FROM users WHERE id = @id"},
		keywords.DialectClickHouse: {"SELECT * FROM users WHERE id = {id:UInt64}", "SELECT * FROM users WHERE id = ?"},
	}
	for d, qs := range queries {
		var first string
		for _, q := range qs {
			fp, err := fingerprint.FingerprintWithOptions(q, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d})
			if err != nil {
				t.Fatalf("%s %q: %v", d, q, err)
			}
			if first == "" {
				first = fp
				continue
			}
			if fp != first {
				t.Errorf("%s: %q fingerprint %s differs from %q's %s", d, q, fp, qs[0], first)
			}
		}
	}
}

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

// foldedPairs checks that each pair has equal (same) or different folded
// fingerprints in the dialects given ("all" means foldedDialects).
func foldedPairs(t *testing.T, ds []keywords.SQLDialect, pairs [][2]string, same bool) {
	t.Helper()
	for _, d := range ds {
		for _, p := range pairs {
			a, b := folded(t, p[0], d), folded(t, p[1], d)
			if (a == b) != same {
				t.Errorf("%q: folded(%q) = %q, folded(%q) = %q, want same=%v", d, p[0], a, p[1], b, same)
			}
		}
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

// TestFoldedBoundNames checks that an @name being declared or assigned
// keeps its spelling while an @name that is read folds. No bind parameter
// can stand where a name is declared or assigned. On SQL Server,
// DECLARE @a INT, @b INT; SELECT @a = 1, @b = 2; SELECT @a, @b returns 1, 2:
// SELECT @v = .. assigns there, while MySQL reads it as a comparison.
func TestFoldedBoundNames(t *testing.T) {
	ss := []keywords.SQLDialect{keywords.DialectSQLServer}
	foldedPairs(t, ss, [][2]string{
		{"EXEC p @a = 1, @b = 2", "EXEC p @a = 1, @c = 2"},
		{"EXEC p @a = 1, @b = 2", "EXEC p @c = 1, @b = 2"},
		{"EXECUTE p @a = 1", "EXECUTE p @b = 1"},
		{"EXEC @rc = p", "EXEC @status = p"},
		{"DECLARE @a INT, @b INT", "DECLARE @a INT, @c INT"},
		{"DECLARE @a INT = 1, @b INT", "DECLARE @a INT = 1, @c INT"},
		{"SELECT @a = 1, @b = 2", "SELECT @a = 1, @c = 2"},
		{"SELECT @a = col FROM t", "SELECT @b = col FROM t"},
		{"SET @a = 1", "SET @b = 1"},
		{"SET @i += 1", "SET @j += 1"},
		{"UPDATE t SET @v = a, b = 1", "UPDATE t SET @w = a, b = 1"},
	}, false)
	foldedPairs(t, ss, [][2]string{
		{"EXEC p @a = @x", "EXEC p @a = 1"},
		{"EXEC p @x, @y", "EXEC p @z, 1"},
		{"DECLARE @a INT = @x", "DECLARE @a INT = 1"},
		{"DECLARE @a INT = dbo.f(1, @x)", "DECLARE @a INT = dbo.f(1, 2)"},
		{"DECLARE c CURSOR FOR SELECT a, @x FROM t", "DECLARE c CURSOR FOR SELECT a, @y FROM t"},
		{"SET @a = @x", "SET @a = 1"},
		{"SELECT a FROM t WHERE @a = 1", "SELECT a FROM t WHERE @b = 1"},
		{"SELECT @a = 1 FROM t WHERE x = @p", "SELECT @a = 1 FROM t WHERE x = @q"},
		{"WHILE @i < 10 SET @i = @i + 1", "WHILE @j < 10 SET @i = @k + 1"},
		{"PRINT @msg", "PRINT @other"},
		{"RETURN @rc", "RETURN @status"},
		{"IF @i < 10 PRINT 1", "IF @j < 10 PRINT 1"},
	}, true)
	// A statement word ends an EXEC: in a batch without separators, the
	// @name compared in the next statement's WHERE is a value. On SQL Server,
	// DECLARE @a INT = 1; EXEC sp_executesql N'SELECT 1' SELECT 3 WHERE @a = 1
	// returns 3.
	foldedPairs(t, ss, [][2]string{
		{"EXEC p @a = 1 SELECT x FROM t WHERE @b = 2", "EXEC p @a = 1 SELECT x FROM t WHERE @c = 2"},
		{"EXEC p @a = 1 IF @b = 2 PRINT 1", "EXEC p @a = 1 IF @c = 2 PRINT 1"},
	}, true)
	my := []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB}
	foldedPairs(t, my, [][2]string{
		{"SET @a = 1, @b = 2", "SET @a = 1, @c = 2"},
		{"SET @`a` = 1", "SET @`b` = 1"},
		{"SELECT @a := 1", "SELECT @b := 1"},
		// A quoted user variable that is assigned keeps its name too.
		{"SET @'a' = 1", "SET @'b' = 1"},
		{`SET @"a" = 1`, `SET @"b" = 1`},
		{"SET @a = 1, @'b' = 2", "SET @a = 1, @'c' = 2"},
		{"SELECT @'a' := 1", "SELECT @'b' := 1"},
		{"SET @`my var` = 1", "SET @`my  var` = 1"},
		{"SET @`a` = 1", "SET @`a``` = 1"},
	}, false)
	foldedPairs(t, my, [][2]string{
		{"SELECT @a = 1, @b = 2", "SELECT @c = 1, @d = 2"},
		{"SELECT @`b`", "SELECT @c"},
		{"SELECT @`b`", "SELECT @'x'"},
		{`SELECT @"b"`, "SELECT @c"},
		{"SET @a = @`b`", "SET @a = 1"},
		// MySQL 8.4: SET @x = 5; SELECT @`x`, @x, @`x` = @x returns 5, 5, 1,
		// and after SET @`x` = 7, @x, @'x' and @"x" all return 7: one
		// variable, so every spelling of an assigned name matches.
		{"SET @'a' = 1", "SET @a = 1"},
		{"SET @`a` = 1", "SET @a = 1"},
		{`SET @"a" = 1`, "SET @a = 1"},
		{"SET @`my var` = 1", "SET @'my var' = 1"},
		{"SELECT @`a` := 1, @'b' := 2", "SELECT @a := 1, @b := 2"},
	}, true)
}

// TestFoldedClickHouseBraces checks ClickHouse query parameters: the type
// must be a type name, and the parameter is one bind however it is spaced.
// ClickHouse runs SELECT {a\n:UInt8} + 1 and {a:Nullable(\nUInt8)} with
// --param_a=7 (8), and rejects {a:0} and {a:?} ("Expected one of:
// substitution type (identifier), data type"). It also rejects a brace in
// the type ({a:A { }}, {a:Map(String, UInt8 })}) and runs
// {a:Enum('x{' = 1)}, with or without a line break before the colon.
func TestFoldedClickHouseBraces(t *testing.T) {
	ch := []keywords.SQLDialect{keywords.DialectClickHouse}
	foldedPairs(t, ch, [][2]string{
		{"SELECT {a\n:UInt8} + 1", "SELECT ? + 1"},
		{"SELECT {a:Nullable(\nUInt8)} + 1", "SELECT ? + 1"},
		{"SELECT { a\r: DateTime64(3, 'UTC') } + 1", "SELECT ? + 1"},
		{"SELECT {a:UInt8} + 1", "SELECT ? + 1"},
	}, true)
	foldedPairs(t, ch, [][2]string{
		{"SELECT {a:0} + 1", "SELECT ? + 1"},
		{"SELECT {a\r:0} + 1", "SELECT ? + 1"},
		{"SELECT {'a': 1} + 1", "SELECT ? + 1"},
		// A brace in the type is not a type, in either spelling.
		{"SELECT {a:A { }} + 1", "SELECT ? + 1"},
		{"SELECT {a\n:A { }} + 1", "SELECT ? + 1"},
		{"SELECT {a:Map(String, UInt8 })} + 1", "SELECT ? + 1"},
	}, false)
	foldedPairs(t, ch, [][2]string{
		// A brace inside a quoted string of the type is part of the type.
		{"SELECT {a:Enum('x{' = 1)} + 1", "SELECT ? + 1"},
		{"SELECT {a\n:Enum('x{' = 1)} + 1", "SELECT ? + 1"},
	}, true)
	// Fuzz regression: v2 writes the split {A\r:0} as { A : ? }, which the
	// tokenizer reads as one brace token; neither is a parameter.
	// Likewise {A\n:A{} (testdata/fuzz/FuzzNormalizeFolded/c9fe26be13a0ce91)
	// is written as { A :A { }, one brace token whose type holds a brace.
	for _, sql := range []string{"{A\r:0}", "{ A : ? }", "{a\n:UInt8}", "{a:Map(String,\nUInt8)}", "{A\n:A{}", "{ A :A { }"} {
		first := folded(t, sql, keywords.DialectClickHouse)
		if again := folded(t, first, keywords.DialectClickHouse); again != first {
			t.Errorf("folded(%q) = %q is not a fixed point: %q", sql, first, again)
		}
	}
}

// TestFoldedReadVariables pins the documented folding of variables that
// are read: SQL cannot tell a bind parameter from a local variable, so a
// declared variable used as a value and a table variable fold.
func TestFoldedReadVariables(t *testing.T) {
	for _, c := range []struct{ sql, want string }{
		{"DECLARE @x INT = 1; SELECT a FROM t WHERE b = @x", "DECLARE @x INT = ?; SELECT a FROM t WHERE b = ?"},
		{"SELECT * FROM @t WHERE a = @x", "SELECT * FROM ? WHERE a = ?"},
		{"DECLARE @t TABLE (a INT); INSERT INTO @t VALUES (@x)", "DECLARE @t TABLE (a INT); INSERT INTO ? VALUES (?)"},
	} {
		if got := folded(t, c.sql, keywords.DialectSQLServer); got != c.want {
			t.Errorf("folded(%q) = %q, want %q", c.sql, got, c.want)
		}
	}
}

// TestFoldedBoundNameLists checks every element of each list in which @names
// are declared or assigned: the first element and later ones keep their
// spelling alike, and a value in any element folds.
func TestFoldedBoundNameLists(t *testing.T) {
	type list struct {
		d          keywords.SQLDialect
		head, tail string
		// elem renders element i binding name n to value v.
		elem func(n, v string) string
	}
	lists := []list{
		{keywords.DialectSQLServer, "DECLARE ", "", func(n, v string) string { return n + " INT = " + v }},
		{keywords.DialectSQLServer, "DECLARE ", "", func(n, _ string) string { return n + " INT" }},
		{keywords.DialectSQLServer, "EXEC dbo.p ", "", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectSQLServer, "EXECUTE p ", " WITH RECOMPILE", func(n, v string) string { return n + " = " + v + " OUTPUT" }},
		{keywords.DialectSQLServer, "SELECT ", " FROM t", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectSQLServer, "UPDATE t SET ", " WHERE id = 1", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectMySQL, "SET ", "", func(n, v string) string { return n + " = " + v }},
		{keywords.DialectMySQL, "SET ", "", func(n, v string) string { return n + " := " + v }},
		{keywords.DialectMySQL, "SELECT ", " FROM t", func(n, v string) string { return n + " := " + v }},
		{keywords.DialectMariaDB, "SET ", "", func(n, v string) string { return n + " = " + v }},
	}
	render := func(l list, names, values []string) string {
		parts := make([]string, len(names))
		for i := range names {
			parts[i] = l.elem(names[i], values[i])
		}
		return l.head + strings.Join(parts, ", ") + l.tail
	}
	base := []string{"@a", "@b", "@c"}
	for _, l := range lists {
		values := []string{"1", "2", "3"}
		want := folded(t, render(l, base, values), l.d)
		for i := range base {
			// Renaming element i changes the fingerprint.
			names := append([]string(nil), base...)
			names[i] = "@z"
			if got := folded(t, render(l, names, values), l.d); got == want {
				t.Errorf("%q: renaming element %d of %q kept the fingerprint %q", l.d, i, render(l, base, values), got)
			}
			// A variable read as element i's value folds like a literal.
			vs := append([]string(nil), values...)
			vs[i] = "@v"
			if got := folded(t, render(l, base, vs), l.d); got != want {
				t.Errorf("%q: %q = %q, want %q (value of element %d folds)", l.d, render(l, base, vs), got, want, i)
			}
		}
	}
}

// TestFoldedLeavesOtherSyntax checks constructs that look like bind
// parameters or signs but are not: their folded normal form is the default one.
func TestFoldedLeavesOtherSyntax(t *testing.T) {
	cases := []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{"", "SELECT a % s FROM t"},
		{"", "SELECT a%s FROM t"},
		{"", "SELECT a %% b FROM t"},
		{keywords.DialectPostgreSQL, "SELECT arr[:n], arr[1:2] FROM t"},
		{keywords.DialectPostgreSQL, "SELECT data ? 'k' FROM t"},
		{keywords.DialectMySQL, `SELECT a FROM t WHERE x = :"name"`},
		{keywords.DialectSnowflake, "SELECT v:field, value:a, key:b FROM t"},
		{keywords.DialectSnowflake, "SELECT $1, $2 FROM @my_stage"},
		{keywords.DialectSnowflake, "SELECT a FROM t WHERE x = $var"},
		{keywords.DialectSQLServer, "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE OUTPUT $action"},
		{keywords.DialectMySQL, "CREATE USER 'app'@'localhost'"},
		{keywords.DialectMySQL, "SELECT @@version, @@session.sql_mode"},
		{keywords.DialectOracle, "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN :NEW.id := 1; INSERT INTO a VALUES (:NEW.id, :OLD.status); END"},
		{"", "INSERT INTO a VALUES (:NEW.id, :OLD.status)"},
		{"", "SELECT t.$1, t.$2 FROM t"},
		{"", "SELECT a FROM remote_table@prod_link WHERE b = 1"},
		{keywords.DialectOracle, "SELECT a FROM remote_table@prod_link WHERE b = 1"},
		{keywords.DialectSQLServer, "EXEC dbo.usp_archive @Before = 1"},
		// PostgreSQL and Redshift @ is the absolute-value operator:
		// PostgreSQL 17 returns 5 for SELECT @a over a column a = -5.
		{keywords.DialectPostgreSQL, "SELECT @a, @ b FROM t WHERE @c > 1"},
		{keywords.DialectRedshift, "SELECT @a FROM t WHERE @c > 1"},
		{"", "SELECT CAST(a AS DECIMAL(10, 2)) FROM t"},
		{"", "SELECT a FROM t"},
	}
	for _, c := range cases {
		if got, want := folded(t, c.sql, c.d), tokensNormal(t, c.sql, c.d); got != want {
			t.Errorf("%q %q: folded = %q, want default %q", c.d, c.sql, got, want)
		}
	}
}

// TestFoldedDefaultUnchanged pins that the default mode still keeps
// placeholder spelling and signs (folding is opt-in).
func TestFoldedDefaultUnchanged(t *testing.T) {
	for sql, want := range map[string]string{
		"SELECT a FROM t WHERE x = $1":       "SELECT a FROM t WHERE x = $1",
		"SELECT a FROM t WHERE x = :name":    "SELECT a FROM t WHERE x = :name",
		"SELECT a FROM t WHERE x = @p":       "SELECT a FROM t WHERE x = @p",
		"SELECT a FROM t WHERE x = %s":       "SELECT a FROM t WHERE x = % s",
		"SELECT a FROM t WHERE x = -1":       "SELECT a FROM t WHERE x = -?",
		"SELECT a FROM t WHERE x IN ($1,$2)": "SELECT a FROM t WHERE x IN ($1, $2)",
	} {
		if got := tokensNormal(t, sql, ""); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", sql, got, want)
		}
	}
}

// TestFoldedVersion checks the version-3 fingerprint format.
func TestFoldedVersion(t *testing.T) {
	sql := "SELECT a FROM t WHERE x = $1"
	n := folded(t, sql, "")
	fp, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeFolded})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(n))
	if want := fingerprint.VersionFoldedPrefix + hex.EncodeToString(h[:]); fp != want {
		t.Fatalf("fingerprint = %q, want %q", fp, want)
	}
	if fingerprint.VersionFoldedPrefix != "v3:" || fingerprint.VersionFolded != 3 {
		t.Fatalf("version = %d %q, want 3 v3:", fingerprint.VersionFolded, fingerprint.VersionFoldedPrefix)
	}
	if v := fingerprint.VersionOf(fp); v != fingerprint.VersionFolded {
		t.Fatalf("VersionOf(%q) = %d, want %d", fp, v, fingerprint.VersionFolded)
	}
	if _, err := fingerprint.NormalizeWithOptions("SELECT 1", fingerprint.Options{Mode: fingerprint.ModeFolded + 1}); err == nil {
		t.Fatal("mode past ModeFolded accepted")
	}
	if _, err := fingerprint.FingerprintWithOptions(" ; ", fingerprint.Options{Mode: fingerprint.ModeFolded}); err != fingerprint.ErrEmpty {
		t.Fatalf("empty input error = %v, want ErrEmpty", err)
	}
}

// TestFoldedCorpus runs the folded mode over the benchmark corpus: it fails
// on exactly the inputs the default mode fails on, it is idempotent, it never
// splits two statements that the default mode groups, and a statement with
// no bind parameter or signed number keeps its default normal form.
func TestFoldedCorpus(t *testing.T) {
	groups := map[string]string{}
	for _, s := range equivalenceCorpus(t) {
		for _, d := range []keywords.SQLDialect{"", corpusDialect(s)} {
			base, baseErr := fingerprint.NormalizeWithOptions(s.SQL, fingerprint.Options{Dialect: d})
			o := fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d}
			a, err := fingerprint.NormalizeWithOptions(s.SQL, o)
			if (err == nil) != (baseErr == nil) || (err != nil && err.Error() != baseErr.Error()) {
				t.Fatalf("%s dialect=%q: folded error %v, default error %v", s.Key(), d, err, baseErr)
			}
			if err != nil {
				continue
			}
			b, err := fingerprint.NormalizeWithOptions(a, o)
			if err != nil || a != b {
				t.Fatalf("%s dialect=%q: N=%q N(N)=%q error=%v", s.Key(), d, a, b, err)
			}
			key := string(d) + "\x00" + base
			if prev, ok := groups[key]; ok && prev != a {
				t.Fatalf("%s dialect=%q: default groups %q, folded splits it into %q and %q", s.Key(), d, base, prev, a)
			}
			groups[key] = a
			if !strings.ContainsAny(s.SQL, "?$:@%{-+") && a != base {
				t.Fatalf("%s dialect=%q: nothing to fold but folded %q != default %q", s.Key(), d, a, base)
			}
		}
	}
}

// TestFoldedFormatStable checks fingerprint(format(q)) == fingerprint(q) in
// the folded mode: for the placeholder and sign cases that the parser
// accepts, and for every corpus statement whose default fingerprint is
// already stable under formatting.
func TestFoldedFormatStable(t *testing.T) {
	var qs []struct {
		d   keywords.SQLDialect
		sql string
	}
	for _, s := range placeholderStyles {
		for _, d := range foldedDialects {
			qs = append(qs, struct {
				d   keywords.SQLDialect
				sql string
			}{d, styleSQL(s)})
		}
	}
	for _, sql := range []string{
		"SELECT a FROM t WHERE x = -1 AND y IN (-1, 2) AND z BETWEEN -5 AND +5",
		"SELECT a - 1, -a, a + -1, abs(-2.5) FROM t ORDER BY -1",
		"UPDATE t SET a = -1 WHERE id = $1",
	} {
		for _, d := range foldedDialects {
			qs = append(qs, struct {
				d   keywords.SQLDialect
				sql string
			}{d, sql})
		}
	}
	checked := 0
	fp := func(sql string, d keywords.SQLDialect) string {
		v, err := fingerprint.FingerprintWithOptions(sql, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: d})
		if err != nil {
			t.Fatalf("%q %q: %v", d, sql, err)
		}
		return v
	}
	for _, q := range qs {
		f, err := gosqlx.FormatWithDialect(q.sql, gosqlx.DefaultFormatOptions(), q.d)
		if err != nil {
			continue
		}
		checked++
		if a, b := fp(q.sql, q.d), fp(f, q.d); a != b {
			t.Errorf("%q: fingerprint(%q) != fingerprint(format = %q)\n%s\n%s", q.d, q.sql, f,
				folded(t, q.sql, q.d), folded(t, f, q.d))
		}
	}
	if checked < 60 {
		t.Fatalf("only %d of %d cases formatted", checked, len(qs))
	}
	t.Logf("format-stable cases: %d of %d parse", checked, len(qs))

	stable := 0
	for _, s := range equivalenceCorpus(t) {
		f, err := formatEquivalenceCompact(s.SQL)
		if err != nil {
			continue
		}
		a, e1 := fingerprint.Normalize(s.SQL)
		b, e2 := fingerprint.Normalize(f)
		if e1 != nil || e2 != nil || a != b {
			continue
		}
		stable++
		if x, y := folded(t, s.SQL, ""), folded(t, f, ""); x != y {
			t.Errorf("%s: default normal form is format-stable but folded is not\n%s\n%s", s.Key(), x, y)
		}
	}
	if stable == 0 {
		t.Fatal("no corpus statement checked")
	}
}

// TestFoldedConcurrent runs the folded mode from many goroutines; under
// -race it catches shared state in the folding pass.
func TestFoldedConcurrent(t *testing.T) {
	var cases []struct {
		sql  string
		d    keywords.SQLDialect
		want string
	}
	for _, s := range placeholderStyles {
		for _, d := range foldedDialects {
			sql := styleSQL(s)
			cases = append(cases, struct {
				sql  string
				d    keywords.SQLDialect
				want string
			}{sql, d, folded(t, sql, d)})
		}
	}
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for g := range 16 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 200 {
				c := cases[(g*7+i)%len(cases)]
				got, err := fingerprint.NormalizeWithOptions(c.sql, fingerprint.Options{Mode: fingerprint.ModeFolded, Dialect: c.d})
				if err != nil || got != c.want {
					select {
					case errs <- fmt.Sprintf("%q %q: got %q %v want %q", c.d, c.sql, got, err, c.want):
					default:
					}
					return
				}
				if i%3 == 0 {
					if _, err := fingerprint.Fingerprint(c.sql); err != nil {
						select {
						case errs <- err.Error():
						default:
						}
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// TestFoldedAssignedUserVariableReadsBack checks that an assigned MySQL
// user variable written as @a or @`a b` is spaced as the tokenizer reads
// that text back: one variable token, not a name, so a '(' after it keeps
// its space. Fuzz regression testdata/fuzz/FuzzNormalizeFolded/26377f4ea671f67a.
func TestFoldedAssignedUserVariableReadsBack(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		for _, c := range []struct{ sql, want string }{
			{"SET@'A'(=", "SET @A (="},
			{"SET @A(=", "SET @A (="},
			{"SET @'a b' = (1)", "SET @`a b` = (?)"},
			{"SET @a = 1, @'a b'(=", "SET @a = ?, @`a b` (="},
		} {
			got := folded(t, c.sql, d)
			if got != c.want {
				t.Errorf("%s: folded(%q) = %q, want %q", d, c.sql, got, c.want)
			}
			if again := folded(t, got, d); again != got {
				t.Errorf("%s: folded(%q) = %q is not a fixed point: %q", d, c.sql, got, again)
			}
		}
	}
}
