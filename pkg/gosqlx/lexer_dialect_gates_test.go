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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// flat collapses every run of whitespace so layout does not matter.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

// TestLexerAndDialectGates pins, per dialect, the SQL the tokenizer and the
// capability gates accept and what format writes back. want "" means the
// input is only checked to parse and format without error.
func TestLexerAndDialectGates(t *testing.T) {
	cases := []struct {
		name string
		d    keywords.SQLDialect
		sql  string
		want string
	}{
		// MySQL/MariaDB "--" needs whitespace: x--5 is x - -5.
		{"mysql dash dash arithmetic", keywords.DialectMySQL, "SELECT a FROM t WHERE b = 10--5 AND c = 1", "SELECT a FROM t WHERE b = 10 - -5 AND c = 1"},
		{"mariadb dash dash after space", keywords.DialectMariaDB, "SELECT a FROM t WHERE b = 7 --2\nAND c = 1", "SELECT a FROM t WHERE b = 7 - -2 AND c = 1"},
		{"mariadb select 1 --1", keywords.DialectMariaDB, "SELECT 1 --1", "SELECT 1 - -1"},
		{"mariadb double unary minus", keywords.DialectMariaDB, "SELECT a FROM t WHERE z = --1", "SELECT a FROM t WHERE z = - -1"},
		{"mysql real comment kept", keywords.DialectMySQL, "SELECT 1 -- note\n", ""},
		{"postgres dash dash stays comment", keywords.DialectPostgreSQL, "SELECT 10--5\n", ""},

		// Charset introducers with whitespace.
		{"mysql _binary space", keywords.DialectMySQL, "SELECT _binary 'abc'", "SELECT _binary'abc'"},
		{"mysql _utf8mb4 collate", keywords.DialectMySQL, "SELECT _utf8mb4 'x' COLLATE utf8mb4_bin", "SELECT _utf8mb4'x' COLLATE utf8mb4_bin"},
		{"mariadb _latin1 space", keywords.DialectMariaDB, "SELECT _latin1 'x'", "SELECT _latin1'x'"},
		{"mysql adjacent introducer unchanged", keywords.DialectMySQL, "SELECT _utf8mb4'x'", "SELECT _utf8mb4'x'"},

		// Quoted and dotted user variables.
		{"mysql backtick var", keywords.DialectMySQL, "SELECT @`weird var`", "SELECT @`weird var`"},
		{"mysql single quote var", keywords.DialectMySQL, "SELECT @'q'", "SELECT @'q'"},
		{"mysql dotted var", keywords.DialectMySQL, "SELECT @a.b", "SELECT @a.b"},
		{"mariadb backtick var", keywords.DialectMariaDB, "SELECT @`weird var`", "SELECT @`weird var`"},
		{"mariadb quoted var", keywords.DialectMariaDB, "SELECT @'quoted'", "SELECT @'quoted'"},
		{"mysql set quoted var", keywords.DialectMySQL, "SET @`my var` = 1", ""},

		// Operators.
		{"pg jsonpath exists", keywords.DialectPostgreSQL, "SELECT 1 FROM docs WHERE data @? '$.a'", "SELECT 1 FROM docs WHERE data @? '$.a'"},
		{"pg pgvector inner product", keywords.DialectPostgreSQL, "SELECT a <#> b FROM vecs", "SELECT a <#> b FROM vecs"},
		{"pg not like operators", keywords.DialectPostgreSQL, "SELECT a !~~ 'x', b !~~* 'y' FROM t", "SELECT a !~~ 'x', b !~~* 'y' FROM t"},
		{"pg network containment", keywords.DialectPostgreSQL, "SELECT a <<= b, c >>= d FROM t", "SELECT a <<= b, c >>= d FROM t"},
		{"pg operators in order by", keywords.DialectPostgreSQL, "SELECT id FROM t ORDER BY emb <#> '[1,2]' LIMIT 5", ""},
		{"oracle caret equals", keywords.DialectOracle, "SELECT a ^= b FROM t", "SELECT a != b FROM t"},
		{"tsql not less not greater", keywords.DialectSQLServer, "SELECT 1 WHERE a !< b AND c !> d", "SELECT 1 WHERE a >= b AND c <= d"},
		{"clickhouse null safe equals", keywords.DialectClickHouse, "SELECT a <=> b FROM t", "SELECT a <=> b FROM t"},
		{"generic hash operator", keywords.DialectGeneric, "SELECT a # b FROM t", "SELECT a # b FROM t"},

		// Nested block comments.
		{"pg nested comment", keywords.DialectPostgreSQL, "SELECT 1 /* a /* b */ c */", ""},
		{"tsql nested comment", keywords.DialectSQLServer, "SELECT 1 /* a /* b */ c */", ""},

		// Oracle.
		{"oracle national alt quote", keywords.DialectOracle, "SELECT nq'[abc]' FROM dual", "SELECT nq'[abc]' FROM dual"},
		{"oracle quoted bind", keywords.DialectOracle, `SELECT :"bind" FROM dual`, `SELECT :"bind" FROM dual`},

		// Generic prefixed literals.
		{"generic prefixed literals", keywords.DialectGeneric, "SELECT N'a', X'1F', B'101'", "SELECT N'a', X'1F', B'101'"},

		// Capability gates.
		{"redshift ilike", keywords.DialectRedshift, "SELECT a FROM t WHERE b ILIKE 'x%'", "SELECT a FROM t WHERE b ILIKE 'x%'"},
		{"redshift top", keywords.DialectRedshift, "SELECT TOP 5 a FROM t", "SELECT TOP 5 a FROM t"},
		{"redshift column named top", keywords.DialectRedshift, "SELECT top FROM t", "SELECT top FROM t"},
		{"redshift pivot", keywords.DialectRedshift, "SELECT * FROM t PIVOT (SUM(x) FOR y IN (1, 2))", ""},
		{"clickhouse top", keywords.DialectClickHouse, "SELECT TOP 5 a FROM t", "SELECT TOP 5 a FROM t"},
		{"clickhouse top with ties", keywords.DialectClickHouse, "SELECT TOP 5 WITH TIES a FROM t ORDER BY a", "SELECT TOP 5 WITH TIES a FROM t ORDER BY a"},
		{"clickhouse column named top", keywords.DialectClickHouse, "SELECT top FROM t", "SELECT top FROM t"},
		{"clickhouse qualify", keywords.DialectClickHouse, "SELECT a FROM t QUALIFY row_number() OVER () = 1", ""},

		// A table alias spelled like a clause keyword keeps its AS.
		{"clickhouse alias named qualify", keywords.DialectClickHouse, "SELECT a FROM t AS qualify WHERE 1", "SELECT a FROM t AS qualify WHERE 1"},
		{"clickhouse qualified alias named qualify", keywords.DialectClickHouse, "SELECT qualify.a FROM t AS qualify", "SELECT qualify.a FROM t AS qualify"},
		{"clickhouse join alias named qualify", keywords.DialectClickHouse, "SELECT a FROM t JOIN u AS qualify ON t.a = qualify.a", "SELECT a FROM t INNER JOIN u AS qualify ON t.a = qualify.a"},
		{"snowflake alias named qualify", keywords.DialectSnowflake, "SELECT a FROM t AS qualify WHERE 1", "SELECT a FROM t AS qualify WHERE 1"},
		{"redshift alias named pivot", keywords.DialectRedshift, "SELECT a FROM t AS pivot", "SELECT a FROM t AS pivot"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseWithDialect(c.sql, c.d); err != nil {
				t.Fatalf("parse %q: %v", c.sql, err)
			}
			out, err := FormatWithDialect(c.sql, DefaultFormatOptions(), c.d)
			if err != nil {
				t.Fatalf("format %q: %v", c.sql, err)
			}
			if c.want != "" && flat(out) != c.want {
				t.Errorf("format %q\n got %q\nwant %q", c.sql, flat(out), c.want)
			}
			// The output must parse again and be stable.
			again, err := FormatWithDialect(out, DefaultFormatOptions(), c.d)
			if err != nil {
				t.Fatalf("re-format %q: %v", out, err)
			}
			if again != out {
				t.Errorf("format is not stable:\n first %q\nsecond %q", out, again)
			}
		})
	}
}

// TestExecutableCommentsParseButFormatKeepsThem: parsing reads the SQL inside
// a MySQL executable comment, formatting keeps the comment as written.
func TestExecutableCommentsParseButFormatKeepsThem(t *testing.T) {
	tree, err := ParseWithDialect("/*!50503 SET NAMES utf8mb4 */", keywords.DialectMySQL)
	if err != nil {
		t.Fatalf("whole-statement executable comment: %v", err)
	}
	if n := len(tree.Statements); n != 1 {
		t.Fatalf("got %d statements, want 1", n)
	}
	if _, err := ParseWithDialect("/*M!100100 SET x = 1 */;", keywords.DialectMariaDB); err != nil {
		t.Errorf("mariadb /*M! comment: %v", err)
	}
	if _, err := ParseWithDialect("SELECT /*!50000 SQL_NO_CACHE */ a FROM t", keywords.DialectMySQL); err != nil {
		t.Errorf("executable comment inside a statement: %v", err)
	}

	// Format treats the comment as a comment: it never unwraps it.
	out, err := FormatWithDialect("/*!40101 SET NAMES utf8 */;\nSELECT 1;", DefaultFormatOptions(), keywords.DialectMySQL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "/*!40101 SET NAMES utf8 */") {
		t.Errorf("format dropped or unwrapped the executable comment: %q", out)
	}
}

// TestExecutableCommentsStayWhereWritten: format keeps a MySQL executable
// comment verbatim where it can be put back (after the statement keyword, in
// front of the statement, or at its end) and refuses the others rather than
// move or drop it.
func TestExecutableCommentsStayWhereWritten(t *testing.T) {
	for _, c := range []struct{ sql, want string }{
		{"SELECT /*!40001 SQL_NO_CACHE */ * FROM t", "SELECT /*!40001 SQL_NO_CACHE */ * FROM t"},
		{"INSERT /*!40000 IGNORE */ INTO t VALUES (1);", "INSERT /*!40000 IGNORE */ INTO t VALUES (1)"},
		{"CREATE TABLE t (a int) ENGINE=InnoDB /*!40100 DEFAULT CHARSET=utf8 */;", "CREATE TABLE t ( a int ) ENGINE=InnoDB /*!40100 DEFAULT CHARSET=utf8 */"},
		{"SELECT a FROM t /*!40100 WHERE a = 1 */", "SELECT a FROM t /*!40100 WHERE a = 1 */"},
		{"/*!40101 SET x = 1 */ SELECT 1", "/*!40101 SET x = 1 */ SELECT 1"},
	} {
		out, err := FormatWithDialect(c.sql, DefaultFormatOptions(), keywords.DialectMySQL)
		if err != nil {
			t.Errorf("format %q: %v", c.sql, err)
			continue
		}
		if flat(out) != c.want {
			t.Errorf("format %q\n got %q\nwant %q", c.sql, flat(out), c.want)
		}
	}
	if _, err := FormatWithDialect("SELECT a /*!40100 , b */ FROM t", DefaultFormatOptions(), keywords.DialectMySQL); err == nil {
		t.Error("an executable comment between clauses cannot be put back: want an error")
	}
}

// TestVersionedExecutableComments: the content of /*!NNNNN .. */ is SQL only
// when the version is one a server can have; /*!99999 .. */ is the idiom for
// "never run".
func TestVersionedExecutableComments(t *testing.T) {
	tree, err := ParseWithDialect("SELECT 1 /*!99999 FROM nonexist */", keywords.DialectMySQL)
	if err != nil {
		t.Fatalf("never-run comment: %v", err)
	}
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("got %T, want *ast.SelectStatement", tree.Statements[0])
	}
	if len(sel.From) != 0 {
		t.Errorf("/*!99999 .. */ was parsed as SQL: %d FROM entries", len(sel.From))
	}
	if _, err := ParseWithDialect("SELECT 1 /*!50000 FROM t */", keywords.DialectMySQL); err != nil {
		t.Errorf("versioned comment: %v", err)
	}
	// Fewer than five digits are not a version: "12" is part of the SQL.
	if _, err := ParseWithDialect("SELECT /*!12 + */ 2", keywords.DialectMySQL); err != nil {
		t.Errorf("short digit run: %v", err)
	}
}

// TestSplitStatementsMySQLDoubleDash: "--" without whitespace is no comment in
// MySQL, so a ';' after it still ends the statement; T-SQL nests comments.
func TestSplitStatementsMySQLDoubleDash(t *testing.T) {
	got := SplitStatements("SELECT 1--1; SELECT 2", "mysql")
	if len(got) != 2 {
		t.Errorf("mysql: %q", got)
	}
	got = SplitStatements("SELECT 1 -- x; SELECT 2\n; SELECT 3", "mysql")
	if len(got) != 2 {
		t.Errorf("mysql with a real comment: %q", got)
	}
	got = SplitStatements("SELECT 1--1; SELECT 2", "postgresql")
	if len(got) != 1 {
		t.Errorf("postgresql: %q", got)
	}
	got = SplitStatements("SELECT 1 /* a /* b ; */ c ; */; SELECT 2", "sqlserver")
	if len(got) != 2 {
		t.Errorf("sqlserver nested comment: %q", got)
	}
}

// TestRejectedDialectGates: the capability gates still reject the syntax of
// other dialects.
func TestRejectedDialectGates(t *testing.T) {
	for _, c := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{keywords.DialectMySQL, "SELECT a FROM t WHERE b ILIKE 'x'"},
		{keywords.DialectBigQuery, "SELECT a FROM t WHERE b ILIKE 'x'"},
		{keywords.DialectGeneric, "SELECT a FROM t WHERE b ILIKE 'x'"},
		{keywords.DialectMySQL, "SELECT TOP 5 a FROM t"},
		{keywords.DialectGeneric, "SELECT a <#> b FROM t"},
		{keywords.DialectMySQL, "SELECT a @? b FROM t"},
		{keywords.DialectOracle, "SELECT a !< b FROM t"},
		{keywords.DialectPostgreSQL, "SELECT 1 /* a /* b */"},
		// Redshift takes a plain TOP row count; WITH TIES is not read there.
		{keywords.DialectRedshift, "SELECT TOP 5 WITH TIES a FROM t ORDER BY a"},
		// QUALIFY and PIVOT are clauses there, as in the engines: a bare alias
		// of that spelling needs AS.
		{keywords.DialectClickHouse, "SELECT a FROM t qualify"},
		{keywords.DialectRedshift, "SELECT a FROM t pivot"},
	} {
		if _, err := ParseWithDialect(c.sql, c.d); err == nil {
			t.Errorf("%s %q: want an error", c.d, c.sql)
		}
	}
	// A name that is no character set does not introduce a literal when
	// whitespace separates it from the string: "_col 'x'" is the column _col
	// with the string alias 'x', as in MySQL.
	tree, err := ParseWithDialect("SELECT _col 'x' FROM t", keywords.DialectMySQL)
	if err != nil {
		t.Fatalf("SELECT _col 'x': %v", err)
	}
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || len(sel.Columns) != 1 {
		t.Fatalf("SELECT _col 'x': got %#v", tree.Statements[0])
	}
	ae, ok := sel.Columns[0].(*ast.AliasedExpression)
	if !ok || ae.Alias != "x" {
		t.Fatalf("SELECT _col 'x': want column _col with alias x, got %#v", sel.Columns[0])
	}
}
