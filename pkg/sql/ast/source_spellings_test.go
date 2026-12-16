// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast_test

import (
	"encoding/json"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// treeHasSourceSpelling reports whether any node under tree holds a source
// spelling.
func treeHasSourceSpelling(tree *ast.AST) bool {
	found := false
	ast.Inspect(tree, func(n ast.Node) bool {
		if n != nil && ast.HasSourceSpelling(n) {
			found = true
		}
		return true
	})
	return found
}

// TestSourceSpellings_KeptThenCleared checks, for each recorded source
// spelling, that SQL() writes it back as written, that HasSourceSpelling
// sees it, and that ClearSourceSpellings switches the tree to the
// canonical form and leaves no spelling behind.
func TestSourceSpellings_KeptThenCleared(t *testing.T) {
	tests := []struct {
		name, dialect, sql, canonical string
	}{
		{"double colon cast", "postgresql", "SELECT x::int FROM t", "SELECT CAST(x AS int) FROM t"},
		{"limit comma", "mysql", "SELECT a FROM t LIMIT 5, 10", "SELECT a FROM t LIMIT 10 OFFSET 5"},
		{"offset first", "postgresql", "SELECT a FROM t OFFSET 10 LIMIT 5", "SELECT a FROM t LIMIT 5 OFFSET 10"},
		{"distinctrow", "mysql", "SELECT DISTINCTROW a FROM t", "SELECT DISTINCT a FROM t"},
		{"oracle unique", "oracle", "SELECT UNIQUE a FROM t", "SELECT DISTINCT a FROM t"},
		{"limit by comma", "clickhouse", "SELECT a FROM t LIMIT 1, 2 BY a", "SELECT a FROM t LIMIT 2 OFFSET 1 BY a"},
		{"parenthesized select", "postgresql", "(SELECT a FROM t)", "SELECT a FROM t"},
		{"with before parens", "postgresql", "WITH c AS (SELECT 1) (SELECT * FROM c) ORDER BY 1", "WITH c AS (SELECT 1) SELECT * FROM c ORDER BY 1"},
		{"set operation parens", "postgresql", "(SELECT 1 UNION SELECT 2) ORDER BY 1", "SELECT 1 UNION SELECT 2 ORDER BY 1"},
		{"set operation outer parens", "postgresql", "((SELECT 1 UNION SELECT 2))", "SELECT 1 UNION SELECT 2"},
		{"set operation with before parens", "postgresql", "WITH c AS (SELECT 1) (SELECT 1 UNION SELECT 2) ORDER BY 1", "WITH c AS (SELECT 1) SELECT 1 UNION SELECT 2 ORDER BY 1"},
		{"set operation limit comma", "mysql", "SELECT a FROM t UNION SELECT b FROM u LIMIT 1, 2", "SELECT a FROM t UNION SELECT b FROM u LIMIT 2 OFFSET 1"},
		{"set operation offset first", "postgresql", "SELECT a FROM t UNION SELECT b FROM u OFFSET 2 LIMIT 1", "SELECT a FROM t UNION SELECT b FROM u LIMIT 1 OFFSET 2"},
		{"connect by first", "oracle", "SELECT a FROM t CONNECT BY PRIOR a = b START WITH a = 1", "SELECT a FROM t START WITH a = 1 CONNECT BY PRIOR a = b"},
		{"string alias bare", "mysql", "SELECT a 'x' FROM t", "SELECT a AS x FROM t"},
		{"string alias", "mysql", "SELECT a AS 'x' FROM t", "SELECT a AS x FROM t"},
		{"double-quoted alias bare", "mysql", `SELECT a "x" FROM t`, `SELECT a AS "x" FROM t`},
		{"table alias AS", "mysql", `SELECT * FROM t AS "u"`, `SELECT * FROM t "u"`},
		{"table alias AS keyword", "mysql", "SELECT * FROM t AS target", "SELECT * FROM t target"},
		{"join alias AS", "mysql", `SELECT * FROM a INNER JOIN b AS "x" ON a.i = x.i`, `SELECT * FROM a INNER JOIN b "x" ON a.i = x.i`},
		{"bare VALUES", "snowflake", "SELECT * FROM VALUES (1, 2)", "SELECT * FROM (VALUES (1, 2))"},
		{"hints without WITH", "sqlserver", "SELECT * FROM t (NOLOCK)", "SELECT * FROM t WITH (NOLOCK)"},
		{"join close parens", "postgresql", "SELECT * FROM (a INNER JOIN b ON a.x = b.x) INNER JOIN c ON c.y = a.y", "SELECT * FROM a INNER JOIN b ON a.x = b.x INNER JOIN c ON c.y = a.y"},
		{"strictness after", "clickhouse", "SELECT * FROM a LEFT SEMI JOIN b ON a.x = b.x", "SELECT * FROM a SEMI LEFT JOIN b ON a.x = b.x"},
		{"ampersand and", "mysql", "SELECT a FROM t WHERE a && b", "SELECT a FROM t WHERE a AND b"},
		{"postfix isnull", "postgresql", "SELECT a FROM t WHERE a ISNULL", "SELECT a FROM t WHERE a IS NULL"},
		{"postfix notnull", "postgresql", "SELECT a FROM t WHERE a NOTNULL", "SELECT a FROM t WHERE a IS NOT NULL"},
		{"variant colon path", "snowflake", "SELECT v:a:b FROM t", "SELECT v:a.b FROM t"},
		{"named argument colon equals", "postgresql", "SELECT f(a := 1) FROM t", "SELECT f(a => 1) FROM t"},
		{"adjacent strings", "mysql", "SELECT 'a' 'b' FROM t", "SELECT 'ab' FROM t"},
		{"adjacent strings on lines", "postgresql", "SELECT 'a'\n'b'", "SELECT 'ab'"},
		{"delete without FROM", "sqlserver", "DELETE t WHERE a = 1", "DELETE FROM t WHERE a = 1"},
		{"insert empty column list", "mysql", "INSERT INTO t () VALUES ()", "INSERT INTO t VALUES ()"},
		{"replace without INTO", "mariadb", "REPLACE t (a) VALUES (1)", "REPLACE INTO t (a) VALUES (1)"},
		{"replace empty column list", "mariadb", "REPLACE t () VALUES ()", "REPLACE INTO t VALUES ()"},
		{"merge alias AS", "sqlite", `MERGE INTO t AS "x" USING s AS "y" ON x.a = y.a WHEN MATCHED THEN DELETE`, `MERGE INTO t "x" USING s "y" ON x.a = y.a WHEN MATCHED THEN DELETE`},
		{"bare check before column", "clickhouse", "CREATE TABLE t (a Int32, CONSTRAINT c CHECK a > 0, b Int32) ENGINE=MergeTree ORDER BY a", "CREATE TABLE t (a Int32, b Int32, CONSTRAINT c CHECK (a > 0)) ENGINE=MergeTree ORDER BY a"},
		{"constraint before column", "postgresql", "CREATE TABLE t (a INT, CHECK (a > 0), b INT)", "CREATE TABLE t (a INT, b INT, CHECK (a > 0))"},
		{"column on update first", "postgresql", "CREATE TABLE t (a INT REFERENCES u (b) ON UPDATE CASCADE ON DELETE SET NULL)", "CREATE TABLE t (a INT REFERENCES u (b) ON DELETE SET NULL ON UPDATE CASCADE)"},
		{"table on update first", "postgresql", "CREATE TABLE t (a INT, FOREIGN KEY (a) REFERENCES u (b) ON UPDATE CASCADE ON DELETE SET NULL)", "CREATE TABLE t (a INT, FOREIGN KEY (a) REFERENCES u (b) ON DELETE SET NULL ON UPDATE CASCADE)"},
		{"computed column bare", "sqlserver", "CREATE TABLE t (a INT, b AS a * 2 PERSISTED)", "CREATE TABLE t (a INT, b AS (a * 2) PERSISTED)"},
		{"less than bare", "mysql", "CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN MAXVALUE)", "CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (MAXVALUE))"},
		{"less than bare with subpartitions", "mysql", "CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY HASH (a) (PARTITION p0 VALUES LESS THAN MAXVALUE (SUBPARTITION s0))", "CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY HASH (a) (PARTITION p0 VALUES LESS THAN (MAXVALUE) (SUBPARTITION s0))"},
		{"alter table less than bare", "mysql", "ALTER TABLE t ADD PARTITION (PARTITION p1 VALUES LESS THAN MAXVALUE)", "ALTER TABLE t ADD PARTITION (PARTITION p1 VALUES LESS THAN (MAXVALUE))"},
		{"create sequence forms", "mariadb", "CREATE SEQUENCE s START 1 INCREMENT 2", "CREATE SEQUENCE s START WITH 1 INCREMENT BY 2"},
		{"alter sequence forms", "mariadb", "ALTER SEQUENCE s RESTART 5", "ALTER SEQUENCE s RESTART WITH 5"},
		{"typed literal raw backslash", "postgresql", `SELECT DATE 'a\b'`, `SELECT DATE 'a\\b'`},
		{"replace quoted table", "mysql", `REPLACE INTO "t" (a) VALUES (1)`, "REPLACE INTO t (a) VALUES (1)"},
		{"index partition less than bare", "oracle", "CREATE INDEX i ON t (a) GLOBAL PARTITION BY RANGE (a) (PARTITION p VALUES LESS THAN MAXVALUE)", "CREATE INDEX i ON t (a) GLOBAL PARTITION BY RANGE (a) (PARTITION p VALUES LESS THAN (MAXVALUE))"},
		{"nested outer parens", "postgresql", "(((SELECT 1 UNION SELECT 2) ORDER BY 1))", "SELECT 1 UNION SELECT 2 ORDER BY 1"},
		{"select nested outer parens", "postgresql", "(((SELECT a FROM t) ORDER BY 1))", "SELECT a FROM t ORDER BY 1"},
		{"block unterminated", "sqlserver", "BEGIN SELECT 1 SELECT 2 END", "BEGIN SELECT 1; SELECT 2; END"},
		{"try catch unterminated", "sqlserver", "BEGIN TRY SELECT 1 SELECT 2 END TRY BEGIN CATCH SELECT 3 SELECT 4 END CATCH", "BEGIN TRY SELECT 1; SELECT 2; END TRY BEGIN CATCH SELECT 3; SELECT 4; END CATCH"},
		{"star apply bare", "clickhouse", "SELECT * APPLY toString APPLY (length) FROM t", "SELECT * APPLY (toString) APPLY (length) FROM t"},
		{"for system_time after alias", "bigquery", "SELECT * FROM t x FOR SYSTEM_TIME AS OF TIMESTAMP '2024-01-01'", "SELECT * FROM t FOR SYSTEM_TIME AS OF TIMESTAMP '2024-01-01' x"},
		{"raw bytes br", "bigquery", `SELECT br'a\d' FROM t`, `SELECT rb'a\d' FROM t`},
		{"introduced adjacent strings", "mysql", "SELECT _binary'a' 'b' FROM t", "SELECT _binary'ab' FROM t"},
		{"xmlattributes bare alias", "oracle", "SELECT XMLELEMENT(foo, XMLATTRIBUTES(a b)) FROM dual", "SELECT XMLELEMENT(foo, XMLATTRIBUTES(a AS b)) FROM dual"},
		{"trigger body unterminated", "sqlserver", "CREATE TRIGGER tr ON t AFTER INSERT AS BEGIN SELECT 1 SELECT 2 END", "CREATE TRIGGER tr ON t AFTER INSERT AS BEGIN SELECT 1; SELECT 2; END"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, err := parser.ParseWithDialect(tt.sql, keywords.SQLDialect(tt.dialect))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if got := tree.SQL(); got != tt.sql {
				t.Errorf("SQL() = %q, want the source spelling %q", got, tt.sql)
			}
			if !treeHasSourceSpelling(tree) {
				t.Errorf("HasSourceSpelling found no spelling in %q", tt.sql)
			}
			ast.ClearSourceSpellings(tree)
			if got := tree.SQL(); got != tt.canonical {
				t.Errorf("after ClearSourceSpellings SQL() = %q, want %q", got, tt.canonical)
			}
			if treeHasSourceSpelling(tree) {
				t.Errorf("a source spelling is left after ClearSourceSpellings")
			}
		})
	}
}

// TestSourceSpellings_ScriptMarks covers the marks of the statements of a
// T-SQL script itself: kept on the AST and cleared by ClearSourceSpellings.
func TestSourceSpellings_ScriptMarks(t *testing.T) {
	tree, err := parser.ParseWithDialect("SELECT 1 SELECT 2", keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if !tree.IsUnterminated(0) || tree.IsUnterminated(1) {
		t.Fatalf("IsUnterminated = %v, %v; want true, false", tree.IsUnterminated(0), tree.IsUnterminated(1))
	}
	if !ast.HasSourceSpelling(tree) {
		t.Fatal("HasSourceSpelling(tree) = false with an unterminated statement")
	}
	ast.ClearSourceSpellings(tree)
	if tree.HasUnterminated() || ast.HasSourceSpelling(tree) {
		t.Fatal("marks left after ClearSourceSpellings")
	}
}

// TestSourceSpellings_ClearLeavesSharedLiteral checks the copy on write of
// adjacent-string pieces: clearing a shallow copy of a literal (as the
// formatter's render copy is) does not change the original.
func TestSourceSpellings_ClearLeavesSharedLiteral(t *testing.T) {
	tree, err := parser.ParseWithDialect("SELECT 'a' 'b' FROM t", keywords.DialectMySQL)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("got %T", tree.Statements[0])
	}
	orig, ok := sel.Columns[0].(*ast.LiteralValue)
	if !ok {
		t.Fatalf("got %T", sel.Columns[0])
	}
	cp := *orig
	ast.ClearSourceSpellings(&cp)
	if got := cp.SQL(); got != "'ab'" {
		t.Errorf("copy SQL() = %q, want 'ab'", got)
	}
	if got := orig.SQL(); got != "'a' 'b'" {
		t.Errorf("original SQL() = %q, want 'a' 'b'", got)
	}
}

// TestSourceSpellings_NilAndPlain: nil nodes and trees without a recorded
// spelling report none and are left as they are.
func TestSourceSpellings_NilAndPlain(t *testing.T) {
	ast.ClearSourceSpellings(nil)
	for _, n := range []ast.Node{
		(*ast.SelectStatement)(nil), (*ast.CastExpression)(nil), (*ast.TableReference)(nil),
		(*ast.TableConstraint)(nil), (*ast.CreateTableStatement)(nil), (*ast.LiteralValue)(nil),
	} {
		if ast.HasSourceSpelling(n) {
			t.Errorf("HasSourceSpelling(%T(nil)) = true", n)
		}
	}
	const sql = "SELECT a FROM t WHERE b IS NULL LIMIT 1 OFFSET 2"
	tree, err := parser.ParseWithDialect(sql, keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if treeHasSourceSpelling(tree) {
		t.Error("canonical SQL reports a source spelling")
	}
	ast.ClearSourceSpellings(tree)
	if got := tree.SQL(); got != sql {
		t.Errorf("SQL() = %q, want %q", got, sql)
	}
}

// TestDistinctSynonym_Text checks the DISTINCT synonyms' keywords and their
// text form, which is what the JSON of SelectExtras.DistinctWord holds: the
// synonym written, or nothing for plain DISTINCT.
func TestDistinctSynonym_Text(t *testing.T) {
	for _, tt := range []struct {
		word    string
		want    ast.DistinctSynonym
		keyword string
		text    string
	}{
		{"distinctrow", ast.DistinctRow, "DISTINCTROW", "DISTINCTROW"},
		{"Unique", ast.DistinctUnique, "UNIQUE", "UNIQUE"},
		{"DISTINCT", ast.DistinctPlain, "DISTINCT", ""},
		{"", ast.DistinctPlain, "DISTINCT", ""},
	} {
		d := ast.DistinctSynonymOf(tt.word)
		if d != tt.want || d.Keyword() != tt.keyword {
			t.Errorf("DistinctSynonymOf(%q) = %v (%s), want %v (%s)", tt.word, d, d.Keyword(), tt.want, tt.keyword)
		}
		b, err := json.Marshal(d)
		if err != nil || string(b) != `"`+tt.text+`"` {
			t.Errorf("json.Marshal(%v) = %s, %v; want %q", d, b, err, tt.text)
		}
		var back ast.DistinctSynonym
		if err := json.Unmarshal(b, &back); err != nil || back != d {
			t.Errorf("round trip of %s = %v, %v; want %v", b, back, err, d)
		}
	}
}
