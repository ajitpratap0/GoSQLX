// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func TestMySQLSingleCompound(t *testing.T) {
	const proc = "CREATE PROCEDURE p() "
	const trigger = "CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW "
	for _, tc := range []struct{ header, body, kind, children, label string }{
		{proc, "IF 1 THEN SELECT 1; END IF", "IF", "IF(expr SELECT)", ""},
		{proc, "CASE x WHEN 1 THEN SET v=1; ELSE SET v=2; END CASE", "CASE", "expr WHEN(expr SET) ELSE(SET)", ""},
		{proc, "CASE WHEN x THEN SELECT 1; END CASE", "CASE", "WHEN(expr SELECT)", ""},
		{proc, "WHILE x DO SELECT 1; END WHILE", "WHILE", "WHILE(expr SELECT)", ""},
		{proc, "REPEAT SELECT 1; UNTIL x END REPEAT", "REPEAT", "REPEAT(expr SELECT)", ""},
		{proc, "LOOP SELECT 1; END LOOP", "LOOP", "LOOP(SELECT)", ""},
		{proc, "l: LOOP SELECT 1; LEAVE l; END LOOP l", "LOOP", "LOOP(SELECT LEAVE)", "l"},
		{proc, "FOR i IN 1..3 DO SELECT i; END FOR", "FOR", "expr expr FOR(SELECT)", ""},
		{proc, "IF (x) THEN SELECT CASE WHEN x THEN IF(a,1,2) ELSE 0 END; END IF", "IF", "IF(expr SELECT)", ""},
		{"CREATE PROCEDURE IF NOT EXISTS db.p(IN x INT) SQL SECURITY INVOKER ", "IF EXISTS (SELECT 1) THEN WHILE x DO SET x=x-1; END WHILE; END IF", "IF", "IF(expr WHILE)", ""},
		{"CREATE FUNCTION f(x INT) RETURNS INT DETERMINISTIC ", "IF x THEN RETURN 1; ELSE RETURN 0; END IF", "IF", "IF(expr RETURN) ELSE(RETURN)", ""},
		{trigger, "IF NEW.a THEN SET NEW.b = 1; END IF", "IF", "IF(expr SET)", ""},
		{trigger + "FOLLOWS prev ", "l: REPEAT SET NEW.a=1; UNTIL NEW.a END REPEAT l", "REPEAT", "REPEAT(expr SET)", "l"},
		{"CREATE EVENT ev ON SCHEDULE EVERY 1 DAY DO ", "IF x THEN SELECT 1; END IF", "IF", "IF(expr SELECT)", ""},
		{"ALTER EVENT ev DO ", "l: WHILE x DO SET x=x-1; END WHILE l", "WHILE", "WHILE(expr SET)", "l"},
	} {
		for _, d := range []keywords.SQLDialect{"mysql", "mariadb"} {
			if tc.kind == "FOR" && d != "mariadb" {
				continue
			}
			t.Run(string(d)+"/"+tc.kind, func(t *testing.T) {
				first := tc.header + tc.body
				tree := parseSingleAndSelect(t, first, d)
				stmt := tree.Statements[0]
				if strings.HasPrefix(tc.header, trigger) {
					tr, ok := stmt.(*ast.CreateTriggerStatement)
					if !ok || len(tr.Body) != 1 || tr.Text != first {
						t.Fatalf("trigger: %+v", stmt)
					}
					stmt = tr.Body[0]
				}
				s := procedural(t, routineRoot(t, stmt), tc.kind)
				if got := procedureShape(t, s); got != tc.children || s.Text != tc.body || s.Label != tc.label {
					t.Fatalf("body %q label %q children %q, want %q %q %q", s.Text, s.Label, got, tc.body, tc.label, tc.children)
				}
				if got, err := gosqlx.FormatWithDialect(first, gosqlx.FormatOptions{}, d); err != nil || got != first {
					t.Fatalf("format %q: %q, %v", first, got, err)
				}
			})
		}
	}
}

func parseSingleAndSelect(t *testing.T, first string, d keywords.SQLDialect) *ast.AST {
	t.Helper()
	sql := first + "; SELECT 2"
	if got := gosqlx.SplitStatements(sql, string(d)); !slices.Equal(got, []string{first, " SELECT 2"}) {
		t.Fatalf("%s split: %q", d, got)
	}
	tree := parseWith(t, sql, d)
	if len(tree.Statements) != 2 || tree.SQL() != first+";\nSELECT 2" {
		t.Fatalf("%s parsed %d statements: %q", d, len(tree.Statements), tree.SQL())
	}
	if _, ok := tree.Statements[1].(*ast.SelectStatement); !ok {
		t.Fatalf("second statement: %T", tree.Statements[1])
	}
	return tree
}

func TestMySQLSingleCompoundBoundaries(t *testing.T) {
	for _, d := range []keywords.SQLDialect{"mysql", "mariadb"} {
		for _, first := range []string{
			"DROP PROCEDURE IF EXISTS p",
			"CREATE PROCEDURE IF NOT EXISTS p() SELECT IF(x, 1, 0)",
			"CREATE FUNCTION f() RETURNS INT RETURN CASE WHEN x THEN IF(y,1,0) ELSE 2 END",
			"CREATE PROCEDURE p() DROP TABLE IF EXISTS t",
			"CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW SET NEW.a=IF(NEW.b,1,0)",
			"CREATE EVENT IF NOT EXISTS ev ON SCHEDULE EVERY 1 DAY DO SELECT CASE WHEN x THEN 1 ELSE 0 END",
		} {
			parseSingleAndSelect(t, first, d)
		}
		// A false opener can pair with the next routine's END IF. A
		// trailing SELECT alone would also pass via unclosed-block recovery.
		const next = " CREATE PROCEDURE q() IF x THEN SELECT 1; END IF"
		for _, first := range []string{"CREATE PROCEDURE p() DO IF(x,1,0)", "CREATE PROCEDURE p() IF(x,1,0)"} {
			script := first + ";" + next + "; SELECT 2"
			if got := gosqlx.SplitStatements(script, string(d)); !slices.Equal(got, []string{first, next, " SELECT 2"}) {
				t.Fatalf("%s split: %q", d, got)
			}
			if tree := parseWith(t, script, d); len(tree.Statements) != 3 {
				t.Fatalf("%s: %s", d, tree.SQL())
			}
		}
		tree := parseSingleAndSelect(t, "CREATE PROCEDURE p() IF x THEN SELECT 1", d)
		if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil {
			t.Fatalf("unclosed body: %+v", tree.Statements[0])
		}
		const unclosed = "CREATE PROCEDURE p() IF x THEN SELECT 1; SELECT 2;"
		if got := gosqlx.SplitStatements(unclosed+next, string(d)); !slices.Equal(got, []string{"CREATE PROCEDURE p() IF x THEN SELECT 1", " SELECT 2", next}) {
			t.Fatalf("%s unclosed IF split: %q", d, got)
		}
		if tree := parseWith(t, unclosed+next, d); len(tree.Statements) != 3 {
			t.Fatalf("%s unclosed IF: %s", d, tree.SQL())
		}
		const sql = "CREATE PROCEDURE p() IF x THEN SET v=; SELECT 1; END IF"
		tree = parseSingleAndSelect(t, sql, d)
		if leaves := tree.UncheckedStatements(); len(leaves) != 1 || leaves[0].Kind != "SET" {
			t.Fatalf("unchecked: %+v", leaves)
		}
		for _, opt := range []parser.ParserOption{parser.WithStableNameMarks(), parser.WithLegacyExpressionShapes()} {
			tree = parseWith(t, sql+"; SELECT 2", d, opt)
			if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil || len(tree.Statements) != 2 || u.Text != sql {
				t.Fatalf("legacy: %+v", tree.Statements)
			}
		}
	}
}

func TestMySQLSingleCompoundScale(t *testing.T) {
	const depth = 90
	first := "CREATE PROCEDURE p() " + strings.Repeat("IF 1 THEN ", depth) + strings.Repeat("SELECT 1; ", 5000) + strings.Repeat("END IF; ", depth-1) + "END IF"
	for _, d := range []keywords.SQLDialect{"mysql", "mariadb"} {
		tree := parseSingleAndSelect(t, first, d)
		stmt := routineRoot(t, tree.Statements[0])
		for i := 0; i < depth; i++ {
			block := procedural(t, stmt, "IF")
			children := block.Parts[0].Statements
			want := 1
			if i == depth-1 {
				want = 5000
			}
			if len(children) != want {
				t.Fatalf("level %d has %d statements, want %d", i, len(children), want)
			}
			stmt = children[0]
		}
	}
}
