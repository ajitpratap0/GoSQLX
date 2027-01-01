// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func routineRoot(t *testing.T, stmt ast.Statement) ast.Statement {
	t.Helper()
	u, ok := stmt.(*ast.UtilityStatement)
	if !ok || u.Body == nil || u.Body.Language != "SQL" || len(u.Body.Statements) != 1 {
		t.Fatalf("missing routine body on %T: %+v", stmt, stmt)
	}
	return u.Body.Statements[0]
}

func procedural(t *testing.T, stmt ast.Statement, kind string) *ast.ProcedureStatement {
	t.Helper()
	s, ok := stmt.(*ast.ProcedureStatement)
	if !ok || s.Kind != kind || s.SQL() != s.Text || s.Text == "" || s.Pos.Line == 0 || s.End.Column == 0 {
		t.Fatalf("want %s with source span, got %T %+v", kind, stmt, stmt)
	}
	return s
}

// Describe the immediate visitor edges, including each arm's condition
// and statements. A utility leaf with the right keyword must not pass.
func procedureShape(t *testing.T, n ast.Node) string {
	t.Helper()
	var parts []string
	for _, child := range n.Children() {
		switch c := child.(type) {
		case *ast.ProcedurePart:
			if c.Pos.Line == 0 {
				t.Error("missing part location")
			}
			parts = append(parts, c.Word+"("+procedureShape(t, c)+")")
		case *ast.UtilityStatement:
			t.Fatalf("unexpected leaf: %s", c.Text)
		case ast.Statement:
			parts = append(parts, ast.StatementKind(c))
		case ast.Expression:
			parts = append(parts, "expr")
		default:
			t.Fatalf("unexpected child %T", child)
		}
	}
	return strings.Join(parts, " ")
}

func TestRoutineForms(t *testing.T) {
	for _, tc := range []struct{ kind, sql, children string }{
		{"BEGIN", "BEGIN SELECT x FROM t; END", "BEGIN(SELECT)"},
		{"IF", "IF x THEN SELECT 1; ELSEIF y THEN UPDATE t SET a=2; ELSE DELETE FROM t; END IF", "IF(expr SELECT) ELSEIF(expr UPDATE) ELSE(DELETE)"},
		{"CASE", "CASE x WHEN 1 THEN SET v=1; WHEN 2 THEN SET v=2; ELSE SET v=3; END CASE", "expr WHEN(expr SET) WHEN(expr SET) ELSE(SET)"},
		{"CASE", "CASE WHEN x IS NULL THEN SELECT 1; END CASE", "WHEN(expr SELECT)"},
		{"WHILE", "WHILE x>0 DO SET x=x-1; END WHILE", "WHILE(expr SET)"},
		{"REPEAT", "REPEAT SET x=x+1; UNTIL x>2 END REPEAT", "REPEAT(expr SET)"},
		{"LOOP", "again: LOOP LEAVE again; END LOOP again", "LOOP(LEAVE)"},
		{"FOR", "FOR i IN REVERSE lo..hi DO SELECT i; END FOR", "expr expr FOR(SELECT)"},
		{"FOR", "FOR i IN 1..3 DO SELECT i; END FOR", "expr expr FOR(SELECT)"},
		{"FOR", "FOR rec IN (SELECT id FROM t) DO SELECT rec.id; END FOR", "SELECT FOR(SELECT)"},
		{"SET", "SET v = IF(x, 1, 0), w := 4", "expr expr"},
		{"RETURN", "RETURN ABS(x)", "expr"},
		{"CALL", "CALL db.log_event(x, y+1)", "expr expr"},
		{"LEAVE", "LEAVE outer_loop", ""},
		{"ITERATE", "ITERATE outer_loop", ""},
		{"OPEN", "OPEN cur", ""},
		{"FETCH", "FETCH NEXT FROM cur INTO x,y", "expr expr"},
		{"CLOSE", "CLOSE cur", ""},
		{"SIGNAL", "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'bad'", "expr expr"},
		{"RESIGNAL", "RESIGNAL", ""},
		{"GET DIAGNOSTICS", "GET DIAGNOSTICS CONDITION 1 v = MESSAGE_TEXT", "expr expr"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			d := keywords.DialectMySQL
			if tc.kind == "FOR" {
				d = keywords.DialectMariaDB
			}
			sql := "CREATE PROCEDURE p() BEGIN " + tc.sql + "; END"
			tree := parseWith(t, sql, d)
			block := procedural(t, routineRoot(t, tree.Statements[0]), "BEGIN")
			s := procedural(t, block.Parts[0].Statements[0], tc.kind)
			if got := procedureShape(t, s); got != tc.children || s.Text != tc.sql {
				t.Fatalf("got %q with %q, want %q with %q", s.Text, got, tc.sql, tc.children)
			}
			if tc.kind == "LOOP" && s.Label != "again" {
				t.Fatalf("label %q", s.Label)
			}
		})
	}
}

func TestRoutineDeclarations(t *testing.T) {
	sql := `CREATE DEFINER = 'root'@'localhost' PROCEDURE db.p(IN p_id INT, OUT total DECIMAL(10,2)) SQL SECURITY INVOKER
outer_block: BEGIN
 DECLARE v, done INT DEFAULT 0;
 DECLARE size ENUM('s','m') CHARACTER SET utf8mb4 DEFAULT 's';
 DECLARE bad CONDITION FOR SQLSTATE '45000';
 DECLARE cur CURSOR FOR SELECT a FROM src;
 DECLARE CONTINUE HANDLER FOR NOT FOUND SET done=1;
 DECLARE EXIT HANDLER FOR bad, SQLEXCEPTION BEGIN DELETE FROM log_entries; RESIGNAL; END;
 OPEN cur;
END outer_block`
	tree := parseWith(t, sql, keywords.DialectMySQL)
	s := procedural(t, routineRoot(t, tree.Statements[0]), "BEGIN")
	u, ok := tree.Statements[0].(*ast.UtilityStatement)
	if !ok || !slices.Equal(u.Body.Names, []string{"p_id", "total"}) || s.Label != "outer_block" || !slices.Equal(s.Names, []string{"v", "done", "size", "bad", "cur"}) {
		t.Fatalf("names or label: %+v", s)
	}
	if got := procedureShape(t, s); got != "DECLARE(DECLARE DECLARE DECLARE DECLARE) HANDLER(SET) HANDLER(BEGIN) BEGIN(OPEN)" {
		t.Fatal(got)
	}
	decls := s.Parts[0].Statements
	if got := procedureShape(t, decls[0]); got != "expr" {
		t.Fatal(got)
	}
	cursor := procedural(t, decls[3], "DECLARE")
	if _, ok := cursor.Query.(*ast.SelectStatement); !ok || procedureShape(t, cursor) != "SELECT" {
		t.Fatalf("cursor %+v", cursor)
	}
	text := u.Text
	s.Parts[0].Word = "EDITED"
	if u.SQL() != text {
		t.Fatal("editing body changed SQL")
	}
}

func TestRoutineFallback(t *testing.T) {
	sql := "CREATE PROCEDURE p() BEGIN\n SELECT 1;\n SELEC a FROM t;\n SET x = ;\n SELECT 2;\nEND; SELECT 3"
	tree := parseWith(t, sql, keywords.DialectMySQL)
	if len(tree.Statements) != 2 {
		t.Fatalf("boundary: %d", len(tree.Statements))
	}
	b := procedural(t, routineRoot(t, tree.Statements[0]), "BEGIN")
	stmts := b.Parts[0].Statements
	if len(stmts) != 4 {
		t.Fatalf("%d statements", len(stmts))
	}
	for _, i := range []int{0, 3} {
		if _, ok := stmts[i].(*ast.SelectStatement); !ok {
			t.Errorf("sibling %d: %T", i, stmts[i])
		}
	}
	if u := tree.UncheckedStatements(); len(u) != 2 || u[0].Kind != "unknown" || u[0].Pos.Line != 3 || u[1].Kind != "SET" || u[1].Pos.Line != 4 {
		t.Fatalf("unchecked: %+v", u)
	}
	for _, sql := range []string{"CREATE PROCEDURE p() strange header BEGIN SELECT 1; END", "CREATE PROCEDURE p() BEGIN IF a THEN SELECT 1; END LOOP; END"} {
		tree := parseWith(t, sql, keywords.DialectMySQL)
		if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil || u.SQL() != sql {
			t.Fatalf("should remain opaque: %s", sql)
		}
	}
}

func TestRoutineEntryPoints(t *testing.T) {
	for _, tc := range []struct{ sql, kind string }{
		{"CREATE OR REPLACE FUNCTION f(x INT) RETURNS INT DETERMINISTIC RETURN x+1", "RETURN"},
		{"CREATE EVENT ev ON SCHEDULE EVERY 1 DAY DO DELETE FROM t", "DELETE"},
		{"BEGIN NOT ATOMIC SELECT 1; END", "BEGIN"},
		{"IF 1 THEN SELECT 1; END IF", "IF"},
		{"CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.x=1; END", "BEGIN"},
	} {
		tree := parseWith(t, tc.sql, keywords.DialectMariaDB)
		stmt := tree.Statements[0]
		if trigger, ok := stmt.(*ast.CreateTriggerStatement); ok {
			stmt = trigger.Body[0]
		}
		if got := ast.StatementKind(routineRoot(t, stmt)); got != tc.kind {
			t.Errorf("%s: %s", tc.sql, got)
		}
	}
	for _, opt := range []parser.ParserOption{parser.WithStableNameMarks(), parser.WithLegacyExpressionShapes()} {
		tree := parseWith(t, "CREATE PROCEDURE p() BEGIN SELECT 1; END", keywords.DialectMySQL, opt)
		if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil {
			t.Fatal("legacy tree has body")
		}
	}
}

func TestRoutineScale(t *testing.T) {
	for _, depth := range []int{1, 90, parser.MaxRecursionDepth + 10} {
		sql := "CREATE PROCEDURE p() " + strings.Repeat("BEGIN ", depth) + strings.Repeat("SELECT 1; ", 5000) + strings.Repeat("END; ", depth)
		tree := parseWith(t, sql, keywords.DialectMySQL)
		stmt := routineRoot(t, tree.Statements[0])
		for i := 0; i < depth; i++ {
			if u, ok := stmt.(*ast.UtilityStatement); ok {
				if depth <= parser.MaxRecursionDepth || i == 0 || u.Kind != "BEGIN" {
					t.Fatalf("unexpected leaf at %d", i)
				}
				break
			}
			b := procedural(t, stmt, "BEGIN")
			stmts := b.Parts[0].Statements
			if i == depth-1 && len(stmts) != 5000 {
				t.Fatalf("got %d statements", len(stmts))
			}
			stmt = stmts[0]
		}
		if got := len(tree.UncheckedStatements()); (depth > parser.MaxRecursionDepth && got != 1) || (depth <= parser.MaxRecursionDepth && got != 0) {
			t.Fatalf("depth %d: %d unchecked", depth, got)
		}
	}
}
