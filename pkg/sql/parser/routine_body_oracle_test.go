// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

func plsqlBody(t *testing.T, stmt ast.Statement) *ast.RoutineBody {
	t.Helper()
	if tr, ok := stmt.(*ast.CreateTriggerStatement); ok && len(tr.Body) == 1 {
		stmt = tr.Body[0]
	}
	u, ok := stmt.(*ast.UtilityStatement)
	if !ok || u.Body == nil || u.Body.Language != "PL/SQL" || u.SQL() != u.Text {
		t.Fatalf("expected PL/SQL body on %T: %+v", stmt, stmt)
	}
	return u.Body
}

func TestPLSQLStatementForms(t *testing.T) {
	for _, tc := range []struct{ kind, sql, children string }{
		{"BEGIN", "BEGIN SELECT x FROM t; END", "BEGIN(SELECT)"},
		{"DECLARE", "DECLARE x NUMBER := 1; BEGIN NULL; END", "DECLARE(DECLARE) BEGIN(NULL)"},
		{"ASSIGN", "x := y + 1", "expr expr"},
		{"ASSIGN", "collection(i) := y", "expr expr"},
		{"IF", "IF x THEN NULL; ELSIF y THEN RETURN; ELSE RAISE; END IF", "IF(expr NULL) ELSIF(expr RETURN) ELSE(RAISE)"},
		{"CASE", "CASE x WHEN 1 THEN NULL; WHEN 2 THEN p; ELSE pkg.p(1); END CASE", "expr WHEN(expr NULL) WHEN(expr CALL) ELSE(CALL)"},
		{"CASE", "CASE WHEN x IS NULL THEN NULL; END CASE", "WHEN(expr NULL)"},
		{"LOOP", "LOOP EXIT; END LOOP", "LOOP(EXIT)"},
		{"WHILE", "WHILE x > 0 LOOP x := x - 1; END LOOP", "WHILE(expr ASSIGN)"},
		{"FOR", "FOR i IN 1..3 LOOP NULL; END LOOP", "expr expr FOR(NULL)"},
		{"FOR", "FOR i IN REVERSE lo..hi LOOP NULL; END LOOP", "expr expr FOR(NULL)"},
		{"FOR", "FOR rec IN (SELECT id FROM t) LOOP NULL; END LOOP", "SELECT FOR(NULL)"},
		{"FOR", "FOR rec IN c(p_id) LOOP NULL; END LOOP", "expr FOR(NULL)"},
		{"FORALL", "FORALL i IN 1..lo SAVE EXCEPTIONS DELETE FROM t WHERE id = ids(i)", "expr expr DELETE"},
		{"FORALL", "FORALL i IN INDICES OF ids BETWEEN 2 AND 10 DELETE FROM t WHERE id = ids(i)", "expr DELETE"},
		{"FORALL", "FORALL i IN VALUES OF indices DELETE FROM t WHERE id = ids(i)", "expr DELETE"},
		{"EXIT", "EXIT done WHEN x IS NULL", "expr"},
		{"CONTINUE", "CONTINUE WHEN x < 0", "expr"},
		{"CONTINUE", "CONTINUE done", ""},
		{"RETURN", "RETURN COALESCE(x, 1)", "expr"},
		{"RETURN", "RETURN", ""},
		{"RAISE", "RAISE pkg.failure", ""},
		{"RAISE", "RAISE", ""},
		{"NULL", "NULL", ""},
		{"OPEN", "OPEN cur(1, x)", "expr expr"},
		{"OPEN", "OPEN cur FOR SELECT x FROM t", "SELECT"},
		{"OPEN", "OPEN cur FOR sql_text USING x", "expr expr"},
		{"FETCH", "FETCH cur INTO x, y", "expr expr"},
		{"FETCH", "FETCH cur BULK COLLECT INTO xs LIMIT n", "expr expr"},
		{"CLOSE", "CLOSE cur", ""},
		{"EXECUTE IMMEDIATE", "EXECUTE IMMEDIATE sql_text INTO x USING IN a, OUT b", "expr expr expr expr"},
		{"EXECUTE IMMEDIATE", "EXECUTE IMMEDIATE sql_text RETURNING BULK COLLECT INTO xs", "expr expr"},
		{"CALL", "pkg.p", ""},
		{"CALL", "pkg.p(arg => x, a => 1)", "expr expr"},
		{"CALL", "CALL pkg.p(x)", "expr"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseWith(t, "BEGIN "+tc.sql+"; END;", keywords.DialectOracle)
			body := plsqlBody(t, tree.Statements[0])
			block := procedural(t, body.Statements[0], "BEGIN")
			if len(block.Parts[0].Statements) != 1 {
				t.Fatalf("statements: %+v", block.Parts[0].Statements)
			}
			s := procedural(t, block.Parts[0].Statements[0], tc.kind)
			if got := procedureShape(t, s); got != tc.children {
				t.Errorf("children %q, want %q", got, tc.children)
			}
		})
	}
}

func TestPLSQLDeclarations(t *testing.T) {
	for _, tc := range []struct{ kind, sql, children string }{
		{"DECLARE", "x VARCHAR2(30 CHAR) NOT NULL DEFAULT 'hello'", "expr"},
		{"DECLARE", "x CONSTANT NUMBER := 1", "expr"},
		{"DECLARE", "x orders.status%TYPE", ""},
		{"DECLARE", "x orders%ROWTYPE", ""},
		{"DECLARE", "x EXCEPTION", ""},
		{"CURSOR", "CURSOR x IS SELECT id FROM t", "SELECT"},
		{"CURSOR", "CURSOR x(p NUMBER DEFAULT 1) RETURN t%ROWTYPE IS SELECT id FROM t WHERE id=p", "expr SELECT"},
		{"TYPE", "TYPE x IS RECORD (v t.id%TYPE DEFAULT 1, z NUMBER)", "expr"},
		{"TYPE", "TYPE x IS TABLE OF t.id%TYPE INDEX BY PLS_INTEGER", ""},
		{"TYPE", "TYPE x IS VARRAY(100) OF NUMBER", "expr"},
		{"TYPE", "TYPE x IS REF CURSOR RETURN t%ROWTYPE", ""},
		{"PRAGMA", "PRAGMA AUTONOMOUS_TRANSACTION", ""},
		{"PRAGMA", "PRAGMA EXCEPTION_INIT(x, -20000)", "expr expr"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseWith(t, "DECLARE "+tc.sql+"; BEGIN NULL; END;", keywords.DialectOracle)
			b := plsqlBody(t, tree.Statements[0])
			block := procedural(t, b.Statements[0], "DECLARE")
			s := procedural(t, block.Parts[0].Statements[0], tc.kind)
			if got := procedureShape(t, s); got != tc.children {
				t.Errorf("children %q, want %q", got, tc.children)
			}
			if tc.kind != "PRAGMA" && !slices.Equal(block.Names, []string{"x"}) {
				t.Errorf("declared names %v", block.Names)
			}
		})
	}
}

func TestPLSQLRoutinesAndPackage(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectOracle, keywords.DialectMariaDB} {
		t.Run(string(d), func(t *testing.T) {
			routine := parseWith(t, "CREATE FUNCTION f(p IN NUMBER DEFAULT 1) RETURN NUMBER IS BEGIN RETURN p; END f;", d)
			b := plsqlBody(t, routine.Statements[0])
			if !slices.Equal(b.Names, []string{"p"}) || b.Declarations == nil ||
				procedureShape(t, b) != "PARAMETERS(PARAMETERS) BEGIN" ||
				procedureShape(t, b.Declarations.Statements[0]) != "expr" {
				t.Fatalf("body: %+v", b)
			}
			sql := `CREATE PACKAGE BODY pkg AS
  total NUMBER := 0;
  PROCEDURE p(x IN NUMBER) IS BEGIN total := x; END p;
  FUNCTION f RETURN NUMBER IS
    PROCEDURE save_it(p_value IN NUMBER);
    PROCEDURE save_it(p_value IN NUMBER) IS BEGIN INSERT INTO logs VALUES (p_value); END;
  BEGIN
    save_it(total);
    RETURN total;
  END f;
BEGIN
  p(1);
END pkg;`
			tree := parseWith(t, sql, d)
			b = plsqlBody(t, tree.Statements[0])
			if !slices.Equal(b.Names, []string{"total", "p", "f"}) || len(b.Statements) != 2 ||
				procedureShape(t, b) != "DECLARE(DECLARE) PROCEDURE FUNCTION INITIALIZATION(BEGIN)" {
				t.Fatalf("package body: %+v", b)
			}
			p := procedural(t, b.Statements[0], "PROCEDURE")
			if !slices.Equal(p.Names, []string{"x"}) || procedureShape(t, p) != "BEGIN(ASSIGN)" {
				t.Errorf("procedure: %+v", p)
			}
			f := procedural(t, b.Statements[1], "FUNCTION")
			if got := procedureShape(t, f); got != "DECLARE(PROCEDURE PROCEDURE) BEGIN(CALL RETURN)" {
				t.Errorf("function: %s", got)
			}
			local := procedural(t, f.Parts[0].Statements[1], "PROCEDURE")
			if procedureShape(t, local) != "BEGIN(INSERT)" {
				t.Errorf("local procedure: %+v", local)
			}
		})
	}
}

func TestPLSQLCompoundTrigger(t *testing.T) {
	const sql = `CREATE TRIGGER trg FOR UPDATE ON t COMPOUND TRIGGER
  v NUMBER;
  PROCEDURE log_it(x NUMBER) IS BEGIN INSERT INTO logs VALUES (x); END log_it;
  BEFORE STATEMENT IS BEGIN v := 0; END BEFORE STATEMENT;
  BEFORE EACH ROW IS BEGIN :NEW.x := :OLD.x + 1; END BEFORE EACH ROW;
  AFTER EACH ROW IS BEGIN log_it(:NEW.x); END AFTER EACH ROW;
  AFTER STATEMENT IS BEGIN UPDATE audit SET changed = v; END AFTER STATEMENT;
END trg;
SELECT 1 FROM dual`
	tree := parseWith(t, sql, keywords.DialectOracle)
	if len(tree.Statements) != 2 {
		t.Fatalf("statement boundary: %d", len(tree.Statements))
	}
	b := plsqlBody(t, tree.Statements[0])
	s := procedural(t, b.Statements[0], "COMPOUND TRIGGER")
	if got := procedureShape(t, s); got != "DECLARE(DECLARE PROCEDURE) BEFORE STATEMENT(BEGIN) BEFORE EACH ROW(BEGIN) AFTER EACH ROW(BEGIN) AFTER STATEMENT(BEGIN)" {
		t.Fatal(got)
	}
	for i, want := range []string{"ASSIGN", "ASSIGN", "CALL", "UPDATE"} {
		block := s.Parts[i+1].Statements[0]
		if got := procedureShape(t, block); got != "BEGIN("+want+")" {
			t.Errorf("%s: %s", s.Parts[i+1].Word, got)
		}
	}
}

func TestPLSQLMariaDBTrigger(t *testing.T) {
	for _, tc := range []struct{ sql, kind, children string }{
		{"DECLARE v VARCHAR2(30) := 'x'; BEGIN INSERT INTO a VALUES (:NEW.id, v); END", "DECLARE", "DECLARE(DECLARE) BEGIN(INSERT)"},
		{"BEGIN NULL; :NEW.id := :OLD.id + 1; END", "BEGIN", "BEGIN(NULL ASSIGN)"},
		{"BEGIN INSERT INTO a VALUES (:NEW.id); END", "BEGIN", "BEGIN(INSERT)"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			tree := parseWith(t, "CREATE OR REPLACE TRIGGER trg AFTER UPDATE ON o FOR EACH ROW "+tc.sql+"; SELECT 3", keywords.DialectMariaDB)
			if len(tree.Statements) != 2 {
				t.Fatalf("statement boundary: %d", len(tree.Statements))
			}
			b := plsqlBody(t, tree.Statements[0])
			stmt := procedural(t, b.Statements[0], tc.kind)
			if got := procedureShape(t, stmt); got != tc.children {
				t.Errorf("children %q, want %q", got, tc.children)
			}
		})
	}
	const defaultMode = "CREATE TRIGGER trg AFTER UPDATE ON o FOR EACH ROW " +
		"BEGIN DECLARE v INT; BEGIN SET v = 1; END; SET v = 2; END"
	tree := parseWith(t, defaultMode, keywords.DialectMariaDB)
	tr, ok := tree.Statements[0].(*ast.CreateTriggerStatement)
	if !ok || len(tr.Body) != 1 {
		t.Fatalf("expected typed trigger, got %+v", tree.Statements[0])
	}
	block := procedural(t, routineRoot(t, tr.Body[0]), "BEGIN")
	if !slices.Equal(block.Names, []string{"v"}) {
		t.Errorf("default-mode declaration names: %v", block.Names)
	}
}

func TestPLSQLLabelsHandlersAndFallback(t *testing.T) {
	const sql = `<<outer>> <<alias>> BEGIN
  <<again>> LOOP
    <<step>> DECLARE
      my_error EXCEPTION;
    BEGIN
      IF x THEN RAISE my_error; END IF;
      unrecognized statement;
      SELECT x FROM t;
    EXCEPTION
      WHEN my_error OR no_data_found THEN CONTINUE again WHEN x < 0;
      WHEN OTHERS THEN EXIT again;
    END step;
  END LOOP again;
END outer; SELECT 1 FROM dual`
	tree := parseWith(t, sql, keywords.DialectOracle)
	if len(tree.Statements) != 2 {
		t.Fatalf("statement boundary: %d", len(tree.Statements))
	}
	b := plsqlBody(t, tree.Statements[0])
	root := procedural(t, b.Statements[0], "BEGIN")
	loop := procedural(t, root.Parts[0].Statements[0], "LOOP")
	block := procedural(t, loop.Parts[0].Statements[0], "DECLARE")
	if root.Label != "outer" || loop.Label != "again" || block.Label != "step" || len(block.Parts) != 4 {
		t.Fatalf("labels or parts: %+v %+v", loop, block)
	}
	for i, want := range []string{"expr CONTINUE", "EXIT"} {
		part := &block.Parts[i+2]
		if part.Word != "WHEN" || procedureShape(t, part) != want {
			t.Errorf("handler: %+v", part)
		}
	}
	if got := tree.UncheckedStatements(); len(got) != 1 || got[0].Kind != "unknown" || got[0].Pos.Line != 7 {
		t.Errorf("unchecked: %+v", got)
	}
	for _, sql := range []string{
		"CREATE FUNCTION f RETURN NUMBER AS LANGUAGE JAVA NAME 'Foo.f() return int'",
		"CREATE PROCEDURE p UNRECOGNIZED AS BEGIN NULL; END",
		"BEGIN IF x THEN NULL; END LOOP; END",
		"CREATE PACKAGE pkg AS PROCEDURE p; END pkg",
	} {
		tree := parseWith(t, sql, keywords.DialectOracle)
		if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil {
			t.Errorf("expected text-only statement for %q: %+v", sql, tree.Statements[0])
		}
	}
}

func TestPLSQLBodyOnlySQL(t *testing.T) {
	oracle, maria := keywords.DialectOracle, keywords.DialectMariaDB
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
		outside bool // Oracle already accepts ordinary INTO and CURRENT OF.
		check   func(*testing.T, ast.Statement)
	}{
		{oracle, "SELECT x INTO v FROM t", true, checkPLSQLInto(false)},
		{oracle, "SELECT x BULK COLLECT INTO v FROM t", false, checkPLSQLInto(true)},
		{maria, "SELECT x BULK COLLECT INTO v FROM t", false, checkPLSQLInto(true)},
		{oracle, "INSERT INTO t VALUES (:NEW.x, :OLD.y)", false, checkPLSQLTriggerFields},
		{maria, "INSERT INTO t VALUES (:NEW.x, :OLD.y)", false, checkPLSQLTriggerFields},
		{oracle, "UPDATE t SET x = 1 WHERE CURRENT OF cur", true, checkPLSQLCurrentOf},
		{maria, "UPDATE t SET x = 1 WHERE CURRENT OF cur", false, checkPLSQLCurrentOf},
	} {
		t.Run(string(tc.dialect)+"/"+tc.sql, func(t *testing.T) {
			body := parseWith(t, "CREATE PROCEDURE p AS BEGIN "+tc.sql+"; END;", tc.dialect)
			b := plsqlBody(t, body.Statements[0])
			block := procedural(t, b.Statements[0], "BEGIN")
			tc.check(t, block.Parts[0].Statements[0])
			top, err := parser.ParseWithDialect(tc.sql, tc.dialect)
			if top != nil {
				defer ast.ReleaseAST(top)
			}
			if (err == nil) != tc.outside {
				t.Fatalf("outside acceptance %v, want %v (err %v)", err == nil, tc.outside, err)
			}
		})
	}
}

func checkPLSQLInto(bulk bool) func(*testing.T, ast.Statement) {
	return func(t *testing.T, stmt ast.Statement) {
		t.Helper()
		s, ok := stmt.(*ast.SelectStatement)
		if !ok || s.Extras == nil || s.Extras.Into == nil {
			t.Fatalf("expected SELECT INTO, got %T", stmt)
		}
		in := s.Extras.Into
		if in.Kind != ast.SelectIntoVariables || in.Table != "" || in.BulkCollect != bulk || len(in.Children()) != 1 {
			t.Errorf("INTO: %+v", in)
		}
	}
}

func checkPLSQLTriggerFields(t *testing.T, stmt ast.Statement) {
	t.Helper()
	ins, ok := stmt.(*ast.InsertStatement)
	if !ok || ins.SQL() != "INSERT INTO t VALUES (:NEW.x, :OLD.y)" {
		t.Fatalf("expected positioned bind fields: %+v", stmt)
	}
}

func checkPLSQLCurrentOf(t *testing.T, stmt ast.Statement) {
	t.Helper()
	up, ok := stmt.(*ast.UpdateStatement)
	if !ok {
		t.Fatalf("expected UPDATE, got %T", stmt)
	}
	if where, ok := up.Where.(*ast.CurrentOfExpression); !ok || where.Cursor != "cur" {
		t.Errorf("WHERE: %+v", up.Where)
	}
}

func TestPLSQLScaleAndLegacyShapes(t *testing.T) {
	for _, opts := range [][]parser.ParserOption{{parser.WithStableNameMarks()}, {parser.WithLegacyExpressionShapes()}} {
		tree := parseWith(t, "BEGIN NULL; END;", keywords.DialectOracle, opts...)
		if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Body != nil {
			t.Fatal("legacy parse gained a body")
		}
	}
	for _, depth := range []int{1, 90, parser.MaxRecursionDepth + 10} {
		sql := strings.Repeat("BEGIN ", depth) + strings.Repeat("SELECT 1 FROM dual; ", 5000) + strings.Repeat("END; ", depth)
		tree := parseWith(t, sql, keywords.DialectOracle)
		b := plsqlBody(t, tree.Statements[0])
		if depth > parser.MaxRecursionDepth {
			if got := tree.UncheckedStatements(); len(got) != 1 || got[0].Kind != "BEGIN" {
				t.Fatalf("depth %d unchecked: %+v", depth, got)
			}
			continue
		}
		stmt := b.Statements[0]
		for i := 0; i < depth; i++ {
			block := procedural(t, stmt, "BEGIN")
			stmts := block.Parts[0].Statements
			if i == depth-1 && len(stmts) != 5000 {
				t.Fatalf("expected 5000 parsed statements, got %d", len(stmts))
			}
			stmt = stmts[0]
		}
		if got := tree.UncheckedStatements(); len(got) != 0 {
			t.Fatalf("depth %d unchecked: %+v", depth, got)
		}
	}
}

func BenchmarkPLSQLBodyScale(b *testing.B) {
	for _, tc := range []struct{ depth, statements int }{{1, 1000}, {1, 5000}, {90, 5000}} {
		b.Run(fmt.Sprintf("depth_%d/statements_%d", tc.depth, tc.statements), func(b *testing.B) {
			sql := strings.Repeat("BEGIN ", tc.depth) + strings.Repeat("SELECT 1 FROM dual; ", tc.statements) +
				strings.Repeat("END; ", tc.depth)
			for b.Loop() {
				tree, err := parser.ParseWithDialect(sql, keywords.DialectOracle)
				if err != nil {
					b.Fatal(err)
				}
				ast.ReleaseAST(tree)
			}
		})
	}
}
