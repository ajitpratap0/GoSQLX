package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Oracle PL/SQL bodies must stay whole whatever the length of the first
// identifier after BEGIN, and compound triggers, TYPE BODY members and
// WITH FUNCTION declarations must parse as one statement.
func TestOraclePLSQLBodies(t *testing.T) {
	cases := []struct {
		name  string
		sql   string
		stmts int
	}{
		{"long identifier after BEGIN", "BEGIN dbms_redefinition.f(1); END;", 1},
		{"long qualified call", "BEGIN dbms_redefinition.can_redef_table('SALES','ORDERS'); END;", 1},
		{"long unqualified call", "BEGIN a_very_long_procedure_name_here(1); END;", 1},
		{"identifier with digit", "BEGIN pkg1.f(1); END;", 1},
		{"long identifier then second statement", "BEGIN dbms_redefinition.f(1); END;\nSELECT 1 FROM dual", 2},
		{"compound trigger", "CREATE OR REPLACE TRIGGER trg FOR UPDATE ON t COMPOUND TRIGGER AFTER STATEMENT IS BEGIN NULL; END AFTER STATEMENT; END trg;", 1},
		{"compound trigger two sections", "CREATE OR REPLACE TRIGGER trg FOR INSERT OR UPDATE ON t COMPOUND TRIGGER\n  v NUMBER;\n  BEFORE EACH ROW IS BEGIN v := 1; END BEFORE EACH ROW;\n  AFTER EACH ROW IS BEGIN NULL; END AFTER EACH ROW;\n  AFTER STATEMENT IS BEGIN NULL; END AFTER STATEMENT;\nEND trg;\nSELECT 1 FROM dual", 2},
		{"type body", "CREATE OR REPLACE TYPE BODY pt AS MEMBER FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; STATIC PROCEDURE p IS BEGIN NULL; END; END;", 1},
		{"type body then statement", "CREATE TYPE BODY pt AS MAP MEMBER FUNCTION m RETURN NUMBER IS BEGIN RETURN 1; END; END;\nSELECT 1 FROM dual", 2},
		{"with function", "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual", 1},
		{"compound trigger declarations and local procedure", "CREATE OR REPLACE TRIGGER trg FOR UPDATE ON t COMPOUND TRIGGER\n  PROCEDURE log_it(x NUMBER) IS BEGIN NULL; END log_it;\n  INSTEAD OF EACH ROW IS BEGIN IF 1 = 1 THEN NULL; END IF; END INSTEAD OF EACH ROW;\nEND trg;\nSELECT 1 FROM dual", 2},
		{"type body constructor", "CREATE OR REPLACE TYPE BODY pt AS CONSTRUCTOR FUNCTION pt(SELF IN OUT NOCOPY pt) RETURN SELF AS RESULT IS BEGIN RETURN; END; ORDER MEMBER FUNCTION o(x pt) RETURN NUMBER IS BEGIN RETURN 0; END; END;\nSELECT 1 FROM dual", 2},
		{"type spec is unaffected", "CREATE TYPE pt AS OBJECT (a NUMBER, MEMBER FUNCTION f RETURN NUMBER);\nSELECT 1 FROM dual", 2},
		{"with two functions", "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; FUNCTION g(x NUMBER) RETURN NUMBER IS BEGIN RETURN f(x); END; SELECT g(1) FROM dual", 1},
		{"with procedure", "WITH PROCEDURE p(x NUMBER) IS BEGIN NULL; END; SELECT 1 FROM dual", 1},
		{"transaction control stays", "BEGIN;\nSELECT 1 FROM dual;\nBEGIN TRANSACTION;\nCOMMIT", 4},
		{"with function and cte", "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; c AS (SELECT 1 a FROM dual) SELECT f(a) FROM c", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tc.sql, keywords.DialectOracle)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.sql, err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != tc.stmts {
				t.Fatalf("got %d statements, want %d", len(tree.Statements), tc.stmts)
			}
		})
	}
}

func TestOracleWithFunctionKeepsQuery(t *testing.T) {
	sql := "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual"
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectOracle)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	sel, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("expected SelectStatement, got %T", tree.Statements[0])
	}
	if sel.With == nil || !strings.Contains(sel.With.Declarations, "FUNCTION f") {
		t.Fatalf("declaration text not captured: %+v", sel.With)
	}
	if len(sel.Columns) != 1 {
		t.Fatalf("query part not parsed: %d columns", len(sel.Columns))
	}
	if !strings.Contains(sel.SQL(), "FUNCTION f") {
		t.Errorf("SQL() lost declaration: %s", sel.SQL())
	}
}

func TestWithFunctionOtherDialectsUnchanged(t *testing.T) {
	sql := "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual"
	if tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectPostgreSQL); err == nil {
		ast.ReleaseAST(tree)
		t.Error("PostgreSQL must keep rejecting WITH FUNCTION")
	}
}

func TestOracleWithFunctionRoundTrip(t *testing.T) {
	sql := "WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; c AS (SELECT 1 a FROM dual) SELECT f(a) FROM c"
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectOracle)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	out := tree.Statements[0].(*ast.SelectStatement).SQL()
	tree2, err := gosqlx.ParseWithDialect(out, keywords.DialectOracle)
	if err != nil {
		t.Fatalf("round trip %q: %v", out, err)
	}
	ast.ReleaseAST(tree2)
}

func TestWithFunctionUnclosedDeclaration(t *testing.T) {
	if tree, err := gosqlx.ParseWithDialect("WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; SELECT 1 FROM dual", keywords.DialectOracle); err == nil {
		ast.ReleaseAST(tree)
		t.Error("an unclosed declaration must be an error")
	}
}

// The long-name block opener applies to PL/SQL (Oracle) only; other
// dialects keep their established statement boundaries.
func TestLongNameAfterBeginOnlyOpensBlockOnOracle(t *testing.T) {
	const sql = "BEGIN dbms_redefinition.f(1); END;"
	count := func(d keywords.SQLDialect) int {
		tree, err := gosqlx.ParseWithDialect(sql, d)
		if err != nil {
			return -1
		}
		defer ast.ReleaseAST(tree)
		return len(tree.Statements)
	}
	if got := count(keywords.DialectOracle); got != 1 {
		t.Fatalf("oracle: got %d statements, want 1", got)
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectGeneric} {
		if got := count(d); got == 1 {
			t.Errorf("%s: long name after BEGIN must not open a block outside Oracle (got %d statement)", d, got)
		}
	}
}

// FUNCTION and PROCEDURE are not reserved in Oracle: they may name a CTE.
func TestOracleCTENamedFunctionOrProcedure(t *testing.T) {
	for _, sql := range []string{
		"WITH function AS (SELECT 1 x FROM dual) SELECT * FROM function",
		"WITH procedure AS (SELECT 1 x FROM dual) SELECT * FROM procedure",
		"WITH function (x) AS (SELECT 1 FROM dual) SELECT x FROM function",
	} {
		tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectOracle)
		if err != nil {
			t.Errorf("%q: %v", sql, err)
			continue
		}
		ast.ReleaseAST(tree)
	}
}
