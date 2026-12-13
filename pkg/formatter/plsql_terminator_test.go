// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// plsqlUnits are Oracle PL/SQL units that Oracle compiles only with the ";"
// after their final END (or call specification): without it the unit is
// created invalid with PLS-00103 (verified on Oracle 23ai Free).
var plsqlUnits = []string{
	"BEGIN NULL; END",
	"DECLARE x NUMBER; BEGIN x := 1; END",
	"CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END p",
	"CREATE PROCEDURE p (x NUMBER) AS LANGUAGE C NAME \"c_x\" LIBRARY lib",
	"CREATE OR REPLACE EDITIONABLE FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END",
	"CREATE OR REPLACE PACKAGE pk AS PROCEDURE a; END pk",
	"CREATE OR REPLACE PACKAGE BODY pk AS PROCEDURE a IS BEGIN NULL; END; END pk",
	"CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN NULL; END",
	"CREATE TRIGGER trg FOR UPDATE ON t COMPOUND TRIGGER AFTER STATEMENT IS BEGIN NULL; END AFTER STATEMENT; END trg",
	"CREATE OR REPLACE TYPE BODY ty AS MEMBER FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; END",
	"CREATE OR REPLACE TYPE ty AS OBJECT (a NUMBER)",
}

func parseOracle(t *testing.T, sql string) *ast.AST {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, keywords.DialectOracle)
	if err != nil {
		t.Fatalf("parse %q: %v", sql, err)
	}
	return tree
}

func TestRequiresTerminator(t *testing.T) {
	for _, unit := range plsqlUnits {
		tree := parseOracle(t, unit+";")
		stmt := tree.Statements[0]
		for _, d := range []string{"oracle", "ORACLE"} {
			if !formatter.RequiresTerminator(stmt, d) {
				t.Errorf("RequiresTerminator(%q, %q) = false, want true", unit, d)
			}
		}
		for _, d := range []string{"", "mysql", "postgresql", "sqlserver", "snowflake", "no-such-dialect"} {
			if formatter.RequiresTerminator(stmt, d) {
				t.Errorf("RequiresTerminator(%q, %q) = true, want false", unit, d)
			}
		}
		ast.ReleaseAST(tree)
	}
	for _, sql := range []string{
		"SELECT 1 FROM dual",
		"CREATE TABLE t (a NUMBER)",
		"CREATE OR REPLACE VIEW v AS SELECT 1 AS a FROM dual",
		"CREATE SEQUENCE s",
		"CALL p(1)",
		"GRANT SELECT ON t TO u",
		"WITH FUNCTION f(x NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual",
	} {
		tree := parseOracle(t, sql)
		if formatter.RequiresTerminator(tree.Statements[0], "oracle") {
			t.Errorf("RequiresTerminator(%q, oracle) = true, want false", sql)
		}
		if got := formatter.TerminatedStatements(tree, "oracle"); got != nil {
			t.Errorf("TerminatedStatements(%q) = %v, want nil", sql, got)
		}
		ast.ReleaseAST(tree)
	}
	if formatter.RequiresTerminator(nil, "oracle") {
		t.Error("RequiresTerminator(nil) = true")
	}
	if got := formatter.TerminatedStatements(nil, "oracle"); got != nil {
		t.Errorf("TerminatedStatements(nil) = %v", got)
	}
	tree := parseOracle(t, "SELECT 1 FROM dual; BEGIN NULL; END;")
	defer ast.ReleaseAST(tree)
	if got := formatter.TerminatedStatements(tree, "oracle"); len(got) != 2 || got[0] || !got[1] {
		t.Errorf("TerminatedStatements = %v, want [false true]", got)
	}
	if got := formatter.TerminatedStatements(tree, "mysql"); got != nil {
		t.Errorf("TerminatedStatements(mysql) = %v, want nil", got)
	}
}

// TestFormat_PLSQLUnitKeepsTerminator checks every Oracle format path: a
// PL/SQL unit keeps its final ";" as the last statement with AddSemicolon
// off, gets exactly one with it on, and a plain statement after it is still
// written without one.
func TestFormat_PLSQLUnitKeepsTerminator(t *testing.T) {
	type path struct {
		name   string
		format func(sql string, addSemicolon bool) (string, error)
	}
	paths := []path{
		{"FormatAST compact", func(sql string, semi bool) (string, error) {
			tree, err := parser.ParseWithDialect(sql, keywords.DialectOracle)
			if err != nil {
				return "", err
			}
			defer ast.ReleaseAST(tree)
			opts := ast.CompactStyle()
			opts.Dialect = "oracle"
			opts.AddSemicolon = semi
			return formatter.FormatASTChecked(tree, opts)
		}},
		{"FormatAST readable", func(sql string, semi bool) (string, error) {
			tree, err := parser.ParseWithDialect(sql, keywords.DialectOracle)
			if err != nil {
				return "", err
			}
			defer ast.ReleaseAST(tree)
			opts := ast.ReadableStyle()
			opts.Dialect = "oracle"
			opts.AddSemicolon = semi
			return formatter.FormatASTChecked(tree, opts)
		}},
		{"gosqlx.FormatWithDialect", func(sql string, semi bool) (string, error) {
			opts := gosqlx.DefaultFormatOptions()
			opts.AddSemicolon = semi
			return gosqlx.FormatWithDialect(sql, opts, keywords.DialectOracle)
		}},
		{"gosqlx.FormatWithDialect compact", func(sql string, semi bool) (string, error) {
			opts := gosqlx.DefaultFormatOptions()
			opts.IndentSize = 0
			opts.AddSemicolon = semi
			return gosqlx.FormatWithDialect(sql, opts, keywords.DialectOracle)
		}},
		{"Formatter", func(sql string, semi bool) (string, error) {
			if semi {
				return "", nil // the Formatter type has no AddSemicolon option
			}
			return formatter.New(formatter.Options{Dialect: "oracle"}).Format(sql)
		}},
	}
	for _, unit := range plsqlUnits {
		for _, p := range paths {
			for _, semi := range []bool{false, true} {
				for _, withComment := range []bool{false, true} {
					src := unit + ";"
					if withComment {
						src = "-- deploy\n" + src + " -- done"
					}
					got, err := p.format(src, semi)
					if err != nil {
						t.Errorf("%s(%q, semi=%v): %v", p.name, src, semi, err)
						continue
					}
					if got == "" && p.name == "Formatter" {
						continue
					}
					body := strings.TrimSuffix(strings.TrimSpace(got), "-- done")
					body = strings.TrimSpace(body)
					if !strings.HasSuffix(body, ";") || strings.HasSuffix(body, ";;") {
						t.Errorf("%s(%q, semi=%v) = %q, want exactly one final ';'", p.name, src, semi, got)
					}
				}
			}
		}
	}

	// A plain statement after a unit keeps the usual rule. (The Formatter
	// type renders with ast.ReadableStyle, which terminates every statement.)
	for _, p := range paths[:len(paths)-1] {
		got, err := p.format("BEGIN NULL; END;\nSELECT 1 FROM dual;", false)
		if err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		if strings.HasSuffix(got, ";") || !strings.Contains(got, "END;") || strings.Contains(got, "END;;") {
			t.Errorf("%s: %q, want END; and no ';' after the last SELECT", p.name, got)
		}
	}
}

// TestFormat_PLSQLUnitInnerCommentKeepsTerminator covers the verbatim body
// layout, which writes the source text of a unit with inner comments.
func TestFormat_PLSQLUnitInnerCommentKeepsTerminator(t *testing.T) {
	src := "CREATE OR REPLACE PROCEDURE p IS\nBEGIN\n  -- step 1\n  NULL;\nEND p;"
	got, err := gosqlx.FormatWithDialect(src, gosqlx.DefaultFormatOptions(), keywords.DialectOracle)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got, "END p;") || !strings.Contains(got, "-- step 1") {
		t.Errorf("got %q, want the body with its comment and a final END p;", got)
	}
}

// TestFormat_ExecuteSlashCallSpec checks that the ";" before an execute line
// follows the statement kind: a call specification without BEGIN keeps it.
func TestFormat_ExecuteSlashCallSpec(t *testing.T) {
	src := "CREATE OR REPLACE PROCEDURE p (x NUMBER) AS LANGUAGE C NAME \"c_x\" LIBRARY lib;\n/\nCREATE OR REPLACE TYPE ty AS OBJECT (a NUMBER);\n/"
	tree := parseOracle(t, src)
	defer ast.ReleaseAST(tree)
	got := formatter.FormatAST(tree, ast.ReadableStyle())
	want := "CREATE OR REPLACE PROCEDURE p (x NUMBER) AS LANGUAGE C NAME \"c_x\" LIBRARY lib;\n/\nCREATE OR REPLACE TYPE ty AS OBJECT (a NUMBER);\n/"
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// TestFormat_ProceduralUnitsOtherDialectsUnchanged pins that dialects whose
// engines accept a routine or block without a final ";" keep the usual rule.
func TestFormat_ProceduralUnitsOtherDialectsUnchanged(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectMySQL, "CREATE PROCEDURE p() BEGIN SELECT 1; END;"},
		{keywords.DialectMariaDB, "CREATE PROCEDURE p() BEGIN SELECT 1; END;"},
		{keywords.DialectPostgreSQL, "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1; END;"},
		{keywords.DialectPostgreSQL, "DO $$ BEGIN NULL; END $$;"},
		{keywords.DialectSQLServer, "CREATE PROCEDURE p AS BEGIN SELECT 1; END;"},
		{keywords.DialectSnowflake, "CREATE PROCEDURE p() RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN 1; END; $$;"},
	} {
		got, err := gosqlx.FormatWithDialect(tc.sql, gosqlx.DefaultFormatOptions(), tc.dialect)
		if err != nil {
			t.Errorf("%s %q: %v", tc.dialect, tc.sql, err)
			continue
		}
		if strings.HasSuffix(got, ";") {
			t.Errorf("%s %q = %q, want no final ';'", tc.dialect, tc.sql, got)
		}
	}
}

func TestJoinWithComments_Terminated(t *testing.T) {
	layout := formatter.CommentLayout{Terminator: ";", Gap: "\n", Terminated: []bool{true, true}}
	got, err := formatter.JoinWithComments([]string{"BEGIN NULL; END", "BEGIN NULL; END;"}, nil, nil, layout)
	if err != nil {
		t.Fatal(err)
	}
	if want := "BEGIN NULL; END;\nBEGIN NULL; END;"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	layout.Terminated = []bool{true} // wrong length: ignored
	got, err = formatter.JoinWithComments([]string{"BEGIN NULL; END", "BEGIN NULL; END"}, nil, nil, layout)
	if err != nil {
		t.Fatal(err)
	}
	if want := "BEGIN NULL; END;\nBEGIN NULL; END"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestFormat_ExecutableCommentStatement checks that a MySQL/MariaDB
// executable comment with only ";" after it, which validate accepts, formats
// to itself instead of failing.
func TestFormat_ExecutableCommentStatement(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		for _, sql := range []string{"/*! SET x=1 */;", "/*!40101 SET NAMES utf8 */ ;\n", "/*! SET x=1 */;\n/*! SET y=2 */;"} {
			got, err := gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), d)
			if err != nil || got != sql {
				t.Errorf("gosqlx.FormatWithDialect(%q, %s) = %q, %v; want the input", sql, d, got, err)
			}
			got, err = formatter.New(formatter.Options{Dialect: string(d)}).Format(sql)
			if err != nil || got != sql {
				t.Errorf("Formatter.Format(%q, %s) = %q, %v; want the input", sql, d, got, err)
			}
		}
	}
	// Real syntax errors next to an executable comment still fail.
	if _, err := gosqlx.FormatWithDialect("/*! SET x=1 */; SELEC 1;", gosqlx.DefaultFormatOptions(), keywords.DialectMySQL); err == nil {
		t.Error("expected a syntax error")
	}
}

// TestFormatStatement_PLSQLUnitKeepsTerminator checks that the per-statement
// entry points apply the same RequiresTerminator rule as FormatAST: an Oracle
// PL/SQL unit ends with exactly one ";" whatever AddSemicolon says, and other
// statements and dialects are unchanged.
func TestFormatStatement_PLSQLUnitKeepsTerminator(t *testing.T) {
	for _, unit := range plsqlUnits {
		tree := parseOracle(t, unit+";")
		stmt := tree.Statements[0]
		for _, semi := range []bool{false, true} {
			for _, style := range []ast.FormatOptions{ast.CompactStyle(), ast.ReadableStyle()} {
				opts := style
				opts.Dialect = "oracle"
				opts.AddSemicolon = semi
				checked, err := formatter.FormatStatementChecked(stmt, opts)
				if err != nil {
					t.Fatalf("FormatStatementChecked(%q): %v", unit, err)
				}
				if !strings.HasSuffix(checked, ";") || strings.HasSuffix(checked, ";;") {
					t.Errorf("FormatStatementChecked(%q, semi=%v) = %q, want exactly one final ';'", unit, semi, checked)
				}
				if plain := formatter.FormatStatement(stmt, opts); plain != checked {
					t.Errorf("FormatStatement(%q) = %q, FormatStatementChecked = %q", unit, plain, checked)
				}
				treeOut, err := formatter.FormatASTChecked(tree, opts)
				if err != nil {
					t.Fatalf("FormatASTChecked(%q): %v", unit, err)
				}
				if treeOut != checked {
					t.Errorf("FormatStatementChecked(%q, semi=%v) = %q, FormatASTChecked = %q", unit, semi, checked, treeOut)
				}
			}
		}
		// Without an Oracle target the usual rule (no final ";") holds.
		opts := ast.CompactStyle()
		if got := formatter.FormatStatement(stmt, opts); strings.HasSuffix(got, ";") {
			t.Errorf("FormatStatement(%q, no dialect) = %q, want no final ';'", unit, got)
		}
		ast.ReleaseAST(tree)
	}

	tree := parseOracle(t, "SELECT 1 FROM dual")
	defer ast.ReleaseAST(tree)
	opts := ast.CompactStyle()
	opts.Dialect = "oracle"
	if got := formatter.FormatStatement(tree.Statements[0], opts); strings.HasSuffix(got, ";") {
		t.Errorf("FormatStatement(SELECT, oracle) = %q, want no final ';'", got)
	}
	if got := formatter.FormatStatement(nil, opts); got != "" {
		t.Errorf("FormatStatement(nil) = %q, want empty", got)
	}
}

// TestFormat_PLSQLUnitsInSequenceSingleTerminator checks that joining units
// rendered by FormatStatementChecked (which now end with ";") does not add a
// second terminator before the next statement, with and without comments.
func TestFormat_PLSQLUnitsInSequenceSingleTerminator(t *testing.T) {
	for _, src := range []string{
		"BEGIN NULL; END;\nBEGIN NULL; END;",
		"-- a\nBEGIN NULL; END;\n-- b\nBEGIN NULL; END;\n-- c\nSELECT 1 FROM dual",
		"BEGIN NULL; END; -- a\nSELECT 1 FROM dual",
	} {
		for _, semi := range []bool{false, true} {
			opts := gosqlx.DefaultFormatOptions()
			opts.AddSemicolon = semi
			got, err := gosqlx.FormatWithDialect(src, opts, keywords.DialectOracle)
			if err != nil {
				t.Fatalf("FormatWithDialect(%q): %v", src, err)
			}
			if strings.Contains(got, ";;") || strings.Count(got, "END;") != strings.Count(src, "END;") {
				t.Errorf("FormatWithDialect(%q, semi=%v) = %q, want one ';' per unit", src, semi, got)
			}
		}
	}
}
