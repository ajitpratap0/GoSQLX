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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestIssue1049_MergeKeepsTerminator: SQL Server requires a MERGE to end
// with ";" (error 10713), also as the last statement and before GO.
func TestIssue1049_MergeKeepsTerminator(t *testing.T) {
	const merge = "MERGE INTO t AS tgt USING s ON tgt.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a;"
	inputs := []string{
		merge,
		"SELECT 1;\n" + merge,
		merge + "\nGO",
		merge + "\nGO\nSELECT 1;\n" + merge + "\nGO\n",
		"-- note\n" + merge + " -- done",
		merge + "\nGO\n" + merge + " /* c */\nGO",
		// Compound statements and routines that end with a MERGE.
		"IF 1 = 1 " + merge,
		"WHILE 1 = 0 " + merge,
		"IF 1 = 1 SELECT 1 ELSE " + merge,
		// Without AS before the alias: the fingerprint keeps that AS in a CREATE
		// statement, and the renderer leaves it out, as it does in a trigger.
		"CREATE PROCEDURE p AS IF 1 = 1 " + strings.Replace(merge, "t AS tgt", "t tgt", 1) + "\nGO",
		"CREATE PROCEDURE p AS\nIF 1 = 1\n  " + strings.Replace(merge, "t AS tgt", "t tgt", 1) + "\nGO\nSELECT 1",
		"CREATE PROCEDURE p AS\nSELECT 1;\n" + strings.Replace(merge, "t AS tgt", "t tgt", 1),
	}
	for _, in := range inputs {
		for _, p := range formatPaths1049() {
			t.Run(p.name, func(t *testing.T) {
				out, err := p.format(in, "sqlserver")
				if err != nil {
					t.Fatalf("format %q: %v", in, err)
				}
				checkInvariants1049(t, p, "sqlserver", in, out)
				if n, want := countMergeTerminators(t, out), strings.Count(in, "MERGE"); n != want {
					t.Errorf("%d of %d MERGE statements end with ';'\ninput:\n%s\noutput:\n%s", n, want, in, out)
				}
			})
		}
	}
	// The statement renderers and the AST renderer keep it as well.
	tree, err := gosqlx.ParseWithDialect(merge+"\nGO\n"+merge, keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	for _, style := range []ast.FormatOptions{ast.CompactStyle(), ast.ReadableStyle()} {
		style.Dialect = "sqlserver"
		style.AddSemicolon = false
		out, err := formatter.FormatASTChecked(tree, style)
		if err != nil {
			t.Fatal(err)
		}
		if n := countMergeTerminators(t, out); n != 2 {
			t.Errorf("FormatASTChecked: %d of 2 MERGE statements end with ';':\n%s", n, out)
		}
		s, err := formatter.FormatStatementChecked(tree.Statements[0], style)
		if err != nil || !strings.HasSuffix(s, ";") {
			t.Errorf("FormatStatementChecked = %q, %v; want a trailing ';'", s, err)
		}
	}
	// Other dialects keep the usual rule.
	out, err := gosqlx.FormatWithDialect(merge, gosqlx.DefaultFormatOptions(), keywords.DialectPostgreSQL)
	if err != nil || strings.HasSuffix(out, ";") {
		t.Errorf("postgresql: %q, %v; want no trailing ';'", out, err)
	}
	if !formatter.RequiresTerminator(tree.Statements[0], "mssql") || formatter.RequiresTerminator(tree.Statements[0], "oracle") {
		t.Error("RequiresTerminator(MERGE): want true for SQL Server only")
	}
	// A statement kept as written needs it only when it ends with a MERGE.
	for in, want := range map[string]bool{
		"IF 1 = 1 " + merge:                                    true,
		"IF 1 = 1 SELECT 1 ELSE " + merge:                      true,
		"CREATE PROCEDURE p AS BEGIN " + merge + " END":        false,
		"IF 1 = 1 BEGIN " + merge + " END ELSE SELECT 'merge'": false,
		"IF 1 = 1 SELECT 'merge'":                              false,
	} {
		tree, err := gosqlx.ParseWithDialect(in, keywords.DialectSQLServer)
		if err != nil {
			t.Fatalf("parse %q: %v", in, err)
		}
		if got := formatter.RequiresTerminator(tree.Statements[0], "sqlserver"); got != want {
			t.Errorf("RequiresTerminator(%T %q) = %v, want %v", tree.Statements[0], in, got, want)
		}
		if formatter.RequiresTerminator(tree.Statements[0], "postgresql") {
			t.Errorf("RequiresTerminator(%q, postgresql) = true", in)
		}
	}
}

// countMergeTerminators counts the MERGE statements of the formatted SQL
// Server text that end with ';'.
func countMergeTerminators(t *testing.T, out string) int {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(keywords.DialectSQLServer)
	toks, err := tkz.TokenizeString(out)
	if err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	n := 0
	in := false
	for i, tok := range toks {
		v := strings.ToUpper(tok.Token.Value)
		switch {
		case v == "MERGE":
			in = true
		case in && v == ";":
			n++
			in = false
		case in && v == "GO" && toks[i-1].End.Line < tok.Start.Line:
			in = false
		}
	}
	return n
}

// TestIssue1049_MergeTerminatorEveryDialect: a MERGE keeps its ";" in every
// dialect whenever the output separates statements, also as the last
// statement: generic output may be run on SQL Server, which requires it
// (error 10713), and every engine with MERGE accepts it. A single MERGE
// without AddSemicolon gets none outside SQL Server (Oracle drivers reject a
// trailing ";" on a plain SQL statement), and a MERGE before an Oracle "/"
// line gets none either (SQL*Plus would run it twice).
func TestIssue1049_MergeTerminatorEveryDialect(t *testing.T) {
	const merge = "MERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET a = s.a;"
	dialects := []string{"", "generic", "postgresql", "oracle", "snowflake", "bigquery", "redshift", "sqlserver"}
	inputs := []string{
		"SELECT 1;\n" + merge,
		merge + "\n" + merge,
		"-- note\nSELECT 1;\n" + merge + " -- done",
		"SELECT 1; /* c */ " + merge,
	}
	for _, d := range dialects {
		for _, in := range inputs {
			for _, p := range formatPaths1049() {
				t.Run(d+"/"+p.name, func(t *testing.T) {
					out, err := p.format(in, d)
					if err != nil {
						t.Fatalf("format %q: %v", in, err)
					}
					checkInvariants1049(t, p, d, in, out)
					if n, want := countMergeTerminators(t, out), strings.Count(in, "MERGE"); n != want {
						t.Errorf("%d of %d MERGE statements end with ';'\ninput:\n%s\noutput:\n%s", n, want, in, out)
					}
				})
			}
		}
	}
	for _, d := range dialects {
		tree, err := gosqlx.ParseWithDialect("SELECT 1;\n"+merge, keywords.SQLDialect(d))
		if err != nil {
			t.Fatalf("%q: %v", d, err)
		}
		for _, style := range []ast.FormatOptions{ast.CompactStyle(), ast.ReadableStyle()} {
			style.Dialect = d
			style.AddSemicolon = false
			out, err := formatter.FormatASTChecked(tree, style)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(out, "a = s.a;") {
				t.Errorf("%q FormatASTChecked: the last MERGE has no ';':\n%s", d, out)
			}
		}
		if got := formatter.TerminatedStatements(tree, d); len(got) != 2 || got[0] || !got[1] {
			t.Errorf("%q TerminatedStatements = %v, want [false true]", d, got)
		}
		// One MERGE alone: only SQL Server needs the ";".
		one, err := gosqlx.FormatWithDialect(merge, gosqlx.DefaultFormatOptions(), keywords.SQLDialect(d))
		if want := d == "sqlserver"; err != nil || strings.HasSuffix(one, ";") != want {
			t.Errorf("%q single MERGE: %q, %v; want trailing ';' = %v", d, one, err, want)
		}
	}
	// Before an Oracle "/" line the MERGE keeps no ";".
	const slash = "SELECT 1 FROM dual;\nMERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET a = s.a\n/\nSELECT 2 FROM dual"
	for _, p := range formatPaths1049() {
		out, err := p.format(slash, "oracle")
		if err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		if strings.Contains(out, "a = s.a;") || !strings.Contains(out, "/") {
			t.Errorf("%s: MERGE before '/' must keep no ';':\n%s", p.name, out)
		}
	}
}
