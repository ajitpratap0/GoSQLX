// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func TestBoundaryCommentFidelity(t *testing.T) {
	// A statement the source left without ";" stays so; a ";" could change
	// how the engine reads it (ROLLBACK TRANSACTION followed by THROW names
	// a transaction THROW) and would change the script's fingerprint.
	cases := []struct{ name, input, want string }{
		{"statement trailing", "SELECT 1 -- t1\nGO\nSELECT 2 -- t2\n", "SELECT 1 -- t1\nGO\nSELECT 2 -- t2"},
		{"standalone", "SELECT 1\n-- before go\nGO\n-- after go\nSELECT 2\n", "SELECT 1\n-- before go\nGO\n-- after go\nSELECT 2"},
		{"block trailing", "SELECT 1 /* b */\nGO\nSELECT 2\n", "SELECT 1 /* b */\nGO\nSELECT 2"},
		{"GO trailing", "SELECT 1\nGO -- trailing\nSELECT 2\n", "SELECT 1\nGO -- trailing\nSELECT 2"},
		{"last GO trailing", "SELECT 1\nGO\nSELECT 2 -- t2\nGO -- g2\n", "SELECT 1\nGO\nSELECT 2 -- t2\nGO -- g2"},
		{"repeat block", "SELECT 1\nGO 2 /* c */\nSELECT 2\n", "SELECT 1\nGO 2 /* c */\nSELECT 2"},
		{"repeat line", "SELECT 1\nGO 2 -- c\nSELECT 2\n", "SELECT 1\nGO 2 -- c\nSELECT 2"},
		{"repeat both", "SELECT 1\nGO 2 /* c */ -- d\nSELECT 2\n", "SELECT 1\nGO 2 /* c */ -- d\nSELECT 2"},
		{"without GO", "SELECT 1 -- t1\nSELECT 2 -- t2\n", "SELECT 1 -- t1\nSELECT 2 -- t2"},
		{"internal", "SELECT /* inside */ 1\nGO\nSELECT 2", "SELECT /* inside */ 1\nGO\nSELECT 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := keywords.DialectSQLServer
			out, err := gosqlx.FormatWithDialect(tc.input, gosqlx.DefaultFormatOptions(), d)
			if err != nil || out != tc.want {
				t.Errorf("FormatWithDialect = %q, %v; want %q", out, err, tc.want)
			}
			// ReadableStyle and Formatter terminate the final SQL statement as well.
			want := tc.want
			if !strings.Contains(tc.name, "last GO") {
				if before, ok := strings.CutSuffix(want, " -- t2"); ok {
					want = before + "; -- t2"
				} else {
					want += ";"
				}
			}
			out, err = formatter.New(formatter.Options{Dialect: string(d), Uppercase: true}).Format(tc.input)
			if err != nil || out != want {
				t.Errorf("Formatter = %q, %v; want %q", out, err, want)
			}
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tkz.SetDialect(d)
			if _, err := tkz.TokenizeString(tc.input); err != nil {
				t.Fatal(err)
			}
			tree, err := gosqlx.ParseWithDialect(tc.input, d)
			if err != nil {
				t.Fatal(err)
			}
			defer ast.ReleaseAST(tree)
			tree.Comments = append([]models.Comment(nil), tkz.Comments...)
			opts := ast.ReadableStyle()
			out, err = formatter.FormatASTChecked(tree, opts)
			if tc.name == "internal" {
				// FormatASTChecked has no tokens, so it cannot place a comment
				// inside a statement and puts it in front of the statement.
				want = "/* inside */\nSELECT 1\nGO\nSELECT 2;"
			}
			if err != nil || out != want {
				t.Errorf("FormatAST = %q, %v; want %q", out, err, want)
			}
			if strings.Contains(tc.name, "repeat") {
				again, err := gosqlx.ParseWithDialect(out, d)
				if err != nil {
					t.Fatal(err)
				}
				defer ast.ReleaseAST(again)
				sep, ok := again.Statements[1].(*ast.BatchSeparator)
				if !ok || sep.RepeatCount != 2 {
					t.Fatalf("repeat not preserved: %#v", again.Statements[1])
				}
			}
		})
	}
}

// commentTexts returns the comments of sql in source order.
func commentTexts(t *testing.T, sql string, d keywords.SQLDialect) []string {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(d)
	if _, err := tkz.TokenizeString(sql); err != nil {
		t.Fatalf("tokenize %q: %v", sql, err)
	}
	out := make([]string, len(tkz.Comments))
	for i, c := range tkz.Comments {
		out[i] = c.Text
	}
	return out
}

// TestInnerCommentsStayInPlace pins where comments inside a statement go: next
// to the token they were written against, never hoisted in front of the
// statement, with the same comments in the same order, and formatting the
// result again changes nothing.
func TestInnerCommentsStayInPlace(t *testing.T) {
	cases := []struct {
		name  string
		d     keywords.SQLDialect
		input string
		want  string
	}{
		{"redshift trailing line comment", keywords.DialectRedshift,
			"SELECT a FROM t -- hi\nWHERE b=1",
			"SELECT a\nFROM t -- hi\nWHERE b = 1"},
		{"own-line comment before a clause", keywords.DialectPostgreSQL,
			"SELECT a\n-- filter\nFROM t WHERE b=1",
			"SELECT a\n-- filter\nFROM t\nWHERE b = 1"},
		{"block comment inside a select list", keywords.DialectPostgreSQL,
			"SELECT a, /* second */ b FROM t",
			"SELECT a, /* second */ b\nFROM t"},
		{"comment inside a subquery", keywords.DialectPostgreSQL,
			"SELECT * FROM (SELECT a -- inner\nFROM t) s WHERE a > 1",
			"SELECT *\nFROM (SELECT a -- inner\nFROM t) s\nWHERE a > 1"},
		{"two statements keep their own comments", keywords.DialectPostgreSQL,
			"SELECT a -- one\nFROM t;\nSELECT b /* two */ FROM u",
			"SELECT a -- one\nFROM t;\nSELECT b /* two */\nFROM u"},
		{"sqlserver procedure body", keywords.DialectSQLServer,
			"CREATE PROCEDURE dbo.p AS BEGIN -- step 1\n SELECT 1; /* step 2 */ SELECT 2; END",
			"CREATE PROCEDURE dbo.p\nAS\nBEGIN -- step 1\n  SELECT 1; /* step 2 */\n  SELECT 2;\nEND"},
		{"oracle procedure body", keywords.DialectOracle,
			"CREATE OR REPLACE PROCEDURE p IS BEGIN -- step 1\n NULL; -- trailing\n NULL; END;",
			"CREATE OR REPLACE PROCEDURE p IS BEGIN -- step 1\n NULL; -- trailing\n NULL; END"},
		{"trailing comment before a bare JOIN", keywords.DialectPostgreSQL,
			"SELECT a FROM t -- one\nJOIN u ON 1=1",
			"SELECT a\nFROM t -- one\nINNER JOIN u ON 1 = 1"},
		{"block comment before a bare JOIN", keywords.DialectPostgreSQL,
			"SELECT a FROM t /* one */ JOIN u ON 1=1",
			"SELECT a\nFROM t /* one */\nINNER JOIN u ON 1 = 1"},
		{"own-line comment before a bare JOIN", keywords.DialectPostgreSQL,
			"SELECT a FROM t\n-- one\nJOIN u ON 1=1",
			"SELECT a\nFROM t\n-- one\nINNER JOIN u ON 1 = 1"},
		{"comments around two bare JOINs", keywords.DialectPostgreSQL,
			"SELECT a FROM t t1 -- one\nJOIN t t2 -- two\nON 1=1",
			"SELECT a\nFROM t t1 -- one\nINNER JOIN t t2 -- two\nON 1 = 1"},
		{"oracle hint inside a PL/SQL block", keywords.DialectOracle,
			"CREATE OR REPLACE PROCEDURE p IS\nBEGIN\n  INSERT /*+ APPEND */ INTO t SELECT 1 FROM dual;\nEND;",
			"CREATE OR REPLACE PROCEDURE p IS\nBEGIN\n  INSERT /*+ APPEND */ INTO t SELECT 1 FROM dual;\nEND"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := gosqlx.FormatWithDialect(tc.input, gosqlx.DefaultFormatOptions(), tc.d)
			if err != nil {
				t.Fatalf("FormatWithDialect(%q): %v", tc.input, err)
			}
			// A final ';' (END; of a PL/SQL block) is not what this test is about.
			if strings.TrimSuffix(out, ";") != strings.TrimSuffix(tc.want, ";") {
				t.Errorf("FormatWithDialect(%q) =\n%q\nwant\n%q", tc.input, out, tc.want)
			}
			if got, want := commentTexts(t, out, tc.d), commentTexts(t, tc.input, tc.d); strings.Join(got, "\x00") != strings.Join(want, "\x00") {
				t.Errorf("comments changed: got %q, want %q", got, want)
			}
			again, err := gosqlx.FormatWithDialect(out, gosqlx.DefaultFormatOptions(), tc.d)
			if err != nil || again != out {
				t.Errorf("not idempotent: second pass = %q, %v; first = %q", again, err, out)
			}
		})
	}
}

// TestCommentFidelityOverCorpus formats every real-world corpus file that
// carries comments in its dialect and requires that the result keeps exactly
// the comments of the input (every comment text, the same number of times)
// and that formatting it again changes nothing. Files the formatter refuses
// are skipped: this checks what is written, not what is accepted.
func TestCommentFidelityOverCorpus(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "realworld", "*", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Skipf("no corpus: %v", err)
	}
	sorted := func(in []string) string {
		out := append([]string(nil), in...)
		sort.Strings(out)
		return strings.Join(out, "\x00")
	}
	checked := 0
	for _, f := range files {
		d := keywords.SQLDialect(filepath.Base(filepath.Dir(f)))
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		in := string(raw)
		comments := commentTexts(t, in, d)
		if len(comments) == 0 {
			continue
		}
		out, err := gosqlx.FormatWithDialect(in, gosqlx.DefaultFormatOptions(), d)
		if err != nil {
			continue
		}
		checked++
		name := filepath.Join(filepath.Base(filepath.Dir(f)), filepath.Base(f))
		if got, want := sorted(commentTexts(t, out, d)), sorted(comments); got != want {
			t.Errorf("%s: comments changed:\n got %q\nwant %q", name, got, want)
			continue
		}
		again, err := gosqlx.FormatWithDialect(out, gosqlx.DefaultFormatOptions(), d)
		if err != nil {
			t.Errorf("%s: formatted output no longer formats: %v", name, err)
			continue
		}
		if again != out {
			t.Errorf("%s: not idempotent:\nfirst:\n%s\nsecond:\n%s", name, out, again)
		}
	}
	if checked == 0 {
		t.Fatal("no corpus file with comments was formatted")
	}
}

// BenchmarkFormatInnerComments measures formatting of statements with comments
// inside them and a procedure body kept as written.
func BenchmarkFormatInnerComments(b *testing.B) {
	const sql = "SELECT a, /* pk */ b -- second\nFROM t -- source\nWHERE c = 1 /* filter */ AND d > 2;\n" +
		"SELECT x FROM (SELECT x -- inner\nFROM u) s;\n" +
		"CREATE PROCEDURE dbo.p AS BEGIN -- step 1\n SELECT 1; /* step 2 */ SELECT 2; END\n"
	opts := gosqlx.DefaultFormatOptions()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := gosqlx.FormatWithDialect(sql, opts, keywords.DialectSQLServer); err != nil {
			b.Fatal(err)
		}
	}
}

// TestVerbatimBodyIndentAfterSameLineStatement pins that a procedural body
// keeps its relative indentation when it starts mid-line after another
// statement.
func TestVerbatimBodyIndentAfterSameLineStatement(t *testing.T) {
	in := "SELECT 1; CREATE PROCEDURE p AS BEGIN\n  SELECT 2; -- c\n  SELECT 3;\nEND"
	out, err := gosqlx.FormatWithDialect(in, gosqlx.DefaultFormatOptions(), keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "\n  SELECT 2; -- c\n  SELECT 3;") {
		t.Errorf("indentation lost:\n%s", out)
	}
}
