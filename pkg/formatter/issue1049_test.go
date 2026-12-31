// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Issue #1049: procedural layout, the SQL Server MERGE terminator and MySQL
// executable comments.

// formatPath is one public text-formatting entry point.
type formatPath struct {
	name     string
	readable bool // lays statements out over several lines
	format   func(sql, dialect string) (string, error)
}

func formatPaths1049() []formatPath {
	return []formatPath{
		{"gosqlx.FormatWithDialect", true, func(sql, d string) (string, error) {
			return gosqlx.FormatWithDialect(sql, gosqlx.DefaultFormatOptions(), keywords.SQLDialect(d))
		}},
		{"gosqlx.FormatWithDialect/upper", true, func(sql, d string) (string, error) {
			return gosqlx.FormatWithDialect(sql, gosqlx.FormatOptions{IndentSize: 4, UppercaseKeywords: true, AddSemicolon: true}, keywords.SQLDialect(d))
		}},
		{"gosqlx.FormatWithDialect/indent0", false, func(sql, d string) (string, error) {
			return gosqlx.FormatWithDialect(sql, gosqlx.FormatOptions{}, keywords.SQLDialect(d))
		}},
		{"formatter.Format", true, func(sql, d string) (string, error) {
			return formatter.New(formatter.Options{Dialect: d, Uppercase: true}).Format(sql)
		}},
		{"formatter.Format/compact", false, func(sql, d string) (string, error) {
			return formatter.New(formatter.Options{Dialect: d, Compact: true}).Format(sql)
		}},
	}
}

// commentTexts1049 returns the comments of sql, executable comments included,
// sorted.
func commentTexts1049(t *testing.T, sql, dialect string) []string {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if dialect != "" {
		tkz.SetDialect(keywords.SQLDialect(dialect))
	}
	if _, err := tkz.TokenizeString(sql); err != nil {
		t.Fatalf("tokenize %q: %v", sql, err)
	}
	out := make([]string, 0, len(tkz.Comments))
	for _, c := range tkz.Comments {
		out = append(out, strings.TrimRight(c.Text, "\r\n"))
	}
	sort.Strings(out)
	return out
}

// checkInvariants1049 checks that out, the formatting of in, re-parses in the
// same dialect to the same statements, has the same fingerprint, keeps every
// comment, and formats to itself.
func checkInvariants1049(t *testing.T, p formatPath, dialect, in, out string) {
	t.Helper()
	d := keywords.SQLDialect(dialect)
	want, err := gosqlx.ParseWithDialect(in, d)
	if err != nil {
		t.Fatalf("input does not parse: %v", err)
	}
	got, err := gosqlx.ParseWithDialect(out, d)
	if err != nil {
		t.Fatalf("%s: output does not re-parse: %v\noutput:\n%s", p.name, err, out)
	}
	if len(got.Statements) != len(want.Statements) {
		t.Errorf("%s: %d statements, input has %d\noutput:\n%s", p.name, len(got.Statements), len(want.Statements), out)
	}
	if !strings.EqualFold(got.SQL(), want.SQL()) {
		t.Errorf("%s: output parses differently\ninput:  %s\noutput: %s", p.name, want.SQL(), got.SQL())
	}
	fin, err1 := fingerprint.FingerprintWithOptions(in, fingerprint.Options{Dialect: d})
	fout, err2 := fingerprint.FingerprintWithOptions(out, fingerprint.Options{Dialect: d})
	if err1 != nil || err2 != nil || fin != fout {
		t.Errorf("%s: fingerprint changed (%v, %v): %s -> %s\noutput:\n%s", p.name, err1, err2, fin, fout, out)
	}
	if a, b := commentTexts1049(t, in, dialect), commentTexts1049(t, out, dialect); strings.Join(a, "\x00") != strings.Join(b, "\x00") {
		t.Errorf("%s: comments changed\ninput:  %q\noutput: %q", p.name, a, b)
	}
	again, err := p.format(out, dialect)
	if err != nil {
		t.Fatalf("%s: re-formatting the output failed: %v\noutput:\n%s", p.name, err, out)
	}
	if again != out {
		t.Errorf("%s: not idempotent\nfirst:\n%s\nsecond:\n%s", p.name, out, again)
	}
}

const tsqlProc1049 = `CREATE PROCEDURE dbo.p AS
BEGIN
  SET NOCOUNT ON;
  IF @x > 1
  BEGIN
    UPDATE t SET a = 1 WHERE id = 2;
  END
  ELSE
    DELETE FROM t WHERE id = 3;
  BEGIN TRY
    INSERT INTO t (a) VALUES (1);
  END TRY
  BEGIN CATCH
    SELECT ERROR_MESSAGE();
  END CATCH
END`

const mysqlProc1049 = `CREATE PROCEDURE p(IN x INT)
BEGIN
  DECLARE i INT DEFAULT 0;
  WHILE i < x DO
    SET i = i + 1;
  END WHILE;
  IF i > 3 THEN
    SELECT i;
  END IF;
END`

const oracleProc1049 = `CREATE OR REPLACE PROCEDURE p AS
  v NUMBER := 0;
BEGIN
  FOR i IN 1..3 LOOP
    v := v + i;
  END LOOP;
END;
/
BEGIN
  p;
END;
/`

// procedureBody returns the lines of the formatted procedure from the line
// that starts with BEGIN, which the formatter must keep as written.
func bodyLines(s string) []string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "BEGIN") {
			return lines[i:]
		}
	}
	return nil
}

// TestIssue1049_ProceduralBodyLayout: a procedure body is laid out over its
// source lines, with or without comments in it, whether the parser keeps it as
// written or types it (T-SQL).
func TestIssue1049_ProceduralBodyLayout(t *testing.T) {
	cases := []struct{ name, dialect, sql, comment, anchor string }{
		{"tsql", "sqlserver", tsqlProc1049, " -- step", "SET NOCOUNT ON;"},
		{"mysql", "mysql", mysqlProc1049, " -- loop", "DECLARE i INT DEFAULT 0;"},
		{"oracle", "oracle", oracleProc1049, " -- add", "v := v + i;"},
	}
	for _, tc := range cases {
		for _, p := range formatPaths1049() {
			t.Run(tc.name+"/"+p.name, func(t *testing.T) {
				out, err := p.format(tc.sql, tc.dialect)
				if err != nil {
					t.Fatalf("format: %v", err)
				}
				checkInvariants1049(t, p, tc.dialect, tc.sql, out)
				withComment := strings.Replace(tc.sql, tc.anchor, tc.anchor+tc.comment, 1)
				outC, err := p.format(withComment, tc.dialect)
				if err != nil {
					t.Fatalf("format with comment: %v", err)
				}
				checkInvariants1049(t, p, tc.dialect, withComment, outC)
				if !p.readable {
					// One line per statement: nothing is indented.
					if strings.Contains(out, "\n ") {
						t.Errorf("compact output is not one line per statement:\n%s", out)
					}
					return
				}
				// The layout does not depend on whether there is a comment.
				if got := strings.Replace(outC, tc.comment, "", 1); got != out {
					t.Errorf("layout differs with a comment\nwithout:\n%s\nwith:\n%s", out, outC)
				}
				want := bodyLines(tc.sql)
				got := bodyLines(out)
				if len(got) < len(want)-2 { // the oracle source ends in "/" lines
					t.Fatalf("body is not laid out over its lines:\n%s", out)
				}
				for i := range want {
					if want[i] == "/" || strings.HasPrefix(want[i], "END") {
						break
					}
					indent := len(want[i]) - len(strings.TrimLeft(want[i], " "))
					if tc.name == "tsql" && strings.HasSuffix(p.name, "/upper") {
						indent *= 2 // a typed body follows IndentSize: 4
					}
					if !strings.EqualFold(strings.TrimSpace(got[i]), strings.TrimSpace(want[i])) ||
						len(got[i])-len(strings.TrimLeft(got[i], " ")) != indent {
						t.Fatalf("body line %d = %q, want %q\noutput:\n%s", i, got[i], want[i], out)
					}
				}
			})
		}
	}
}

// TestIssue1049_TypedTSQLBlockLayout: T-SQL BEGIN...END and TRY...CATCH
// batches, which the parser models as typed blocks, print one statement per
// line, indented, in readable output.
func TestIssue1049_TypedTSQLBlockLayout(t *testing.T) {
	// Every statement is terminated, as the renderer writes them, so that
	// the fingerprints compare equal.
	const in = "BEGIN UPDATE t SET a = 1; BEGIN SELECT 2; END; END;\nBEGIN TRY SELECT 1/0; END TRY BEGIN CATCH PRINT 'x'; THROW; END CATCH"
	const want = "BEGIN\n  UPDATE t SET a = 1;\n  BEGIN\n    SELECT 2;\n  END;\nEND;\n" +
		"BEGIN TRY\n  SELECT 1 / 0;\nEND TRY\nBEGIN CATCH\n  PRINT 'x';\n  THROW;\nEND CATCH"
	got, err := gosqlx.FormatWithDialect(in, gosqlx.DefaultFormatOptions(), keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	tree, err := gosqlx.ParseWithDialect(in, keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tree.Statements[0].(*ast.BlockStatement); !ok {
		t.Fatalf("statement 1 is %T, want *ast.BlockStatement", tree.Statements[0])
	}
	readable := ast.ReadableStyle()
	readable.Dialect = "sqlserver"
	readable.IndentWidth = 4
	out, err := formatter.FormatASTChecked(tree, readable)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "BEGIN\n    UPDATE t SET a = 1;\n    BEGIN\n        SELECT 2;\n    END;\nEND;\nBEGIN TRY\n") {
		t.Errorf("FormatASTChecked readable:\n%s", out)
	}
	compact := ast.CompactStyle()
	compact.Dialect = "sqlserver"
	if out, _ := formatter.FormatASTChecked(tree, compact); strings.Count(out, "\n") != 1 {
		t.Errorf("compact output is not one line per statement:\n%s", out)
	}
	for _, p := range formatPaths1049() {
		t.Run(p.name, func(t *testing.T) {
			out, err := p.format(in, "sqlserver")
			if err != nil {
				t.Fatalf("format: %v", err)
			}
			checkInvariants1049(t, p, "sqlserver", in, out)
			withComment := strings.Replace(in, "SELECT 2;", "SELECT 2; /* c */", 1)
			outC, err := p.format(withComment, "sqlserver")
			if err != nil {
				t.Fatalf("format with comment: %v", err)
			}
			checkInvariants1049(t, p, "sqlserver", withComment, outC)
		})
	}
}

// TestIssue1049_TSQLBlockCommentBeforeTerminator: a block comment between
// the last token of a statement in a typed T-SQL block and its ";" stands
// apart from the token before it.
func TestIssue1049_TSQLBlockCommentBeforeTerminator(t *testing.T) {
	cases := map[string]string{
		"BEGIN SELECT 1 /* c */ ; END":          "BEGIN\n  SELECT 1 /* c */ ;\nEND",
		"BEGIN SELECT 1 /* c */; SELECT 2; END": "BEGIN\n  SELECT 1 /* c */ ;\n  SELECT 2;\nEND",
		"BEGIN SELECT f(/* c */ a) FROM t; END": "BEGIN\n  SELECT f(/* c */ a) FROM t;\nEND",
	}
	for in, want := range cases {
		got, err := gosqlx.FormatWithDialect(in, gosqlx.DefaultFormatOptions(), keywords.DialectSQLServer)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got != want {
			t.Errorf("%q:\ngot:\n%s\nwant:\n%s", in, got, want)
		}
	}
}
