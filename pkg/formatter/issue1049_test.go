// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"errors"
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

// TestIssue1049_ProceduralBodyLayout: a procedure body the parser keeps as
// written is laid out over its source lines, with or without comments in it.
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
					if !strings.EqualFold(strings.TrimSpace(got[i]), strings.TrimSpace(want[i])) ||
						len(got[i])-len(strings.TrimLeft(got[i], " ")) != len(want[i])-len(strings.TrimLeft(want[i], " ")) {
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
		// Statements kept as written that end with a MERGE.
		"IF 1 = 1 " + merge,
		"WHILE 1 = 0 " + merge,
		"IF 1 = 1 SELECT 1 ELSE " + merge,
		"CREATE PROCEDURE p AS IF 1 = 1 " + merge + "\nGO",
		"CREATE PROCEDURE p AS\nIF 1 = 1\n  " + merge + "\nGO\nSELECT 1",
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

// TestIssue1049_ExecutableCommentOtherDialects: only MySQL and MariaDB run
// executable comments. In every other dialect "/*! ... */" is an ordinary
// comment: the statement is not written back as in the source, and a comment
// between clauses is refused as before.
func TestIssue1049_ExecutableCommentOtherDialects(t *testing.T) {
	const in = "select  a /*!50001 x */ from t where b=1"
	for _, d := range []keywords.SQLDialect{"", keywords.DialectGeneric, keywords.DialectPostgreSQL, keywords.DialectSQLServer, keywords.DialectSQLite} {
		out, err := gosqlx.FormatWithDialect(in, gosqlx.DefaultFormatOptions(), d)
		if err == nil || !errors.Is(err, formatter.ErrUnplaceableComment) {
			t.Errorf("%q: got %q, %v; want ErrUnplaceableComment", d, out, err)
		}
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		out, err := gosqlx.FormatWithDialect(in, gosqlx.DefaultFormatOptions(), d)
		if err != nil || !strings.Contains(out, in) {
			t.Errorf("%q: got %q, %v; want the statement as written", d, out, err)
		}
	}
	// A comment at a placeable spot is formatted around in other dialects.
	out, err := gosqlx.FormatWithDialect("/*!50001 x */ select  a from t", gosqlx.DefaultFormatOptions(), keywords.DialectPostgreSQL)
	if err != nil || strings.Contains(out, "select  a") || !strings.Contains(out, "/*!50001 x */") {
		t.Errorf("postgresql leading comment: got %q, %v", out, err)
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

// TestIssue1049_ExecutableCommentStatementVerbatim: a statement holding a
// MySQL/MariaDB executable comment is written exactly as in the source; the
// statements around it are still formatted.
func TestIssue1049_ExecutableCommentStatementVerbatim(t *testing.T) {
	cases := []struct {
		name, dialect string
		verbatim      []string // statement texts that must appear unchanged
		formatted     string   // a statement of the input that must be reformatted
		sql           string
	}{
		{
			name:    "mysqldump",
			dialect: "mysql",
			verbatim: []string{
				"/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */",
				"CREATE TABLE `t` (\n  `id` int NOT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB /*!40101 DEFAULT CHARSET=utf8mb4 */",
				"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n/*!50001 VIEW `v` AS select 1 AS `a` */",
			},
			formatted: "select   a,b from t",
			sql: "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n" +
				"CREATE TABLE `t` (\n  `id` int NOT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB /*!40101 DEFAULT CHARSET=utf8mb4 */;\n" +
				"select   a,b from t;\n" +
				"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n/*!50001 VIEW `v` AS select 1 AS `a` */;\n",
		},
		{
			name:      "after keyword",
			dialect:   "mysql",
			verbatim:  []string{"SELECT /*! SQL_NO_CACHE */   a  FROM t"},
			formatted: "select  b from u",
			sql:       "select  b from u;\nSELECT /*! SQL_NO_CACHE */   a  FROM t;\n",
		},
		{
			name:      "between clauses",
			dialect:   "mysql",
			verbatim:  []string{"select a from t /*!50000 where a > 1 */ order by a"},
			formatted: "select  b from u",
			sql:       "select a from t /*!50000 where a > 1 */ order by a;\nselect  b from u",
		},
		{
			name:      "mariadb",
			dialect:   "mariadb",
			verbatim:  []string{"CREATE TABLE t2 (a INT) /*M!100100 PAGE_CHECKSUM=1 */", "select /*M!100000 STRAIGHT_JOIN */  a from t"},
			formatted: "select  b from u",
			sql:       "CREATE TABLE t2 (a INT) /*M!100100 PAGE_CHECKSUM=1 */;\nselect  b from u;\nselect /*M!100000 STRAIGHT_JOIN */  a from t;",
		},
		// A comment between the statement's last token (or executable
		// comment) and its ';' is written with it, where it is.
		{
			name:      "block comment before terminator",
			dialect:   "mysql",
			verbatim:  []string{"SELECT /*!50000 a */ b FROM t /* mid */"},
			formatted: "select  b from u",
			sql:       "-- lead\nSELECT /*!50000 a */ b FROM t /* mid */ ;\nselect  b from u;",
		},
		{
			name:      "line comment before terminator",
			dialect:   "mysql",
			verbatim:  []string{"CREATE TABLE t (a int) /*!40101 DEFAULT CHARSET=utf8 */ -- note\n"},
			formatted: "select  b from u",
			sql:       "CREATE TABLE t (a int) /*!40101 DEFAULT CHARSET=utf8 */ -- note\n;\nselect  b from u;",
		},
		{
			name:      "comment after executable tail",
			dialect:   "mysql",
			verbatim:  []string{"INSERT INTO t VALUES (1) /*!50000 ON DUPLICATE KEY UPDATE a=1 */ /* c */"},
			formatted: "select  b from u",
			sql:       "INSERT INTO t VALUES (1) /*!50000 ON DUPLICATE KEY UPDATE a=1 */ /* c */;\nselect  b from u;",
		},
		{
			name:      "mariadb line comment before terminator",
			dialect:   "mariadb",
			verbatim:  []string{"SELECT /*M!100100 a */ b FROM t\n-- next\n"},
			formatted: "select  b from u",
			sql:       "SELECT /*M!100100 a */ b FROM t\n-- next\n; select  b from u",
		},
	}
	for _, tc := range cases {
		for _, p := range formatPaths1049() {
			t.Run(tc.name+"/"+p.name, func(t *testing.T) {
				out, err := p.format(tc.sql, tc.dialect)
				if err != nil {
					t.Fatalf("format: %v", err)
				}
				for _, v := range tc.verbatim {
					if !strings.Contains(out, v) {
						t.Errorf("statement not kept verbatim: %q\noutput:\n%s", v, out)
					}
				}
				if strings.Contains(out, tc.formatted) {
					t.Errorf("statement %q was not formatted\noutput:\n%s", tc.formatted, out)
				}
				checkInvariants1049(t, p, tc.dialect, tc.sql, out)
			})
		}
	}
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
