// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/fingerprint"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Issue #1049 through gosqlx format: procedural layout, the SQL Server MERGE
// terminator and MySQL executable comments.

var modes1049 = []struct {
	name     string
	opts     CLIFormatterOptions
	readable bool
}{
	{"readable-upper", CLIFormatterOptions{IndentSize: 2, Uppercase: true}, true},
	{"readable-lower", CLIFormatterOptions{IndentSize: 4}, true},
	{"compact-upper", CLIFormatterOptions{Compact: true, Uppercase: true}, false},
}

func comments1049(t *testing.T, sql, dialect string) string {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	tkz.SetDialect(keywords.SQLDialect(dialect))
	if _, err := tkz.TokenizeString(sql); err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	out := make([]string, 0, len(tkz.Comments))
	for _, c := range tkz.Comments {
		out = append(out, strings.TrimRight(c.Text, "\r\n"))
	}
	sort.Strings(out)
	return strings.Join(out, "\x00")
}

// check1049 formats in and checks that the output re-parses to the same
// statements and fingerprint, keeps every comment and formats to itself.
func check1049(t *testing.T, in, dialect string, opts CLIFormatterOptions) string {
	t.Helper()
	opts.Dialect = dialect
	out, err := formatWith(in, opts)
	if err != nil {
		t.Fatalf("format: %v\ninput:\n%s", err, in)
	}
	d := keywords.SQLDialect(dialect)
	want, err := gosqlx.ParseWithDialect(in, d)
	if err != nil {
		t.Fatalf("input does not parse: %v", err)
	}
	got, err := gosqlx.ParseWithDialect(out, d)
	if err != nil {
		t.Fatalf("output does not re-parse: %v\noutput:\n%s", err, out)
	}
	if len(got.Statements) != len(want.Statements) || !strings.EqualFold(got.SQL(), want.SQL()) {
		t.Errorf("output parses differently\ninput:  %s\noutput: %s", want.SQL(), got.SQL())
	}
	fin, _ := fingerprint.FingerprintWithOptions(in, fingerprint.Options{Dialect: d})
	fout, _ := fingerprint.FingerprintWithOptions(out, fingerprint.Options{Dialect: d})
	if fin != fout {
		t.Errorf("fingerprint changed\noutput:\n%s", out)
	}
	if comments1049(t, in, dialect) != comments1049(t, out, dialect) {
		t.Errorf("comments changed\noutput:\n%s", out)
	}
	again, err := formatWith(out, opts)
	if err != nil {
		t.Fatalf("re-format: %v\noutput:\n%s", err, out)
	}
	if again != out {
		t.Errorf("not idempotent\nfirst:\n%s\nsecond:\n%s", out, again)
	}
	return out
}

func TestCLIFormat_Issue1049ProceduralBodyLayout(t *testing.T) {
	// line is the text a readable output must hold; canonical marks the
	// typed T-SQL blocks and procedures, whose indentation is the indent size (2 spaces in
	// line) rather than the source's.
	cases := []struct {
		dialect, sql, line string
		canonical          bool
	}{
		{"sqlserver", "CREATE PROCEDURE dbo.p AS\nBEGIN\n  SET NOCOUNT ON;\n  IF @x > 1\n  BEGIN\n    UPDATE t SET a = 1 WHERE id = 2;\n  END\nEND", "\n    UPDATE t SET a = 1 WHERE id = 2;\n", true},
		{"mysql", "CREATE PROCEDURE p(IN x INT)\nBEGIN\n  DECLARE i INT DEFAULT 0;\n  WHILE i < x DO\n    SET i = i + 1;\n  END WHILE;\nEND", "\n    SET i = i + 1;\n", false},
		{"oracle", "CREATE OR REPLACE PROCEDURE p AS\nBEGIN\n  FOR i IN 1..3 LOOP\n    NULL;\n  END LOOP;\nEND;\n/\nSELECT 1 FROM dual;", "\n    NULL;\n", false},
		{"sqlserver", "BEGIN\nUPDATE t SET a = 1;\nBEGIN TRY SELECT 1; END TRY BEGIN CATCH THROW; END CATCH;\nEND", "\n  BEGIN TRY\n    SELECT 1;\n  END TRY\n", true},
	}
	for _, tc := range cases {
		for _, m := range modes1049 {
			t.Run(tc.dialect+"/"+m.name, func(t *testing.T) {
				out := check1049(t, tc.sql, tc.dialect, m.opts)
				line := tc.line
				if tc.canonical {
					line = strings.ReplaceAll(line, "  ", strings.Repeat(" ", m.opts.IndentSize))
				}
				if m.readable && !strings.Contains(strings.ToUpper(out), strings.ToUpper(line)) {
					t.Errorf("body not laid out one statement per line; want %q in\n%s", line, out)
				}
				if !m.readable && strings.Contains(out, "\n ") {
					t.Errorf("compact output is indented:\n%s", out)
				}
				// A comment inside does not change the layout.
				withComment := strings.Replace(tc.sql, "BEGIN\n", "BEGIN -- c\n", 1)
				outC := check1049(t, withComment, tc.dialect, m.opts)
				if m.readable && strings.Replace(outC, " -- c", "", 1) != out {
					t.Errorf("layout differs with a comment\nwithout:\n%s\nwith:\n%s", out, outC)
				}
			})
		}
	}
}

func TestCLIFormat_Issue1049MergeTerminator(t *testing.T) {
	const merge = "MERGE INTO t AS tgt USING s ON tgt.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a;"
	for _, in := range []string{merge, "SELECT 1;\n" + merge, merge + "\nGO\n" + merge + "\nGO", "-- c\n" + merge + " -- d",
		"IF 1 = 1 " + merge, "WHILE 1 = 0 " + merge, "IF 1 = 1 SELECT 1 ELSE " + merge,
		// No AS before the alias: a CREATE statement's fingerprint keeps it.
		"CREATE PROCEDURE p AS IF 1 = 1 " + strings.Replace(merge, "t AS tgt", "t tgt", 1) + "\nGO"} {
		for _, m := range modes1049 {
			t.Run(m.name, func(t *testing.T) {
				out := check1049(t, in, "sqlserver", m.opts)
				if got, want := strings.Count(out, "a = s.a;"), strings.Count(in, "MERGE"); got != want {
					t.Errorf("%d of %d MERGE statements keep ';'\ninput:\n%s\noutput:\n%s", got, want, in, out)
				}
			})
		}
	}
}

func TestCLIFormat_Issue1049ExecutableCommentVerbatim(t *testing.T) {
	const dump = "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n" +
		"CREATE TABLE `t` (\n  `id` int NOT NULL\n) ENGINE=InnoDB /*!40101 DEFAULT CHARSET=utf8mb4 */;\n" +
		"select   a,b from t;\n" +
		"SELECT /*! SQL_NO_CACHE */   a  FROM t;\n" +
		"select a from t /*!50000 where a > 1 */ order by a;\n" +
		"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50001 VIEW `v` AS select 1 AS `a` */;\n"
	verbatim := []string{
		"CREATE TABLE `t` (\n  `id` int NOT NULL\n) ENGINE=InnoDB /*!40101 DEFAULT CHARSET=utf8mb4 */;",
		"SELECT /*! SQL_NO_CACHE */   a  FROM t;",
		"select a from t /*!50000 where a > 1 */ order by a;",
		"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50001 VIEW `v` AS select 1 AS `a` */;",
	}
	for _, dialect := range []string{"mysql", "mariadb"} {
		for _, m := range modes1049 {
			t.Run(dialect+"/"+m.name, func(t *testing.T) {
				out := check1049(t, dump, dialect, m.opts)
				for _, v := range verbatim {
					if !strings.Contains(out, v) {
						t.Errorf("statement not kept verbatim: %q\noutput:\n%s", v, out)
					}
				}
				if strings.Contains(out, "select   a,b from t") {
					t.Errorf("the plain statement was not formatted:\n%s", out)
				}
			})
		}
	}
	// DELIMITER scripts take the same path per unit.
	const script = "DELIMITER ;;\nCREATE TABLE t2 (a INT) /*!50100 PARTITION BY HASH (a) */;;\nDELIMITER ;\nselect  1;"
	opts := modes1049[0].opts
	opts.Dialect = "mysql"
	out, err := formatWith(script, opts)
	if err != nil {
		t.Fatalf("format DELIMITER script: %v", err)
	}
	if !strings.Contains(out, "CREATE TABLE t2 (a INT) /*!50100 PARTITION BY HASH (a) */") || strings.Contains(out, "select  1") {
		t.Errorf("DELIMITER script:\n%s", out)
	}
	if again, err := formatWith(out, opts); err != nil || again != out {
		t.Errorf("DELIMITER script not idempotent (%v)\nfirst:\n%s\nsecond:\n%s", err, out, again)
	}
}

// TestCLIFormat_Issue1049DelimiterExecutableTerminator: in a DELIMITER script a
// statement that is only an executable comment keeps its terminator; without
// it the server would run it together with the next statement.
func TestCLIFormat_Issue1049DelimiterExecutableTerminator(t *testing.T) {
	const script = "/*!40101 SET NAMES utf8mb4 */;\n-- plain comment\nDELIMITER ;;\n/*!50003 CREATE*/ /*!50003 TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1 */;;\nDELIMITER ;\nselect  1;"
	for _, m := range modes1049 {
		opts := m.opts
		opts.Dialect = "mysql"
		out, err := formatWith(script, opts)
		if err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		for _, want := range []string{
			"/*!40101 SET NAMES utf8mb4 */;\n",
			"/*!50003 CREATE*/ /*!50003 TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1 */;;\n",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: want %q in\n%s", m.name, want, out)
			}
		}
		if strings.Contains(out, "-- plain comment;") {
			t.Errorf("%s: a plain comment got a terminator:\n%s", m.name, out)
		}
	}
}

// TestCLIFormat_Issue1049DelimiterAfterComment: with a delimiter that starts
// with "/", the mysql client would find "//" inside the "*///" that ends an
// executable comment, so a space separates them. Other delimiters stay
// attached.
func TestCLIFormat_Issue1049DelimiterAfterComment(t *testing.T) {
	cases := []struct{ in, want, notWant string }{
		{
			in:      "DELIMITER //\n/*!40101 SET @y = 2 */ //\nSELECT @y //\nDELIMITER ;",
			want:    "/*!40101 SET @y = 2 */ //\n",
			notWant: "*///",
		},
		{
			in:      "DELIMITER //\n/*!50003 CREATE PROCEDURE zp() BEGIN SELECT 1; END */ //\nDELIMITER ;",
			want:    "/*!50003 CREATE PROCEDURE zp() BEGIN SELECT 1; END */ //\n",
			notWant: "*///",
		},
		{
			in:   "DELIMITER $$\n/*!40101 SET @y = 2 */ $$\nDELIMITER ;",
			want: "/*!40101 SET @y = 2 */$$\n",
		},
	}
	for _, m := range modes1049 {
		for _, tc := range cases {
			opts := m.opts
			opts.Dialect = "mysql"
			out, err := formatWith(tc.in, opts)
			if err != nil {
				t.Fatalf("%s: %v", m.name, err)
			}
			if !strings.Contains(out, tc.want) || (tc.notWant != "" && strings.Contains(out, tc.notWant)) {
				t.Errorf("%s: want %q (not %q) in\n%s", m.name, tc.want, tc.notWant, out)
			}
			if again, err := formatWith(out, opts); err != nil || again != out {
				t.Errorf("%s: not idempotent (%v)\nfirst:\n%s\nsecond:\n%s", m.name, err, out, again)
			}
		}
	}
}

// TestCLIFormat_Issue1049DelimiterSlashComments: a copy of the delimiter
// inside an open comment, an executable comment, a string or a quoted
// identifier does not split the statement, so each one is formatted whole
// and written back with one terminator.
func TestCLIFormat_Issue1049DelimiterSlashComments(t *testing.T) {
	cases := []struct{ delim, stmt, want string }{
		{"//", "select 1 /*!50000 + 1 */", "select 1 /*!50000 + 1 */ //\n"},
		{"//", "select 1 /*M!100100 + 1 */", "select 1 /*M!100100 + 1 */ //\n"},
		{"//", "select 1 /* a // b */ + 2", "SELECT 1 /* a // b */ + 2//\n"},
		{"/", "select 'a/b' as x", "SELECT 'a/b' AS x/\n"},
		{"/", "select 1 as `a/b`", "SELECT 1 AS `a/b`/\n"},
		{"/", "select 1 -- a / b\n", "SELECT 1 -- a / b\n/\n"},
	}
	for _, m := range modes1049 {
		if !m.readable {
			continue
		}
		for _, tc := range cases {
			in := "DELIMITER " + tc.delim + "\n" + tc.stmt + " " + tc.delim + "\nDELIMITER ;\n"
			opts := m.opts
			opts.Dialect = "mysql"
			out, err := formatWith(in, opts)
			if err != nil {
				t.Fatalf("%s: %q: %v", m.name, in, err)
			}
			want := tc.want
			if !opts.Uppercase {
				want = strings.NewReplacer("SELECT", "select", " AS ", " as ").Replace(want)
			}
			if !strings.Contains(out, want) || strings.Count(out, "\n"+tc.delim+"\n")+strings.Count(out, tc.delim+"\n") == 0 {
				t.Errorf("%s: want %q in\n%s", m.name, want, out)
			}
			if again, err := formatWith(out, opts); err != nil || again != out {
				t.Errorf("%s: not idempotent (%v)\nfirst:\n%s\nsecond:\n%s", m.name, err, out, again)
			}
		}
	}
}

// TestCLIFormat_Issue1049MergeTerminatorEveryDialect: in every dialect a
// MERGE that ends multi-statement output keeps its ";", so the script runs
// on SQL Server too; a single MERGE keeps the usual rule outside SQL Server.
func TestCLIFormat_Issue1049MergeTerminatorEveryDialect(t *testing.T) {
	const merge = "MERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET a = s.a;"
	for _, d := range []string{"", "generic", "postgresql", "oracle", "snowflake"} {
		for _, in := range []string{"SELECT 1;\n" + merge, "-- c\nSELECT 1;\n" + merge + " -- d", merge + "\n" + merge} {
			for _, m := range modes1049 {
				opts := m.opts
				opts.Dialect = d
				out, err := formatWith(in, opts)
				if err != nil {
					t.Fatalf("%q %s: %v", d, m.name, err)
				}
				if got, want := strings.Count(strings.ToLower(out), "a = s.a;"), strings.Count(in, "MERGE"); got != want {
					t.Errorf("%q %s: %d of %d MERGE statements keep ';'\ninput:\n%s\noutput:\n%s", d, m.name, got, want, in, out)
				}
			}
		}
		opts := modes1049[0].opts
		opts.Dialect = d
		if out, err := formatWith(merge, opts); err != nil || strings.HasSuffix(strings.TrimSpace(out), ";") {
			t.Errorf("%q single MERGE: %q, %v; want no trailing ';'", d, out, err)
		}
	}
}

// TestCLIFormat_Issue1049DelimiterBeforeCommentOpener: the mysql and mariadb
// clients match the delimiter before a comment opener that starts with it
// (DELIMITER / before "/*", DELIMITER - before "-- "), so they cut these
// statements apart and the server rejects the rest. format splits them the
// same way and refuses the input instead of writing a script the client
// cannot run.
func TestCLIFormat_Issue1049DelimiterBeforeCommentOpener(t *testing.T) {
	for _, in := range []string{
		"DELIMITER /\nSELECT 1 /*!50000 + 1 */ /\nDELIMITER ;\n",
		"DELIMITER /\nSELECT 2 /* c / d */ /\nDELIMITER ;\n",
		"DELIMITER -\nSELECT 4 -- note\n-\nDELIMITER ;\n",
	} {
		for _, d := range []string{"mysql", "mariadb"} {
			for _, m := range modes1049 {
				opts := m.opts
				opts.Dialect = d
				if out, err := formatWith(in, opts); err == nil {
					t.Errorf("%s %s: %q formatted, want an error:\n%s", d, m.name, in, out)
				}
			}
		}
	}
}

// TestCLIFormat_Issue1049SyntaxInExecutableComment: a statement whose
// required syntax is inside an executable comment parses only as the server
// runs it; format writes it as in the source and formats the others.
func TestCLIFormat_Issue1049SyntaxInExecutableComment(t *testing.T) {
	const script = "INSERT INTO t /*!VALUES (1)*/;\n" +
		"select   a,b from t;\n" +
		"CREATE /*!50001 ALGORITHM=UNDEFINED */ /*!50001 VIEW v AS SELECT 1 */;\n"
	for _, dialect := range []string{"mysql", "mariadb"} {
		for _, m := range modes1049 {
			t.Run(dialect+"/"+m.name, func(t *testing.T) {
				out := check1049(t, script, dialect, m.opts)
				for _, v := range []string{"INSERT INTO t /*!VALUES (1)*/;", "CREATE /*!50001 ALGORITHM=UNDEFINED */ /*!50001 VIEW v AS SELECT 1 */;"} {
					if !strings.Contains(out, v) {
						t.Errorf("statement not kept verbatim: %q\noutput:\n%s", v, out)
					}
				}
				if strings.Contains(out, "select   a,b from t") || strings.Contains(out, "GOSQLX_EXEC") {
					t.Errorf("not formatted or placeholder left:\n%s", out)
				}
			})
		}
	}
	opts := modes1049[0].opts
	opts.Dialect = "postgresql"
	if out, err := formatWith("INSERT INTO t /*!VALUES (1)*/;", opts); err == nil {
		t.Errorf("postgresql: got %q, want a parse error", out)
	}
}
