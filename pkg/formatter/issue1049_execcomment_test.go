// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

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

// TestIssue1049_SyntaxInExecutableComment: a statement whose required syntax
// is inside an executable comment parses only as the server runs it, with the
// comment's content as SQL. It is written exactly as in the source like any
// statement with an executable comment, and the statements around it are
// still formatted.
func TestIssue1049_SyntaxInExecutableComment(t *testing.T) {
	cases := []struct {
		name, dialect string
		verbatim      []string
		sql           string
	}{
		{"values", "mysql", []string{"INSERT INTO t /*!VALUES (1)*/"},
			"INSERT INTO t /*!VALUES (1)*/;\nselect  b from u;\n"},
		{"view", "mysql", []string{"CREATE /*!50001 VIEW v AS SELECT 1 */"},
			"select  b from u;\nCREATE /*!50001 VIEW v AS SELECT 1 */;\nselect  b from u;"},
		{"where and keep-mode statement", "mysql", []string{"SELECT a FROM t /*!WHERE a > 1*/ ORDER BY a", "INSERT INTO t /*!VALUES (1)*/ -- c\n"},
			"SELECT a FROM t /*!WHERE a > 1*/ ORDER BY a;\nINSERT INTO t /*!VALUES (1)*/ -- c\n;\nselect  b from u"},
		{"mariadb", "mariadb", []string{"INSERT INTO t /*M!100100 VALUES (1)*/"},
			"select  b from u; INSERT INTO t /*M!100100 VALUES (1)*/;"},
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
				if strings.Contains(out, "select  b from u") || strings.Contains(out, "GOSQLX_EXEC") {
					t.Errorf("not formatted or placeholder left:\n%s", out)
				}
				if _, err := gosqlx.ParseWithDialect(out, keywords.SQLDialect(tc.dialect)); err != nil {
					t.Errorf("output does not parse: %v\n%s", err, out)
				}
				if again, err := p.format(out, tc.dialect); err != nil || again != out {
					t.Errorf("not idempotent (%v):\n%s\n---\n%s", err, out, again)
				}
			})
		}
	}
	// Statements that do not parse even with the executable comments run as
	// SQL, and other dialects, are refused as before.
	for _, tc := range []struct{ sql, dialect string }{
		{"INSERT INTO t /*!VALUES (1*/;", "mysql"},
		{"INSERT INTO t /*!VALUES (1)*/;", "postgresql"},
		{"INSERT INTO t /*M!100100 VALUES (1)*/;", "mysql"},
	} {
		for _, p := range formatPaths1049() {
			if out, err := p.format(tc.sql, tc.dialect); err == nil {
				t.Errorf("%s %s %q: got %q, want an error", p.name, tc.dialect, tc.sql, out)
			}
		}
	}
}
