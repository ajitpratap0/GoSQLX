// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

const (
	cmMySQL     = keywords.DialectMySQL
	cmMariaDB   = keywords.DialectMariaDB
	cmPostgres  = keywords.DialectPostgreSQL
	cmSQLServer = keywords.DialectSQLServer
	cmOracle    = keywords.DialectOracle
	cmBigQuery  = keywords.DialectBigQuery
)

// TestTranspileKeepsComments checks where the comments of the source are in
// the translation and that none of them does anything in the target.
func TestTranspileKeepsComments(t *testing.T) {
	tests := []struct {
		name     string
		from, to keywords.SQLDialect
		in, want string
	}{
		{"leading, inner and trailing", cmMySQL, cmPostgres,
			"-- active users\nSELECT id, -- the key\n name /* shown */ FROM users WHERE active = 1; -- done",
			"-- active users\nSELECT id, -- the key\nname /* shown */ FROM users WHERE active = 1 -- done"},
		{"several statements", cmMySQL, cmPostgres,
			"-- one\nSELECT 1; -- after one\n\n/* two */\nSELECT IFNULL(a, 0) FROM t;",
			"-- one\nSELECT 1; -- after one\n/* two */\nSELECT COALESCE(a, 0) FROM t"},
		{"next to a rewritten part", cmSQLServer, cmPostgres,
			"SELECT TOP 5 a -- col\nFROM t -- tbl\nORDER BY a -- sort",
			"SELECT a -- col\nFROM t -- tbl\nORDER BY a NULLS FIRST LIMIT 5 -- sort"},
		{"parameters are numbered outside comments only", cmMySQL, cmPostgres,
			"SELECT a FROM t WHERE b = ? /* not ? */ AND c = ? -- nor ?",
			"SELECT a FROM t WHERE b = $1 /* not ? */ AND c = $2 -- nor ?"},
		{"parameters to positional", cmPostgres, cmMySQL,
			"SELECT a FROM t WHERE b = $1 /* the $2 one */ AND c = $2",
			"SELECT a FROM t WHERE b = ? /* the $2 one */ AND c = ?"},
		{"comment markers in a string", cmMySQL, cmPostgres, "SELECT '-- no', '/* no */', '# no' FROM t", "SELECT '-- no', '/* no */', '# no' FROM t"},
		{"comment only", cmMySQL, cmPostgres, "-- nothing", ""},

		{"hash", cmMySQL, cmPostgres, "SELECT 1 # one", "SELECT 1 -- one"},
		{"hash without a space", cmMySQL, cmPostgres, "SELECT 1 #one", "SELECT 1 -- one"},
		{"hash that would become a hint", cmMySQL, cmOracle, "SELECT #+ FULL(t)\n a FROM t", "SELECT -- + FULL(t)\na FROM t"},
		{"hash kept", cmMySQL, cmBigQuery, "SELECT 1 # one", "SELECT 1 # one"},
		{"dashes without a space", cmPostgres, cmMySQL, "SELECT 1 --one", "SELECT 1 -- one"},
		{"dashes without a space kept", cmPostgres, cmOracle, "SELECT a FROM t --one", "SELECT a FROM t --one"},
		{"carriage return in a line comment", cmMySQL, cmPostgres, "SELECT 1 -- a\rDROP TABLE t", "SELECT 1 -- a DROP TABLE t"},
		{"carriage return in a line comment, same dialect", cmMySQL, cmMySQL, "SELECT 1 -- a\rDROP TABLE t", "SELECT 1 -- a DROP TABLE t"},
		{"CRLF", cmMySQL, cmPostgres, "SELECT 1 -- a\r\n", "SELECT 1 -- a"},

		{"nested block comment", cmPostgres, cmMySQL, "SELECT 1 /* a /* b */ c */", "SELECT 1 /* a / * b * / c */"},
		{"nested block comment kept", cmPostgres, cmSQLServer, "SELECT 1 /* a /* b */ c */", "SELECT 1 /* a /* b */ c */"},
		{"opener inside a block comment", cmMySQL, cmPostgres, "SELECT 1 /* a /* b */", "SELECT 1 /* a / * b */"},
		{"slash before the end", cmMySQL, cmPostgres, "SELECT 1 /* a/*/", "SELECT 1 /* a/ */"},

		// Hints and executable comments address the source engine.
		{"hint", cmOracle, cmMySQL, "SELECT /*+ FULL(t) */ a FROM t", "SELECT /* + FULL(t) */ a FROM t"},
		{"line hint", cmOracle, cmPostgres, "SELECT --+ FULL(t)\n a FROM t", "SELECT -- + FULL(t)\na FROM t"},
		{"executable comment", cmMySQL, cmMariaDB, "SELECT /*!40001 SQL_NO_CACHE */ a FROM t", "SELECT /* !40001 SQL_NO_CACHE */ a FROM t"},
		{"MariaDB executable comment", cmMariaDB, cmMySQL, "SELECT /*M!100000 1, */ a FROM t", "SELECT /* M!100000 1, */ a FROM t"},
		{"executable comment statement", cmMySQL, cmPostgres, "/*!40101 SET NAMES utf8 */;\nSELECT 1;", "/* !40101 SET NAMES utf8 */\nSELECT 1"},
		{"text of another dialect that would run", cmPostgres, cmMySQL, "SELECT 1 /*! 2 */", "SELECT 1 /* ! 2 */"},

		{"same dialect", cmPostgres, cmPostgres, "SELECT a --one\nFROM t /* two */", "SELECT a --one\nFROM t /* two */"},
		{"same dialect hint", cmOracle, cmOracle, "SELECT /*+ FULL(t) */ a FROM t", "SELECT /*+ FULL(t) */ a FROM t"},
		{"same dialect executable comment", cmMySQL, cmMySQL, "SELECT /*!40001 SQL_NO_CACHE */ a FROM t", "SELECT /*!40001 SQL_NO_CACHE */ a FROM t"},
		{"same dialect executable comment inside a statement", cmMySQL, cmMySQL,
			"CREATE TABLE t (a INT /*!50606 STORAGE DISK */, b INT)", "CREATE TABLE t (a INT /*!50606 STORAGE DISK */, b INT)"},
		{"GO batches", cmSQLServer, cmSQLServer, "SELECT 1 -- x\nGO\n-- y\nSELECT 2\nGO", "SELECT 1 -- x\nGO\n-- y\nSELECT 2\nGO"},
		// One statement needs a rewrite, so the output has a ";" the source
		// did without.
		{"T-SQL without terminators", cmSQLServer, keywords.DialectGeneric,
			"SET NOCOUNT ON -- quiet\nSELECT [a b] /* x */ FROM t WHERE a = N'x'",
			"SET NOCOUNT ON; -- quiet\nSELECT \"a b\" /* x */ FROM t WHERE a = N'x'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := transpiler.Transpile(tt.in, tt.from, tt.to)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

// TestTranspileHintWithoutAPlace checks that a hint of the same dialect that
// cannot be put back is an error, as in gosqlx.Format, and not dropped.
func TestTranspileHintWithoutAPlace(t *testing.T) {
	out, err := transpiler.Transpile("SELECT --+ FULL(t)\n a FROM t", cmOracle, cmOracle)
	if !errors.Is(err, formatter.ErrUnplaceableComment) {
		t.Errorf("got %q, %v; want ErrUnplaceableComment", out, err)
	}
}
