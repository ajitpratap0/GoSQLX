// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

func TestSQLiteCreateAndStarRefusals(t *testing.T) {
	for _, tc := range []struct {
		from           keywords.SQLDialect
		sql, construct string
	}{
		{"postgresql", "CREATE TABLE t (v JSONB DEFAULT '{}'::jsonb)", "unparenthesized DEFAULT expression"},
		{"postgresql", "CREATE TABLE t (v UUID DEFAULT gen_random_uuid())", "unparenthesized DEFAULT expression"},
		{"mariadb", "CREATE TABLE t (v UUID DEFAULT UUID())", "unparenthesized DEFAULT expression"},
		{"postgresql", "CREATE TABLE t (v INTEGER DEFAULT 1 + 2)", "unparenthesized DEFAULT expression"},
		{"mysql", "CREATE TABLE t (id INT, v enum ('a','b'))", "ENUM column"},
		{"mariadb", "CREATE TABLE t (v ENUM('a','b'))", "ENUM column"},
		{"mariadb", "CREATE TABLE t (v INT, n INT AS (v + 1) PERSISTENT)", "PERSISTENT generated column"},
		{"mariadb", "ALTER TABLE t ADD COLUMN n INT AS (v + 1) persistent", "PERSISTENT generated column"},
		{"oracle", "CREATE TABLE t (v VARCHAR2(20 CHAR))", "Oracle character length unit"},
		{"oracle", "CREATE TABLE t (v NVARCHAR2(10 CHAR))", "Oracle character length unit"},
		{"oracle", "CREATE TABLE t (v char(20 byte))", "Oracle character length unit"},
		{"mysql", "ALTER TABLE t ADD COLUMN status ENUM('open','closed')", "ENUM column"},
		{"postgresql", "ALTER TABLE t ADD COLUMN v INTEGER DEFAULT 1 + 2", "unparenthesized DEFAULT expression"},
		{"oracle", "ALTER TABLE t ADD v VARCHAR2(20 CHAR)", "Oracle character length unit"},
		{"postgresql", "SELECT count((m.*)) FROM members m", "qualified star in a function argument"},
		{"postgresql", "SELECT count((((m.*)))) FROM members m", "qualified star in a function argument"},
		{"mysql", "SELECT count(`m`.*) FROM members `m`", "qualified star in a function argument"},
		{"sqlserver", "SELECT count([m].*) FROM members [m]", "qualified star in a function argument"},
		{"postgresql", "SELECT json_agg(m.*) FROM members m", "qualified star in a function argument"},
		{"postgresql", `SELECT count("m".*) FROM members "m"`, "qualified star in a function argument"},
	} {
		out, err := transpiler.Transpile(tc.sql, tc.from, keywords.DialectSQLite)
		var u *transpiler.UnsupportedConstructError
		if out != "" || !errors.As(err, &u) || u.Target != keywords.DialectSQLite || u.Output || u.Construct != tc.construct || u.Hint == "" {
			t.Errorf("%s: got %q, %v, want SQLite refusal for %q with a hint", tc.sql, out, err, tc.construct)
		} else if tc.construct == "PERSISTENT generated column" && !strings.Contains(u.Hint, "rebuild") {
			t.Errorf("%s: hint must account for populated tables, got %q", tc.sql, u.Hint)
		}
	}
}

// Execute only these fixed, local fixtures against the pinned SQLite engine.
func TestSQLiteCreateAndStarControls(t *testing.T) {
	for _, tc := range []struct {
		from keywords.SQLDialect
		sql  string
	}{
		{"postgresql", "CREATE TABLE t (a INT DEFAULT -2, b REAL DEFAULT +1.5, c TEXT DEFAULT 'UUID()', d TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"},
		{"postgresql", "CREATE TABLE t (a TEXT DEFAULT (lower('A')), b INT DEFAULT (1+2), c INT DEFAULT (CAST('1' AS INT)))"},
		{"mysql", "CREATE TABLE t (enum_col TEXT DEFAULT 'ENUM', stamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP())"},
		{"mariadb", "CREATE TABLE t (v INT, n INT AS (v + 1) STORED)"},
		{"mariadb", "CREATE TABLE t (v INT, n INT AS (v + 1) VIRTUAL)"},
		{"oracle", `CREATE TABLE t ("CHAR" VARCHAR2(20), "BYTE" CHAR(2))`},
		{"oracle", "CREATE TABLE t (v NVARCHAR2(10))"},
		{"postgresql", `SELECT count(*), count(m."*") FROM members m`},
		{"postgresql", "SELECT m.* FROM members m"},
		{"postgresql", `SELECT count((m."*")) FROM members m`},
		{"mysql", "SELECT count(m.`*`) FROM members m"},
		{"sqlserver", "SELECT count(m.[*]) FROM members m"},
		{"postgresql", "ALTER TABLE members ADD COLUMN v INTEGER DEFAULT (1 + 2)"},
		{"postgresql", "ALTER TABLE members ADD COLUMN v INTEGER DEFAULT -2"},
		{"postgresql", "ALTER TABLE members ADD COLUMN v TEXT DEFAULT CURRENT_TIMESTAMP"},
		{"oracle", "ALTER TABLE members ADD v VARCHAR2(20)"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			out, err := transpiler.Transpile(tc.sql, tc.from, keywords.DialectSQLite)
			if err != nil || out == "" {
				t.Fatalf("got %q, %v", out, err)
			}
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			db.SetMaxOpenConns(1)
			if _, err = db.Exec(`CREATE TABLE members (id INT, "*" INT)`); err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(out); err != nil {
				t.Fatalf("SQLite rejected %q: %v", out, err)
			}
		})
	}
}

func TestSQLiteCreateAndStarScope(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		sql      string
	}{
		{"mysql", "mariadb", "CREATE TABLE t (v ENUM('a','b'))"},
		{"mariadb", "mariadb", "CREATE TABLE t (v INT, n INT AS (v + 1) PERSISTENT)"},
		{"postgresql", "postgresql", "SELECT json_agg(m.*) FROM members m"},
		{"postgresql", "mysql", "CREATE TABLE t (v INT DEFAULT abs(1))"},
		{"postgresql", "sqlite", "ALTER TABLE t ALTER COLUMN v SET NOT NULL"},
		{"postgresql", "sqlite", "ALTER TABLE t ALTER COLUMN v DROP NOT NULL"},
		{"oracle", "sqlite", "ALTER TABLE t DROP CONSTRAINT ck"},
	} {
		if out, err := transpiler.Transpile(tc.sql, tc.from, tc.to); err != nil || out == "" {
			t.Errorf("%s to %s: got %q, %v", tc.sql, tc.to, out, err)
		}
	}
}
