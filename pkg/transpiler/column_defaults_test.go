// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestColumnDefaultParentheses(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{dSQLServer, dPostgres, "CREATE TABLE t (a DATETIME2 DEFAULT SYSUTCDATETIME())", "CREATE TABLE t (a TIMESTAMP DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'))"},
		{dSQLServer, dPostgres, "CREATE TABLE t (a DATETIME DEFAULT DATEADD(day, 1, GETUTCDATE()))", "CREATE TABLE t (a TIMESTAMP DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC' + INTERVAL '1 DAY'))"},
		{dSQLServer, dPostgres, "ALTER TABLE t ADD a DATETIME2 DEFAULT GETUTCDATE()", "ALTER TABLE t ADD a TIMESTAMP DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')"},
		{dSQLServer, dPostgres, "CREATE TABLE t (a DATETIME2 DEFAULT (GETUTCDATE()))", "CREATE TABLE t (a TIMESTAMP DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'))"},
		{dOracle, dPostgres, "CREATE TABLE t (a NUMBER(3) DEFAULT 1 + 1)", "CREATE TABLE t (a NUMERIC(3) DEFAULT 1 + 1)"},
		{dSQLServer, dMySQL, "CREATE TABLE t (a DATETIME2 DEFAULT SYSUTCDATETIME())", "CREATE TABLE t (a DATETIME(6) DEFAULT (UTC_TIMESTAMP(3)))"},
		{dPostgres, dMySQL, "CREATE TABLE t (a VARCHAR(9) DEFAULT lower('X'), b INT DEFAULT -1, c DATE DEFAULT CURRENT_DATE)", "CREATE TABLE t (a VARCHAR(9) DEFAULT (lower('X')), b INT DEFAULT -1, c DATE DEFAULT (CURRENT_DATE))"},
		{dPostgres, dMySQL, "CREATE TABLE t (a TIMESTAMP DEFAULT now(), b INT DEFAULT NULL)", "CREATE TABLE t (a DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6), b INT DEFAULT NULL)"},
		{dPostgres, dMySQL, "ALTER TABLE t ALTER COLUMN a SET DEFAULT lower('X')", "ALTER TABLE t ALTER COLUMN a SET DEFAULT (lower('X'))"},
		{dSQLite, dMySQL, "CREATE TABLE t (a TEXT DEFAULT 'x', b INT DEFAULT 1)", "CREATE TABLE t (a TEXT DEFAULT ('x'), b INT DEFAULT 1)"},
		{dPostgres, dSQLite, "CREATE TABLE t (a INT DEFAULT NOT false)", "CREATE TABLE t (a INT DEFAULT (NOT false))"},
		{dMariaDB, dMariaDB, "CREATE TABLE t (a INT DEFAULT LENGTH('X'))", "CREATE TABLE t (a INT DEFAULT LENGTH('X'))"},
	} {
		got, err := Transpile(tc.sql, tc.from, tc.to)
		if err != nil || got != tc.want {
			t.Errorf("%s -> %s: %s\n got %q, %v\nwant %q", tc.from, tc.to, tc.sql, got, err, tc.want)
		}
	}
}
