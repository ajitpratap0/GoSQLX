// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The dialects read a SUBSTR start of 0, a negative one, and one further from
// the end than the string is long in four ways. The outputs below give the
// source's rows on PostgreSQL 17, MySQL 8.4, MariaDB 11.8, SQLite and
// ClickHouse 26.12, for starts from -8 to 7 and lengths 0, 2 and 5.
func TestTranspileSubstringComputedStart(t *testing.T) {
	for _, tt := range []struct {
		from, to  keywords.SQLDialect
		call, out string
	}{
		{dPostgres, dMySQL, "SUBSTR(s, n)", "SUBSTR(s, CASE WHEN n < 1 THEN 1 ELSE n END)"},
		{dPostgres, dMySQL, "SUBSTR(s, n, 2)",
			"SUBSTR(s, CASE WHEN n < 1 THEN 1 ELSE n END, CASE WHEN n < 1 AND n + 2 < 2 THEN 0 WHEN n < 1 THEN n + 2 - 1 ELSE 2 END)"},
		{dPostgres, dSQLite, "SUBSTR(s, n)", "SUBSTR(s, CASE WHEN n < 0 THEN 1 ELSE n END)"},
		{dMySQL, dClickHouse, "SUBSTR(s, n)", "substringUTF8(s, CASE WHEN n < -CHAR_LENGTH(s) THEN CHAR_LENGTH(s) + 1 ELSE n END)"},
		{dSQLite, dMySQL, "SUBSTR(s, n)", "SUBSTR(s, CASE WHEN n = 0 THEN 1 WHEN n < -CHAR_LENGTH(s) THEN 1 ELSE n END)"},
		{dSQLite, dPostgres, "SUBSTR(s, n)", "SUBSTR(s, CASE WHEN n < 0 THEN LENGTH(s) + n + 1 ELSE n END)"},
		{dOracle, dPostgres, "SUBSTR(s, n, 1)",
			"SUBSTR(s, CASE WHEN n = 0 THEN 1 WHEN n < -LENGTH(s) THEN LENGTH(s) + 1 WHEN n < 0 THEN LENGTH(s) + n + 1 ELSE n END, 1)"},
		{dOracle, dMySQL, "SUBSTR(s, n)", "SUBSTR(s, CASE WHEN n = 0 THEN 1 ELSE n END)"},
		{dMySQL, dMariaDB, "SUBSTR(s, n)", "SUBSTR(s, n)"},
		{dPostgres, dRedshift, "SUBSTR(s, n)", "SUBSTR(s, n)"},
		{dPostgres, dSQLServer, "SUBSTRING(s, n, 2)", "SUBSTRING(s, n, 2)"},
		{dMySQL, dPostgres, "MID(s, 2, 3)", "SUBSTRING(s, 2, 3)"},
		// A string shorter than a fixed negative start.
		{dMySQL, dSQLite, "SUBSTR(s, -3)", "SUBSTR(s, CASE WHEN LENGTH(s) < 3 THEN LENGTH(s) + 1 ELSE -3 END)"},
		{dMySQL, dSQLite, "SUBSTR(s, -1)", "SUBSTR(s, -1)"},
		// Starts that are never below 1, and the caller's own values.
		{dMySQL, dPostgres, "SUBSTR(s, LOCATE('x', s) + 1)", "SUBSTR(s, POSITION('x' IN s) + 1)"},
		{dSQLite, dMySQL, "SUBSTR(s, INSTR(s, 'x') + LENGTH('x'))", ""},
		{dPostgres, dMySQL, "SUBSTR(s, GREATEST(n, 1), 3)", ""},
	} {
		sql := "SELECT " + tt.call + " FROM t"
		if tt.out != "" {
			wantTranspiled(t, sql, tt.from, tt.to, "SELECT "+tt.out+" FROM t")
			continue
		}
		if got, err := Transpile(sql, tt.from, tt.to); err != nil || strings.Contains(got, "< 1") || strings.Contains(got, "= 0") {
			t.Errorf("%s to %s: %s: got %s, %v; want the start kept", tt.from, tt.to, sql, got, err)
		}
	}
	for _, tt := range []struct {
		from, to keywords.SQLDialect
		call     string
	}{
		{dMySQL, dPostgres, "SUBSTR(f(s), n)"},
		{dMySQL, dPostgres, "SUBSTR(s, f(n))"},
		{dMySQL, dSQLServer, "SUBSTRING(s, n, 2)"},
		{dMySQL, dClickHouse, "SUBSTR(s, 0)"},
	} {
		wantRefusal(t, "SELECT "+tt.call+" FROM t", tt.from, tt.to, "with")
	}
}
