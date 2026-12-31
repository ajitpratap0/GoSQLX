// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// A length below 0 is an empty string in MySQL, the characters before the
// start in SQLite, what is left without the last characters in ClickHouse and
// an error in PostgreSQL. The outputs give the source's rows on PostgreSQL 17,
// MySQL 8.4, MariaDB 11.8, SQLite 3.55 and ClickHouse 26.12, for strings of 0,
// 2 and 6 characters, starts 1, 2, 4 and 9 and lengths from -7 to 8.
func TestTranspileSubstringLengthBelowZero(t *testing.T) {
	for _, tt := range []struct {
		from, to  keywords.SQLDialect
		call, out string
	}{
		{dMySQL, dPostgres, "SUBSTR(s, 2, n)", "SUBSTR(s, 2, CASE WHEN n < 0 THEN 0 ELSE n END)"},
		{dMySQL, dSQLite, "SUBSTR(s, 2, n - 1)", "SUBSTR(s, 2, CASE WHEN (n - 1) < 0 THEN 0 ELSE n - 1 END)"},
		{dMySQL, dSQLite, "SUBSTR(s, 1, n)", "SUBSTR(s, 1, n)"},
		{dMySQL, dSnowflake, "SUBSTR(s, 2, n)", "SUBSTR(s, 2, n)"},
		{dOracle, dBigQuery, "SUBSTR(s, 2, n)", "SUBSTR(s, 2, CASE WHEN n < 0 THEN 0 ELSE n END)"},
		{dMySQL, dPostgres, "SUBSTR(s, 2, -3)", "SUBSTR(s, 2, 0)"},
		{dMySQL, dPostgres, "SUBSTR(s, 2, ?)", "SUBSTR(s, 2, $1)"},
		{dMySQL, dPostgres, "SUBSTR(s, 2, LENGTH(s))", "SUBSTR(s, 2, OCTET_LENGTH(s))"},
		{dSQLite, dMySQL, "SUBSTR(s, 1, n)", "SUBSTR(s, 1, n)"},
		{dSQLite, dPostgres, "SUBSTR(s, 1, n)", "SUBSTR(s, 1, CASE WHEN n < 0 THEN 0 ELSE n END)"},
		{dSQLite, dMySQL, "SUBSTR(s, 3, n)",
			"SUBSTR(s, CASE WHEN n < 0 AND 3 + n > 1 THEN 3 + n WHEN n < 0 THEN 1 ELSE 3 END, CASE WHEN n < 0 AND 3 + n > 1 THEN -n WHEN n < 0 THEN 3 - 1 ELSE n END)"},
		{dClickHouse, dPostgres, "SUBSTR(s, 2, n)",
			"SUBSTR(s, 2, CASE WHEN n < 0 AND LENGTH(s) + n >= 2 THEN LENGTH(s) + n - 2 + 1 WHEN n < 0 THEN 0 ELSE n END)"},
		{dPostgres, dMySQL, "SUBSTR(s, 2, n)", "SUBSTR(s, 2, n)"},

		{dMySQL, dPostgres, "LEFT(s, n)", "LEFT(s, CASE WHEN n < 0 THEN 0 ELSE n END)"},
		{dMySQL, dPostgres, "RIGHT(s, 3)", "RIGHT(s, 3)"},
		{dPostgres, dMySQL, "LEFT(s, -2)", "LEFT(s, CASE WHEN CHAR_LENGTH(s) > 2 THEN CHAR_LENGTH(s) - 2 ELSE 0 END)"},
		{dPostgres, dClickHouse, "LEFT(s, n)", "leftUTF8(s, n)"},
		{dMySQL, dSQLite, "LEFT(s, n)", "SUBSTR(s, 1, n)"},
		{dMySQL, dSQLite, "RIGHT(s, 3)", "SUBSTR(s, -3)"},
		{dMySQL, dSQLite, "RIGHT(s, n)", "SUBSTR(s, -CASE WHEN n < 0 THEN 0 ELSE n END, CASE WHEN n < 0 THEN 0 ELSE n END)"},
		{dMySQL, dOracle, "LEFT(s, 3)", "SUBSTR(s, 1, 3)"},
		{dMySQL, dOracle, "RIGHT(s, 3)", "SUBSTR(s, -LEAST(3, LENGTH(s)))"},
		{dSQLServer, dOracle, "RIGHT(s, n)", "SUBSTR(s, -LEAST(n, LENGTH(s)), n)"},
		{dMySQL, dSQLite, "RIGHT(s, 0)", "SUBSTR(s, 1, 0)"},
	} {
		wantTranspiled(t, "SELECT "+tt.call+" FROM t", tt.from, tt.to, "SELECT "+tt.out+" FROM t")
	}
	for _, tt := range []struct {
		from, to        keywords.SQLDialect
		call, construct string
	}{
		{dMySQL, dPostgres, "SUBSTR(s, 2, f(n))", "SUBSTR with a length that may be below 0"},
		{dSQLite, dPostgres, "SUBSTR(s, p, n)", "SUBSTR with a length that may be below 0"},
		{dClickHouse, dMySQL, "SUBSTR(f(s), 2, n)", "SUBSTR with a length that may be below 0"},
		{dPostgres, dMySQL, "LEFT(f(s), n)", "LEFT with a length that may be below 0"},
		{dPostgres, dSQLServer, "RIGHT(s, n)", "RIGHT with a length that may be below 0"},
		{dMySQL, dPostgres, "RIGHT(s, f(n))", "RIGHT with a length that may be below 0"},
		{dMySQL, dOracle, "RIGHT(f(s), 2)", "RIGHT()"},
	} {
		wantRefusal(t, "SELECT "+tt.call+" FROM t", tt.from, tt.to, tt.construct)
	}
}
