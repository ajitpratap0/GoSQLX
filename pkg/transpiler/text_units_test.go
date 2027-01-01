// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The outputs were run on MySQL 8.4, PostgreSQL 17, SQLite and ClickHouse over
// a text with letters of two and three bytes.
func TestTextUnits(t *testing.T) {
	for _, tt := range []struct {
		from, to  keywords.SQLDialect
		call, out string
	}{
		{dMySQL, dPostgres, "LENGTH(s), CHAR_LENGTH(s), CHARACTER_LENGTH(s), OCTET_LENGTH(s)", "OCTET_LENGTH(s), CHAR_LENGTH(s), CHARACTER_LENGTH(s), OCTET_LENGTH(s)"},
		{dMariaDB, dBigQuery, "length(s)", "OCTET_LENGTH(s)"},
		{dMySQL, dMariaDB, "LENGTH(s)", "LENGTH(s)"},
		{dMySQL, dSQLite, "LENGTH(s), CHAR_LENGTH(s), OCTET_LENGTH(s)", "LENGTH(CAST(s AS BLOB)), LENGTH(s), LENGTH(CAST(s AS BLOB))"},
		{dMySQL, dOracle, "LENGTH(s), CHAR_LENGTH(s)", "LENGTHB(s), LENGTH(s)"},
		{dMySQL, dClickHouse, "LENGTH(s), CHAR_LENGTH(s), OCTET_LENGTH(s)", "LENGTH(s), CHAR_LENGTH(s), OCTET_LENGTH(s)"},
		{dClickHouse, dSnowflake, "length(s), lengthUTF8(s)", "OCTET_LENGTH(s), LENGTH(s)"},
		{dPostgres, dMySQL, "LENGTH(s), OCTET_LENGTH(s)", "CHAR_LENGTH(s), OCTET_LENGTH(s)"},
		{dPostgres, dRedshift, "LENGTH(s), CHAR_LENGTH(s), OCTET_LENGTH(s)", "LENGTH(s), CHAR_LENGTH(s), OCTET_LENGTH(s)"},
		{dSQLite, dClickHouse, "length(s)", "CHAR_LENGTH(s)"},
		{dOracle, dPostgres, "LENGTH(s), LENGTHB(s)", "LENGTH(s), OCTET_LENGTH(s)"},

		// ClickHouse cuts by bytes without UTF8 in the name.
		{dPostgres, dClickHouse, "SUBSTR(s, 2, 2), SUBSTRING(s FROM 2 FOR 2)", "substringUTF8(s, 2, 2), substringUTF8(s, 2, 2)"},
		{dMySQL, dClickHouse, "LEFT(s, 2), RIGHT(s, 2), REVERSE(s)", "leftUTF8(s, 2), rightUTF8(s, 2), reverseUTF8(s)"},
		{dPostgres, dClickHouse, "LPAD(s, 5, 'é'), RPAD(s, 5, 'é')", "leftPadUTF8(s, 5, 'é'), rightPadUTF8(s, 5, 'é')"},
		{dPostgres, dClickHouse, "POSITION('a' IN s)", "positionUTF8(s, 'a')"},

		// 10 sorts after 2 only as a number.
		{dMySQL, dPostgres, "GROUP_CONCAT(DISTINCT n ORDER BY n)", "ARRAY_TO_STRING(ARRAY_AGG(DISTINCT n ORDER BY n NULLS FIRST) FILTER (WHERE n IS NOT NULL), ',')"},
		{dMySQL, dPostgres, "GROUP_CONCAT(DISTINCT n ORDER BY 1 DESC SEPARATOR ';')", "ARRAY_TO_STRING(ARRAY_AGG(DISTINCT n ORDER BY n DESC) FILTER (WHERE n IS NOT NULL), ';')"},
		{dMySQL, dSQLite, "GROUP_CONCAT(a ORDER BY 1)", "GROUP_CONCAT(a, ',' ORDER BY a)"},
		{dMySQL, dMariaDB, "GROUP_CONCAT(a ORDER BY 1)", "GROUP_CONCAT(a ORDER BY 1 SEPARATOR ',')"},

		// ClickHouse reads a NULL in the list as no match.
		{dPostgres, dClickHouse, "n NOT IN (1, NULL), n IN (1, NULL)", "CASE WHEN n IN (1) THEN 0 ELSE NULL END, CASE WHEN n IN (1) THEN 1 ELSE NULL END"},
		{dSQLite, dClickHouse, "n NOT IN (1, NULL), n IN (1, NULL)", "CASE WHEN n IN (1) THEN 0 ELSE NULL END, CASE WHEN n IN (1) THEN 1 ELSE NULL END"},
		{dPostgres, dClickHouse, "n IN (7, b, NULL), n NOT IN (b + 1, (NULL))", "CASE WHEN n IN (7, b) THEN 1 ELSE NULL END, CASE WHEN n IN (b + 1) THEN 0 ELSE NULL END"},
		{dSQLite, dClickHouse, "n IN (7, b, NULL)", "CASE WHEN n IN (7, b) THEN 1 ELSE NULL END"},
		{dMySQL, dClickHouse, "n IN (7, b, NULL), n IN (NULL)", "CASE WHEN n IN (7, b) THEN 1 ELSE NULL END, NULL"},
		{dPostgres, dClickHouse, "n = ANY(ARRAY[7, -NULL])", "CASE WHEN n IN (7) THEN 1 ELSE NULL END"},
		{dClickHouse, dPostgres, "n NOT IN (7, b, NULL)", "n NOT IN (7, b)"},
		{dClickHouse, dPostgres, "n NOT IN (1, NULL), n IN (NULL, 1, 2)", "n NOT IN (1), n IN (1, 2)"},
		{dClickHouse, dSQLite, "n NOT IN (NULL, 1)", "n NOT IN (1)"},
		{dClickHouse, dMySQL, "(a, b) IN ((1, NULL), (2, 3))", "(a, b) IN ((1, NULL), (2, 3))"},

		{dPostgres, dClickHouse, "-1 >> 8, (1 + 1) << 30, 08 << 10", "bitShiftRight(toInt32(-1), 8), bitShiftLeft(toInt32(1 + 1), 30), bitShiftLeft(toInt32(08), 10)"},
		{dSQLite, dClickHouse, "CAST(1 AS SMALLINT) << 30", "bitShiftLeft(toInt64(CAST(1 AS SMALLINT)), 30)"},
	} {
		wantTranspiled(t, "SELECT "+tt.call+" FROM t", tt.from, tt.to, "SELECT "+tt.out+" FROM t")
	}
	wantTranspiled(t, "DELETE FROM t ORDER BY LENGTH(s) LIMIT 1", dMySQL, dPostgres,
		"DELETE FROM t WHERE (tableoid, ctid) IN (SELECT tableoid, ctid FROM t ORDER BY OCTET_LENGTH(s) NULLS FIRST LIMIT 1)")
	// A column z hides behind the alias Z only where letter case is ignored.
	wantTranspiled(t, "SELECT x AS z FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY x) = 1 AND Z = 2", dClickHouse, dPostgres,
		"SELECT z FROM (SELECT x AS z, ROW_NUMBER() OVER (ORDER BY x) AS qualify_1, Z AS qualify_2 FROM t) qualified WHERE qualify_1 = 1 AND qualify_2 = 2")
	wantTranspiled(t, "SELECT x AS z FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY x) = 1 AND Z = 2", dSnowflake, dPostgres,
		"SELECT z FROM (SELECT x AS z, ROW_NUMBER() OVER (ORDER BY x) AS qualify_1 FROM t) qualified WHERE qualify_1 = 1 AND z = 2")
	for _, tt := range []struct {
		to  keywords.SQLDialect
		sql string
	}{
		{dSQLite, "SELECT B'101'"},
		{dSQLServer, "SELECT B'101'"},
		{dMySQL, "SELECT TO_CHAR(ts, 'SSSS') FROM t"},
		{dClickHouse, "SELECT TO_CHAR(ts, 'HH24 ssss') FROM t"},
	} {
		if got, err := Transpile(tt.sql, dPostgres, tt.to); err == nil {
			t.Errorf("postgresql -> %s %q: got %q, want a refusal", tt.to, tt.sql, got)
		}
	}
	if got, err := Transpile("SELECT 1 FROM t WHERE n NOT IN (1, /* none */ NULL)", dSQLite, dClickHouse); err != nil || !strings.Contains(got, "THEN 0 ELSE NULL END") {
		t.Errorf("sqlite -> clickhouse: got %q, %v, want the NULL handled behind a comment", got, err)
	}
	if got, err := Transpile("SELECT 1 FROM t WHERE n NOT IN (NULL)", dClickHouse, dPostgres); err == nil {
		t.Errorf("clickhouse -> postgresql: got %q, want a refusal", got)
	}
}
