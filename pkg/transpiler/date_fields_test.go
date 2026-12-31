// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDateFieldFunctions(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		in, want string
	}{
		{dMySQL, dPostgres, "YEAR(d)", "EXTRACT(YEAR FROM d)"},
		{dMySQL, dPostgres, "HOUR (d)", "EXTRACT(HOUR FROM d)"},
		{dMySQL, dPostgres, "YEAR('2026-01-15')", "EXTRACT(YEAR FROM DATE '2026-01-15')"},
		{dMySQL, dClickHouse, "YEAR('2026-01-15')", "YEAR(toDate('2026-01-15'))"},
		{dMySQL, dMariaDB, "DAYOFWEEK(d)", "DAYOFWEEK(d)"},
		{dMySQL, dPostgres, "DAYOFWEEK(d)", "(EXTRACT(DOW FROM d) + 1)"},
		{dMySQL, dPostgres, "WEEKDAY(d)", "(EXTRACT(ISODOW FROM d) - 1)"},
		{dMySQL, dSnowflake, "DAYOFWEEK(d)", "(MOD(DAYOFWEEKISO(d), 7) + 1)"},
		{dMySQL, dClickHouse, "DAYOFWEEK(d)", "((toDayOfWeek(d) % 7) + 1)"},
		{dMySQL, dPostgres, "WEEK(d, 3)", "EXTRACT(WEEK FROM d)"},
		{dMySQL, dClickHouse, "YEARWEEK(d, 3)", "YEARWEEK(d, 3)"},
		{dMySQL, dPostgres, "WEEKOFYEAR(d)", "EXTRACT(WEEK FROM d)"},
		{dMySQL, dSQLServer, "DAYOFYEAR(d)", "DATEPART(dayofyear, d)"},
		{dMySQL, dSQLite, "QUARTER(d)", "(((CAST(strftime('%m', d) AS INTEGER) + 2) * 11) >> 5)"},
		{dSnowflake, dMySQL, "DAYOFWEEK(d)", "(DAYOFWEEK(d) - 1)"},
		{dSnowflake, dPostgres, "DAYOFWEEKISO(d)", "EXTRACT(ISODOW FROM d)"},
		{dSQLServer, dPostgres, "YEAR(d)", "CAST(EXTRACT(YEAR FROM d) AS INTEGER)"},
		{dSQLServer, dMySQL, "YEAR(d)", "YEAR(d)"},
		{dPostgres, dMySQL, "YEAR(d)", "YEAR(d)"}, // a user function
		{dPostgres, dMySQL, "EXTRACT(DOW FROM d)", "(DAYOFWEEK(d) - 1)"},
		{dPostgres, dMySQL, "EXTRACT(ISODOW FROM d)", "(WEEKDAY(d) + 1)"},
		{dPostgres, dMySQL, "EXTRACT(ISOYEAR FROM d)", "(YEARWEEK(d, 3) DIV 100)"},
		{dPostgres, dSQLServer, "EXTRACT(DOW FROM d)", "((DATEDIFF(day, '17530101', d) + 1) % 7)"},
		{dPostgres, dSQLite, "EXTRACT(ISODOW FROM d)", "((CAST(strftime('%w', d) AS INTEGER) + 6) % 7 + 1)"},
		{dPostgres, dOracle, "EXTRACT(ISODOW FROM d)", "(TRUNC(d) - TRUNC(d, 'IW') + 1)"},
		{dPostgres, dOracle, "EXTRACT(ISOYEAR FROM d)", "TO_NUMBER(TO_CHAR(d, 'IYYY'))"},
		{dPostgres, dBigQuery, "EXTRACT(DOW FROM d)", "(EXTRACT(DAYOFWEEK FROM d) - 1)"},
		{dPostgres, dRedshift, "EXTRACT(ISODOW FROM d)", "(MOD(EXTRACT(DOW FROM d) + 6, 7) + 1)"},
		{dPostgres, dClickHouse, "EXTRACT(ISOYEAR FROM d)", "toISOYear(d)"},
	} {
		wantTranspiled(t, "SELECT "+tc.in+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestDateFieldRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to keywords.SQLDialect
		in, name string
	}{
		{dMySQL, dPostgres, "WEEK(d)", "WEEK()"},
		{dMySQL, dPostgres, "YEARWEEK(d)", "YEARWEEK()"},
		{dMariaDB, dSQLite, "YEARWEEK(d, 3)", "YEARWEEK()"},
		{dMySQL, dPostgres, "EXTRACT(WEEK FROM d)", "EXTRACT(WEEK FROM ...)"},
		{dSnowflake, dPostgres, "WEEKOFYEAR(d)", "WEEKOFYEAR()"},
		{dPostgres, dSQLite, "EXTRACT(ISOYEAR FROM d)", "EXTRACT(ISOYEAR FROM ...)"},
		{dPostgres, dMySQL, "EXTRACT(CENTURY FROM d)", "EXTRACT(CENTURY FROM ...)"},
	} {
		wantRefusal(t, "SELECT "+tc.in+" FROM t", tc.from, tc.to, tc.name)
	}
}
