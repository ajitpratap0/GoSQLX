// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import "testing"

func sqliteTruncWant(unit string) string {
	switch unit {
	case "hour":
		return "strftime('%Y-%m-%d %H:00:00', x)"
	case "minute":
		return "strftime('%Y-%m-%d %H:%M:00', x)"
	case "week":
		return "datetime(x, 'weekday 0', '-6 days', 'start of day')"
	case "quarter":
		return "datetime(x, 'start of month', printf('-%d months', (CAST(strftime('%m', x) AS INTEGER) - 1) % 3))"
	default:
		return "datetime(x, 'start of " + unit + "')"
	}
}

func TestClickDates(t *testing.T) {
	for _, tc := range []dateCase{
		{dClickHouse, dPostgres, "today(), yesterday()", "CURRENT_DATE, CURRENT_DATE - INTERVAL '1 DAY'"},
		{dClickHouse, dPostgres, "toYear(x), toMonth(x), toDayOfMonth(x), toHour(x), toMinute(x), toSecond(x)", "EXTRACT(YEAR FROM x), EXTRACT(MONTH FROM x), EXTRACT(DAY FROM x), EXTRACT(HOUR FROM x), EXTRACT(MINUTE FROM x), FLOOR(EXTRACT(SECOND FROM x))"},
		{dClickHouse, dMySQL, "toDate(x), addDays(x, 2), subtractHours(x, 1)", "DATE(x), DATE_ADD(x, INTERVAL 2 DAY), DATE_SUB(x, INTERVAL 1 HOUR)"},
		{dClickHouse, dMariaDB, "toStartOfQuarter(x)", "DATE_ADD(CAST(MAKEDATE(YEAR(x), 1) AS DATETIME), INTERVAL (QUARTER(x) - 1) QUARTER)"},
		{dClickHouse, dRedshift, "toYYYYMM(x)", "(EXTRACT(YEAR FROM x) * 100 + EXTRACT(MONTH FROM x))"},
		{dClickHouse, dSnowflake, "toDate(x), toStartOfWeek(x, 1)", "CAST(x AS DATE), CAST(DATE_TRUNC('week', x) AS DATE)"},
		{dClickHouse, dOracle, "toDate(x), toMonday(x), x - INTERVAL 1 HOUR", "TRUNC(x), TRUNC(x, 'IW'), x - NUMTODSINTERVAL(1, 'HOUR')"},
		{dClickHouse, dSQLServer, "toStartOfQuarter(x)", "DATEFROMPARTS(YEAR(x), (DATEPART(quarter, x) - 1) * 3 + 1, 1)"},
		{dClickHouse, dSQLServer, "toStartOfHour(x)", "DATEADD(hour, DATEDIFF(hour, CAST(x AS DATE), x), CAST(CAST(x AS DATE) AS DATETIME2))"},
		{dClickHouse, dSQLServer, "toStartOfMinute(x)", "DATEADD(minute, DATEDIFF(minute, CAST(x AS DATE), x), CAST(CAST(x AS DATE) AS DATETIME2))"},
		{dClickHouse, dSQLite, "toStartOfWeek(x)", "datetime(x, 'weekday 6', '-6 days', 'start of day')"},
		{dClickHouse, dSQLite, "toDate(x), toDayOfMonth(x)", "date(x), CAST(strftime('%d', x) AS INTEGER)"},
		{dClickHouse, dSQLite, "addHours(x, n), x + INTERVAL 2 DAY", "datetime(x, (n) || ' hours'), datetime(x, '+2 days')"},
		{dClickHouse, dBigQuery, "toStartOfWeek(x, 1)", "DATETIME_TRUNC(DATETIME(x), ISOWEEK)"},
		{dClickHouse, dPostgres, "\"toDate\"(x)", "\"toDate\"(x)"},
		{dPostgres, dMySQL, "today(), toDate(x), addDays(x, 1)", "today(), toDate(x), addDays(x, 1)"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
	for _, test := range []struct{ name, unit string }{{"toMonday", "week"}, {"toStartOfYear", "year"}, {"toStartOfMonth", "month"}, {"toStartOfQuarter", "quarter"}, {"toStartOfDay", "day"}, {"toStartOfHour", "hour"}, {"toStartOfMinute", "minute"}} {
		wantTranspiled(t, "SELECT "+test.name+"(x) FROM t", dClickHouse, dSQLite, "SELECT "+sqliteTruncWant(test.unit)+" FROM t")
	}
	for _, tc := range []struct{ sql, name string }{{"toStartOfWeek(x)", "TOSTARTOFWEEK"}, {"toStartOfWeek(x, 2)", "TOSTARTOFWEEK"}, {"toYear(x, 'UTC')", "TOYEAR"}, {"toDate(123)", "TODATE"}, {"toDate(-1)", "TODATE"}, {"toDate(toUInt32(x))", "TODATE"}, {"toYYYYMM(rand())", "TOYYYYMM"}, {"addDays(x,1.5)", "addDays"}} {
		wantRefusal(t, "SELECT "+tc.sql+" FROM t", dClickHouse, dPostgres, tc.name)
	}
	wantRefusal(t, "SELECT toStartOfQuarter(rand())", dClickHouse, dSQLite, "TOSTARTOFQUARTER")
}
