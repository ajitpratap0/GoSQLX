// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import "testing"

func TestDateFormats(t *testing.T) {
	wantTranspiled(t, "SELECT strftime('%s', x) FROM t", dSQLite, dMySQL, "SELECT TIMESTAMPDIFF(SECOND, '1970-01-01', x) FROM t")
	for _, tc := range []dateCase{
		{dMySQL, dPostgres, `DATE_FORMAT(x, '%Y year (%m) %%')`, `TO_CHAR(x, 'YYYY "year" (MM) %')`},
		{dPostgres, dMySQL, `TO_CHAR(x, '"YYYY" YYYY "MM" MM')`, `DATE_FORMAT(x, 'YYYY %Y MM %m')`},
		{dOracle, dPostgres, "TO_CHAR(x, 'YYYY-MM-DD')", "TO_CHAR(x, 'YYYY-MM-DD')"},
		{dSQLite, dPostgres, "strftime('%G-%V %j', x)", "TO_CHAR(x, 'IYYY-IW DDD')"},
		{dMariaDB, dMySQL, "DATE_FORMAT(x, '%H:%i:%S')", "DATE_FORMAT(x, '%H:%i:%s')"},
		{dPostgres, dSQLServer, "TO_CHAR(x, 'YYYY-MM-DD')", "CONVERT(CHAR(10), x, 23)"},
		{dMySQL, dPostgres, "DATE_FORMAT(DATE_ADD(d, INTERVAL n DAY), '%Y')", "TO_CHAR(d + (n) * INTERVAL '1 DAY', 'YYYY')"},

		{dMySQL, dPostgres, `DATE_FORMAT(x, '%Y-%m-%dT%H:%i:%s')`, `TO_CHAR(x, 'YYYY-MM-DD"T"HH24:MI:SS')`},
		{dMariaDB, dOracle, "DATE_FORMAT(x, '%y/%m/%d %I:%i:%S %p')", "TO_CHAR(x, 'YY/MM/DD HH12:MI:SS AM')"},
		{dMySQL, dPostgres, "DATE_FORMAT(x, '%M %e %W %b %a %j %v %x %f')", "TO_CHAR(x, 'FMMonth FMDD FMDay Mon Dy DDD IW IYYY US')"},
		{dPostgres, dMariaDB, "TO_CHAR(x, 'FMMonth FMDD HH AM')", "DATE_FORMAT(x, '%M %e %h %p')"},
		{dOracle, dMySQL, `TO_CHAR(x, 'YYYY"MM"DD "%"')`, `DATE_FORMAT(x, '%YMM%d %%')`},
		{dSnowflake, dSQLite, `TO_CHAR(x, 'YYYY-MM-DD"T"HH24:MI:SS')`, `strftime('%Y-%m-%dT%H:%M:%S', x)`},
		{dRedshift, dClickHouse, "TO_CHAR(x, 'YY MM DD HH12:MI:SS AM')", "formatDateTime(x, '%y %m %d %h:%i:%S %p')"},
		{dMySQL, dClickHouse, "DATE_FORMAT(x, '%H:%i:%s %%')", "formatDateTime(x, '%H:%i:%S %%')"},
		{dSQLite, dPostgres, "strftime('%Y-%m-%d %H:%M:%S', 'now')", "TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')"},
		{dSQLite, dMySQL, "strftime('%Y%% %H:%M:%S', 'now')", "DATE_FORMAT(UTC_TIMESTAMP(3), '%Y%% %H:%i:%s')"},
		{dSQLite, dOracle, "strftime('%j', x)", "TO_CHAR(x, 'DDD')"},
		{dSQLite, dRedshift, "strftime('%Y', x)", "TO_CHAR(x, 'YYYY')"},
		{dSQLite, dSnowflake, "strftime('%Y', 'now')", "TO_CHAR(SYSDATE(), 'YYYY')"},
		{dSQLite, dClickHouse, "strftime('%M:%S', x)", "formatDateTime(x, '%i:%S')"},
		{dSQLite, dSQLServer, "strftime('%Y-%m-%d', 'now')", "CONVERT(CHAR(10), GETUTCDATE(), 23)"},
		{dMySQL, dSQLServer, "DATE_FORMAT(x, '%Y-%m-%d %H:%i:%S')", "CONVERT(CHAR(19), x, 120)"},
		{dPostgres, dSQLServer, "TO_CHAR(COALESCE(x, y), 'YYYY-MM')", "CONVERT(CHAR(7), COALESCE(x, y), 23)"},
		{dOracle, dPostgres, "TO_CHAR(x, 'FM999,999.00')", "TO_CHAR(x, 'FM999,999.00')"},
		{dPostgres, dMySQL, `"TO_CHAR"(x, 'YYYY')`, "`TO_CHAR`(x, 'YYYY')"},
		{dPostgres, dSQLite, "DATE_FORMAT(x, fmt), strftime(fmt, x)", "DATE_FORMAT(x, fmt), strftime(fmt, x)"},
		{dMySQL, dPostgres, "TO_CHAR(x, fmt), DATE_TRUNC('day', x)", "TO_CHAR(x, fmt), DATE_TRUNC('day', x)"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestDateTruncation(t *testing.T) {
	for _, tc := range []struct{ unit, oracle, mysql string }{
		{"year", "YYYY", "%Y-01-01"}, {"month", "MM", "%Y-%m-01"}, {"day", "DD", "%Y-%m-%d"}, {"hour", "HH24", "%Y-%m-%d %H:00:00"}, {"minute", "MI", "%Y-%m-%d %H:%i:00"}, {"quarter", "Q", ""}, {"week", "IW", ""},
	} {
		sql := "SELECT DATE_TRUNC('" + tc.unit + "', x) FROM t"
		wantTranspiled(t, sql, dPostgres, dClickHouse, sql)
		wantTranspiled(t, sql, dRedshift, dOracle, "SELECT TRUNC(x, '"+tc.oracle+"') FROM t")
		wantTranspiled(t, sql, dPostgres, dSQLite, "SELECT "+sqliteTruncWant(tc.unit)+" FROM t")
		if tc.mysql != "" {
			wantTranspiled(t, sql, dSnowflake, dMariaDB, "SELECT CAST(DATE_FORMAT(x, '"+tc.mysql+"') AS DATETIME) FROM t")
		}
	}
	for _, tc := range []dateCase{
		{dPostgres, dMySQL, "quarter", "DATE_ADD(CAST(MAKEDATE(YEAR(x), 1) AS DATETIME), INTERVAL (QUARTER(x) - 1) QUARTER)"},
		{dPostgres, dSQLServer, "week", "DATEADD(day, -(DATEDIFF(day, CAST('00010101' AS DATE), x) % 7), CAST(x AS DATE))"},
		{dPostgres, dMySQL, "week", "DATE_SUB(CAST(DATE(x) AS DATETIME), INTERVAL WEEKDAY(x) DAY)"},
		{dPostgres, dSQLServer, "month", "DATEFROMPARTS(YEAR(x), MONTH(x), 1)"},
		{dSnowflake, dSQLServer, "year", "DATEFROMPARTS(YEAR(x), 1, 1)"},
		{dRedshift, dSQLServer, "day", "CAST(x AS DATE)"},
	} {
		wantTranspiled(t, "SELECT DATE_TRUNC('"+tc.sql+"', x) FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestDateFormatRefusals(t *testing.T) {
	for _, tc := range []dateCase{
		{dMySQL, dPostgres, "DATE_FORMAT(x, fmt)", "DATE_FORMAT"},
		{dMySQL, dPostgres, "DATE_FORMAT('2025-01-01', '%Y')", "DATE_FORMAT"},
		{dMySQL, dOracle, "DATE_FORMAT('2025-01-01', '%Y')", "DATE_FORMAT"},
		{dMariaDB, dOracle, "DATE_FORMAT(x, '%W')", "DATE_FORMAT"},
		{dOracle, dMySQL, "TO_CHAR(x, 'Mon')", "TO_CHAR"},
		{dPostgres, dMySQL, "TO_CHAR(x, 'MONTH')", "TO_CHAR"},
		{dPostgres, dSQLite, "TO_CHAR(x, 'HH12 AM')", "TO_CHAR"},
		{dMySQL, dSQLite, "DATE_FORMAT(x, '%y')", "DATE_FORMAT"},
		{dMySQL, dSQLServer, "DATE_FORMAT(x, '%d/%m/%Y')", "DATE_FORMAT"},
		{dMySQL, dClickHouse, "DATE_FORMAT(x, '%M')", "DATE_FORMAT"},
		{dMySQL, dClickHouse, "DATE_FORMAT(x, '%f')", "DATE_FORMAT"},
		{dMySQL, dPostgres, "DATE_FORMAT(x, '%')", "DATE_FORMAT"},
		{dSQLite, dOracle, "strftime('%f', x)", "STRFTIME"},
		{dSQLite, dPostgres, "strftime('%Y', x, 'localtime')", "STRFTIME"},
		{dSQLite, dPostgres, "strftime(fmt, x)", "STRFTIME"},
		{dOracle, dPostgres, "TO_CHAR(x, fmt)", "TO_CHAR"},
		{dPostgres, dMySQL, "TO_CHAR(x, 'YYYYTMM')", "TO_CHAR"},
		{dPostgres, dMySQL, `TO_CHAR(x, 'YYYY"oops')`, "TO_CHAR"},
		{dRedshift, dSQLServer, "DATE_TRUNC('month', random())", "DATE_TRUNC"},
		{dPostgres, dMySQL, "DATE_TRUNC('week', nextval('seq'))", "DATE_TRUNC"},
		{dPostgres, dOracle, "DATE_TRUNC(unit, x)", "DATE_TRUNC"},
		{dSnowflake, dOracle, "DATE_TRUNC('second', x)", "DATE_TRUNC"},
		{dOracle, dSQLite, "TRUNC(SYSDATE, 'MM')", "TRUNC"},
	} {
		wantRefusal(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, tc.want)
	}
}
