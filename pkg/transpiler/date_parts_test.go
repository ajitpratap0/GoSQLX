// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestBoundaryDifferences(t *testing.T) {
	for _, tc := range []dateCase{
		{dSQLServer, dPostgres, "DATEDIFF(day,a,b)", "(CAST(b AS DATE) - CAST(a AS DATE))"},
		{dSQLServer, dPostgres, "DATEDIFF(yy,a,b)", "(EXTRACT(YEAR FROM b) - EXTRACT(YEAR FROM a))"},
		{dSQLServer, dMySQL, "DATEDIFF(month,a,b)", "(12 * (EXTRACT(YEAR FROM b) - EXTRACT(YEAR FROM a)) + (EXTRACT(MONTH FROM b) - EXTRACT(MONTH FROM a)))"},
		{dRedshift, dPostgres, "DATEDIFF(quarter,a,b)", "(4 * (EXTRACT(YEAR FROM b) - EXTRACT(YEAR FROM a)) + (EXTRACT(QUARTER FROM b) - EXTRACT(QUARTER FROM a)))"},
		{dRedshift, dOracle, "DATEDIFF(m,a,b)", "ROUND((TRUNC(b, 'MI') - TRUNC(a, 'MI')) * 1440)"},
		{dSQLServer, dOracle, "DATEDIFF(second,a,b)", "ROUND((CAST(b AS DATE) - CAST(a AS DATE)) * 86400)"},
		{dSnowflake, dPostgres, "DATEDIFF('week',a,b)", "CAST(EXTRACT(EPOCH FROM DATE_TRUNC('week', b) - DATE_TRUNC('week', a)) / 604800 AS BIGINT)"},
		{dClickHouse, dPostgres, "dateDiff('hour',a,b)", "CAST(EXTRACT(EPOCH FROM DATE_TRUNC('hour', b) - DATE_TRUNC('hour', a)) / 3600 AS BIGINT)"},
		{dClickHouse, dMariaDB, "dateDiff('minute',a,b)", "TIMESTAMPDIFF(MINUTE, CAST(DATE_FORMAT(a, '%Y-%m-%d %H:%i:00') AS DATETIME), CAST(DATE_FORMAT(b, '%Y-%m-%d %H:%i:00') AS DATETIME))"},
		{dClickHouse, dSQLServer, "dateDiff('second',a,b)", "DATEDIFF_BIG(second, a, b)"},
		{dSQLServer, dRedshift, "DATEDIFF(m,a,b)", "DATEDIFF(month, a, b)"},
		{dRedshift, dSnowflake, "DATEDIFF(hour,a,b)", "DATEDIFF(hour, a, b)"},
		{dSQLServer, dClickHouse, "DATEDIFF(quarter,a,b)", "dateDiff('quarter', a, b)"},
		{dMySQL, dPostgres, "DATEDIFF(a,b)", "CAST(EXTRACT(EPOCH FROM DATE_TRUNC('day', a) - DATE_TRUNC('day', b)) / 86400 AS BIGINT)"},
		{dMariaDB, dSQLite, "DATEDIFF(a,b)", "CAST(julianday(date(a)) - julianday(date(b)) AS INTEGER)"},
		{dMySQL, dSQLServer, "DATEDIFF(a,b)", "DATEDIFF(day, b, a)"},
		{dSnowflake, dMySQL, "DATEDIFF(day,a,b)", "DATEDIFF(b, a)"},
		{dPostgres, dMySQL, "DATEDIFF(a,b), DATEPART(x,y)", "DATEDIFF(a, b), DATEPART(x, y)"},
		{dSQLServer, dPostgres, "[DATEDIFF](q,a,b)", "\"DATEDIFF\"(q, a, b)"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestCalendarFields(t *testing.T) {
	for _, tc := range []dateCase{
		{dOracle, dPostgres, "ADD_MONTHS(TRUNC(x, 'MM'), 1)", "DATE_TRUNC('month', x) + INTERVAL '1 MONTH'"},
		{dOracle, dSQLite, "ADD_MONTHS(TRUNC(x, 'YYYY'), -2)", "datetime(datetime(x, 'start of year'), '-2 months')"},
		{dSQLServer, dPostgres, "DATEPART(yy,x), DATEPART(m,x), DATEPART(d,x), DATEPART(hh,x), DATEPART(mi,x), DATEPART(ss,x)", "CAST(EXTRACT(YEAR FROM x) AS INTEGER), CAST(EXTRACT(MONTH FROM x) AS INTEGER), CAST(EXTRACT(DAY FROM x) AS INTEGER), CAST(EXTRACT(HOUR FROM x) AS INTEGER), CAST(EXTRACT(MINUTE FROM x) AS INTEGER), CAST(FLOOR(EXTRACT(SECOND FROM x)) AS INTEGER)"},
		{dSQLServer, dPostgres, "DATEPART(dayofyear,x), DATEPART(iso_week,x), DATEPART(q,x)", "CAST(EXTRACT(DOY FROM x) AS INTEGER), CAST(EXTRACT(WEEK FROM x) AS INTEGER), CAST(EXTRACT(QUARTER FROM x) AS INTEGER)"},
		{dSQLServer, dPostgres, "DATENAME(year,x)", "CAST(EXTRACT(YEAR FROM x) AS VARCHAR(12))"},
		{dSQLServer, dOracle, "DATEPART(iso_week,x)", "TO_NUMBER(TO_CHAR(x, 'IW'))"},
		{dSQLServer, dMySQL, "DATEPART(iso_week,x)", "WEEK(x, 3)"},
		{dSQLServer, dClickHouse, "DATEPART(iso_week,x)", "toISOWeek(x)"},
		{dSQLServer, dSnowflake, "DATEPART(iso_week,x)", "WEEKISO(x)"},
		{dSQLServer, dRedshift, "DATEPART(iso_week,x)", "DATE_PART(week, x)"},
		{dSQLServer, dBigQuery, "DATEPART(iso_week,x)", "EXTRACT(ISOWEEK FROM x)"},
		{dSQLServer, dSQLite, "DATEPART(dayofyear,x), DATEPART(iso_week,x)", "CAST(strftime('%j', x) AS INTEGER), CAST(strftime('%V', x) AS INTEGER)"},
		{dPostgres, dSQLite, "EXTRACT(YEAR FROM x), EXTRACT(MINUTE FROM y)", "CAST(strftime('%Y', x) AS INTEGER), CAST(strftime('%M', y) AS INTEGER)"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestDatePartRefusals(t *testing.T) {
	for _, tc := range []dateCase{
		{dSQLServer, dPostgres, "DATEPART(weekday,x)", "DATEPART"},
		{dSQLServer, dMySQL, "DATENAME(month,x)", "DATENAME"},
		{dSQLServer, dPostgres, "DATEDIFF(week,a,b)", "week"},
		{dSnowflake, dSQLServer, "DATEDIFF(week,a,b)", "week"},
		{dSnowflake, dPostgres, "DATEDIFF(millisecond,a,b)", "DATEDIFF"},
		{dClickHouse, dOracle, "dateDiff('day',a,b,'UTC')", "DATEDIFF"},
		{dMySQL, dBigQuery, "DATEDIFF(a,b)", "DATEDIFF"},
		{dMariaDB, dPostgres, "TIMESTAMPDIFF(second,a,b)", "TIMESTAMPDIFF"},
		{dClickHouse, dPostgres, "dateDiff('month',rand(),b)", "DATEDIFF"},
		{dOracle, dMySQL, "ADD_MONTHS(x,1)", "ADD_MONTHS"},
		{dOracle, dPostgres, "ADD_MONTHS(TRUNC(x,'DD'),1)", "ADD_MONTHS"},
		{dPostgres, dSQLite, "EXTRACT(EPOCH FROM x)", "EXTRACT"},
	} {
		wantRefusal(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, tc.want)
	}
}

func TestExtractWeek(t *testing.T) {
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{dMySQL, "SELECT WEEK(d, 3), DAYOFYEAR(d), EXTRACT(YEAR FROM d) FROM t"},
		{dClickHouse, "SELECT toISOWeek(d), toDayOfYear(d), EXTRACT(YEAR FROM d) FROM t"},
		{dOracle, "SELECT TO_NUMBER(TO_CHAR(d, 'IW')), TO_NUMBER(TO_CHAR(d, 'DDD')), EXTRACT(YEAR FROM d) FROM t"},
		{dBigQuery, "SELECT EXTRACT(ISOWEEK FROM d), EXTRACT(DAYOFYEAR FROM d), EXTRACT(YEAR FROM d) FROM t"},
	} {
		wantTranspiled(t, "SELECT EXTRACT(WEEK FROM d), EXTRACT(DOY FROM d), EXTRACT(YEAR FROM d) FROM t", dPostgres, tc.to, tc.want)
	}
	wantTranspiled(t, "SELECT DATEDIFF(hour, a, b) FROM t", dRedshift, dSQLite,
		"SELECT ((strftime('%s', strftime('%Y-%m-%d %H:00:00', b)) - strftime('%s', strftime('%Y-%m-%d %H:00:00', a))) / 3600) FROM t")
}
