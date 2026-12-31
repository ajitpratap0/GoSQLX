// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

type dateCase struct {
	from, to  keywords.SQLDialect
	sql, want string
}

func TestDateShifts(t *testing.T) {
	for _, tc := range []dateCase{
		{dPostgres, dSQLServer, `"NOW"(), "DATE_TRUNC"('day', x)`, "[NOW](), [DATE_TRUNC]('day', x)"},
		{dMySQL, dSQLServer, "DATE_ADD(CURDATE(), INTERVAL 2 HOUR)", "DATEADD(hour, 2, CAST(CAST(GETDATE() AS DATE) AS DATETIME2))"},
		{dOracle, dMySQL, "TRUNC(SYSDATE) + 2", "DATE_ADD(CURRENT_DATE, INTERVAL 2 DAY)"},
		{dOracle, dRedshift, "SYSDATE, SYSTIMESTAMP", "CURRENT_TIMESTAMP, CURRENT_TIMESTAMP"},
		{dOracle, dRedshift, "SYSDATE + INTERVAL '5' HOUR", "CURRENT_TIMESTAMP + INTERVAL '5 HOUR'"},
		{dMySQL, dOracle, "DATE_ADD(CURDATE(), INTERVAL 2 DAY)", "TRUNC(CURRENT_DATE) + NUMTODSINTERVAL(2, 'DAY')"},
		{dMySQL, dPostgres, "CURTIME() + INTERVAL 1 HOUR", "CURRENT_TIME + INTERVAL '1 HOUR'"},
		{dMySQL, dSQLite, "ADDDATE(NOW(), n)", "datetime('now', (n) || ' days')"},
		{dMySQL, dSQLite, "DATE_ADD(CURDATE(), INTERVAL 2 HOUR)", "datetime('now', 'start of day', '+2 hours')"},
		{dMySQL, dSQLite, "DATE_ADD(CURTIME(), INTERVAL 2 HOUR)", "time('now', '+2 hours')"},
		{dSQLServer, dPostgres, "DATEADD(day, 2, GETUTCDATE())", "CURRENT_TIMESTAMP AT TIME ZONE 'UTC' + INTERVAL '2 DAY'"},
		{dMySQL, dPostgres, "ADDDATE(d, NULL)", "d + (NULL) * INTERVAL '1 DAY'"},
		{dMySQL, dSQLServer, "DATE_ADD(d, INTERVAL n + 1 DAY)", "DATEADD(day, n + 1, d)"},
		{dSQLServer, dMySQL, "DATEADD(ms, 2, d)", "DATE_ADD(d, INTERVAL 2000 MICROSECOND)"},
		{dSQLServer, dMySQL, "DATEADD(day, n + 2, d)", "DATE_ADD(d, INTERVAL (n + 2) DAY)"},
		{dMySQL, dRedshift, "DATE_ADD(NOW(), INTERVAL n DAY)", "DATEADD(day, n, CURRENT_TIMESTAMP)"},
		{dOracle, dPostgres, "SYSDATE - INTERVAL '4' DAY", "CURRENT_TIMESTAMP - INTERVAL '4 DAY'"},
		{dMySQL, dSQLServer, "DATE_SUB(CURDATE(), INTERVAL 2 DAY)", "DATEADD(day, -2, CAST(GETDATE() AS DATE))"},
		{dMySQL, dSQLServer, "DATE_SUB(NOW(), INTERVAL n DAY)", "DATEADD(day, -(n), GETDATE())"},
		{dMySQL, dPostgres, "DATE_SUB(NOW(), INTERVAL 2 DAY)", "NOW() - INTERVAL '2 DAY'"},
		{dMySQL, dPostgres, "DATE_SUB(CURDATE(), INTERVAL 2 DAY)", "CURRENT_DATE - INTERVAL '2 DAY'"},
		{dPostgres, dMySQL, "CURRENT_DATE - INTERVAL '7 days'", "DATE_SUB(CURRENT_DATE, INTERVAL 7 DAY)"},

		{dMySQL, dPostgres, "DATE_ADD(d, INTERVAL n DAY)", "d + (n) * INTERVAL '1 DAY'"},
		{dMariaDB, dPostgres, "DATE_SUB(CURDATE(), INTERVAL (n + 1) DAY)", "CURRENT_DATE - (n + 1) * INTERVAL '1 DAY'"},
		{dMySQL, dRedshift, "ADDDATE(d, 3)", "d + INTERVAL '3 DAY'"},
		{dMariaDB, dSnowflake, "SUBDATE(d, n)", "DATEADD(day, -(n), d)"},
		{dMySQL, dSQLServer, "SUBDATE(d, INTERVAL -2 DAY)", "DATEADD(day, 2, d)"},
		{dMariaDB, dSQLServer, "ADDDATE(d, INTERVAL n MONTH)", "DATEADD(month, n, d)"},
		{dSQLServer, dMySQL, "DATEADD(m, -1, d)", "DATE_SUB(d, INTERVAL 1 MONTH)"},
		{dRedshift, dMariaDB, "DATEADD(m, 1, d)", "DATE_ADD(d, INTERVAL 1 MINUTE)"},
		{dSQLServer, dPostgres, "DATEADD(dd, -7, GETDATE())", "CURRENT_TIMESTAMP + INTERVAL '-7 DAY'"},
		{dSQLServer, dPostgres, "DATEADD(q, n, d)", "d + ((n) * 3) * INTERVAL '1 MONTH'"},
		{dSnowflake, dPostgres, "DATEADD('hours', n + 1, d)", "d + (n + 1) * INTERVAL '1 HOUR'"},
		{dSQLServer, dRedshift, "DATEADD(yy, n, d)", "DATEADD(year, n, d)"},
		{dRedshift, dSnowflake, "DATEADD(min, 1, x)", "x + INTERVAL '1 MINUTE'"},
		{dSQLServer, dClickHouse, "DATEADD(wk, -1, d)", "d + INTERVAL -1 WEEK"},
		{dPostgres, dClickHouse, "d - INTERVAL '5 seconds'", "d - INTERVAL 5 SECOND"},
		{dGeneric, dMySQL, "d + INTERVAL '2 years'", "DATE_ADD(d, INTERVAL 2 YEAR)"},
		{dPostgres, dOracle, "d - INTERVAL '2 weeks'", "d - NUMTODSINTERVAL(14, 'DAY')"},
		{dMySQL, dOracle, "DATE_ADD(d, INTERVAL n HOUR)", "d + NUMTODSINTERVAL(n, 'HOUR')"},
		{dMariaDB, dOracle, "DATE_SUB(NOW(), INTERVAL 10 MINUTE)", "CURRENT_TIMESTAMP - NUMTODSINTERVAL(10, 'MINUTE')"},
		{dSQLServer, dOracle, "DATEADD(ss, 2, GETDATE())", "CURRENT_TIMESTAMP + NUMTODSINTERVAL(2, 'SECOND')"},
		{dOracle, dPostgres, "SYSDATE + n", "CURRENT_TIMESTAMP + (n) * INTERVAL '1 DAY'"},
		{dOracle, dMySQL, "SYSDATE - INTERVAL '4' HOUR", "DATE_SUB(CURRENT_TIMESTAMP, INTERVAL 4 HOUR)"},
		{dOracle, dSQLServer, "SYSTIMESTAMP + INTERVAL '5' MINUTE", "DATEADD(minute, 5, SYSDATETIMEOFFSET())"},
		{dOracle, dSQLite, "TRUNC(SYSDATE) - INTERVAL '2' DAY", "date('now', '-2 days')"},
		{dOracle, dSnowflake, "TRUNC(SYSDATE, 'MM')", "DATE_TRUNC('month', CURRENT_TIMESTAMP)"},
		{dOracle, dClickHouse, "SYSTIMESTAMP", "CURRENT_TIMESTAMP"},
		{dMySQL, dSQLite, "DATE_SUB(CURDATE(), INTERVAL 1 WEEK)", "date('now', '-7 days')"},
		{dMySQL, dSQLite, "NOW() + INTERVAL 3 HOUR", "datetime('now', '+3 hours')"},
		{dSQLServer, dSQLite, "DATEADD(mi, -2, GETDATE())", "datetime('now', '-2 minutes')"},
		{dPostgres, dSQLite, "CURRENT_TIMESTAMP - INTERVAL '7 seconds'", "datetime('now', '-7 seconds')"},
		{dMySQL, dPostgres, "CURDATE(), CURRENT_DATE(), CURTIME()", "CURRENT_DATE, CURRENT_DATE, CURRENT_TIME"},
		{dMariaDB, dClickHouse, "CURDATE(), CURRENT_DATE()", "CURRENT_DATE, CURRENT_DATE"},
		{dMySQL, dPostgres, "DATE_ADD(CAST('2024-01-31' AS DATE), INTERVAL 1 MONTH)", "CAST('2024-01-31' AS DATE) + INTERVAL '1 MONTH'"},
		{dMySQL, dBigQuery, "DATE_ADD(d, INTERVAL 1 DAY)", "DATE_ADD(d, INTERVAL 1 DAY)"},
		{dPostgres, dMySQL, "DATEADD(day, 2, d), CURDATE(), GETUTCDATE()", "DATEADD(day, 2, d), CURDATE(), GETUTCDATE()"},
		{dSQLServer, dPostgres, `"DATEADD"(day, 2, d)`, `"DATEADD"(day, 2, d)`},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, "SELECT "+tc.want+" FROM t")
	}
}

func TestDateUTC(t *testing.T) {
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{dMySQL, "UTC_TIMESTAMP(3)"}, {dMariaDB, "UTC_TIMESTAMP(3)"}, {dOracle, "SYS_EXTRACT_UTC(SYSTIMESTAMP)"}, {dSQLite, "CURRENT_TIMESTAMP"}, {dPostgres, "CURRENT_TIMESTAMP AT TIME ZONE 'UTC'"}, {dSnowflake, "SYSDATE()"}, {dClickHouse, "now64(3, 'UTC')"}, {dRedshift, "SYSDATE"},
	} {
		wantTranspiled(t, "SELECT GETUTCDATE(), SYSUTCDATETIME() FROM t", dSQLServer, tc.to, "SELECT "+tc.want+", "+tc.want+" FROM t")
	}
}

func TestDateShiftRefusals(t *testing.T) {
	for _, tc := range []dateCase{
		{dMySQL, dPostgres, "DATE_ADD('2024-01-01', INTERVAL 1 DAY)", "DATE_ADD"},
		{dSQLServer, dMySQL, "DATEADD(day, 1, '2024-01-01')", "DATEADD"},
		{dPostgres, dSQLite, "d + INTERVAL '1 day'", "INTERVAL"},
		{dSQLServer, dSQLite, "DATEADD(month, 1, GETDATE())", "DATEADD"},
		{dMySQL, dSQLite, "ADDDATE(CURDATE(), INTERVAL 1 YEAR)", "ADDDATE"},
		{dMySQL, dOracle, "DATE_ADD(d, INTERVAL 1 MONTH)", "DATE_ADD"},
		{dSQLServer, dOracle, "DATEADD(qq, 1, d)", "DATEADD"},
		{dPostgres, dOracle, "d + INTERVAL '1 year'", "INTERVAL"},
		{dMySQL, dPostgres, "DATE_SUB(d, INTERVAL '1:30' HOUR_MINUTE)", "DATE_SUB"},
		{dOracle, dMySQL, "SYSDATE + INTERVAL '1-2' YEAR TO MONTH", "INTERVAL"},
		{dOracle, dPostgres, "SYSDATE - created_at", "SYSDATE"},
		{dOracle, dMySQL, "SYSTIMESTAMP - created_at", "SYSTIMESTAMP"},
		{dOracle, dPostgres, "TRUNC(SYSDATE) - created_at", "SYSDATE"},
		{dPostgres, dSQLServer, "DATE_ADD(x, INTERVAL '2 days')", "DATE_ADD"},
		{dOracle, dSQLServer, "SYSDATE + 0.5", "SYSDATE"},
		{dOracle, dPostgres, "SYSDATE + (n / 2)", "SYSDATE"},
		{dSQLServer, dPostgres, "DATEADD(ns, 1, d)", "DATEADD"},
		{dSQLServer, dPostgres, "DATEADD(era, n, d)", "DATEADD"},
		{dSQLServer, dPostgres, "DATEADD(day, 1.5, d)", "DATEADD"},
		{dPostgres, dMySQL, "d + INTERVAL '1.5 days'", "INTERVAL"},
		{dPostgres, dMySQL, "d + INTERVAL '1 day 1 hour'", "INTERVAL"},
	} {
		e := wantRefusal(t, "SELECT "+tc.sql+" FROM t", tc.from, tc.to, tc.want)
		if e != nil && (e.Hint == "" || e.Pos.Line == 0 || strings.Contains(tc.sql, "2024") && !strings.Contains(e.Hint, "CAST(")) {
			t.Errorf("%s: %v", tc.sql, e)
		}
	}
}

func TestDateRefusalsTogether(t *testing.T) {
	_, err := Transpile("SELECT DATE_FORMAT(d, fmt), DATE_SUB(x, INTERVAL 1 YEAR), DATE_FORMAT(x, '%D') FROM t", dMySQL, dOracle)
	var all *UnsupportedConstructsError
	if !errors.As(err, &all) || len(all.Errors) != 3 || !strings.Contains(all.Errors[1].Construct, "DATE_SUB") {
		t.Fatal(err)
	}
}

func TestDatePartAbbreviations(t *testing.T) {
	for _, tc := range []struct {
		from        keywords.SQLDialect
		parts, unit string
	}{
		{dSQLServer, "yy yyyy", "YEAR"},
		{dSQLServer, "qq q", "MONTH"},
		{dSQLServer, "mm m", "MONTH"},
		{dSQLServer, "dy y dd d dw w", "DAY"},
		{dSQLServer, "wk ww", "WEEK"},
		{dSQLServer, "hh", "HOUR"},
		{dSQLServer, "mi n", "MINUTE"},
		{dSQLServer, "ss s", "SECOND"},
		{dSQLServer, "ms", "MILLISECOND"},
		{dSQLServer, "mcs", "MICROSECOND"},
		{dRedshift, "m min mins", "MINUTE"},
		{dRedshift, "mon mons", "MONTH"},
		{dSnowflake, "hr hrs", "HOUR"},
		{dSnowflake, "y yr yrs", "YEAR"},
		{dSnowflake, "w wk", "WEEK"},
		{dSnowflake, "sec secs", "SECOND"},
		{dSnowflake, "us usec", "MICROSECOND"},
	} {
		for _, part := range strings.Fields(tc.parts) {
			n := "1"
			if part == "qq" || part == "q" {
				n = "3"
			}
			wantTranspiled(t, "SELECT DATEADD("+part+", 1, x) FROM t", tc.from, dPostgres, "SELECT x + INTERVAL '"+n+" "+tc.unit+"' FROM t")
		}
	}
}
