// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDumpIntegerWidths(t *testing.T) {
	const ddl = "CREATE TABLE t (i INT(11), b BIGINT(20), s SMALLINT(6), m MEDIUMINT(9), n TINYINT(4), f TINYINT(1))"
	const casts = "SELECT CAST(x AS INT(11)), CAST(y AS BIGINT(20)), CAST(z AS MEDIUMINT(9)), CAST(n AS TINYINT(4)) FROM t"
	for _, tc := range []struct {
		to             keywords.SQLDialect
		columns, casts string
	}{
		{dPostgres, "i INT, b BIGINT, s SMALLINT, m INTEGER, n SMALLINT, f BOOLEAN",
			"CAST(x AS INT), CAST(y AS BIGINT), CAST(z AS INTEGER), CAST(n AS SMALLINT)"},
		{dSQLite, "i INT, b BIGINT, s SMALLINT, m MEDIUMINT, n TINYINT, f TINYINT",
			"CAST(x AS INT), CAST(y AS BIGINT), CAST(z AS MEDIUMINT), CAST(n AS TINYINT)"},
		{dSQLServer, "i INT, b BIGINT, s SMALLINT, m INT, n SMALLINT, f BIT",
			"CAST(x AS INT), CAST(y AS BIGINT), CAST(z AS INT), CAST(n AS SMALLINT)"},
		{dOracle, "i INT, b NUMBER(19), s SMALLINT, m NUMBER(7), n NUMBER(3), f NUMBER(1)",
			"CAST(x AS INT), CAST(y AS NUMBER(19)), CAST(z AS NUMBER(7)), CAST(n AS NUMBER(3))"},
		{dBigQuery, "i INT64, b INT64, s INT64, m INT64, n INT64, f INT64",
			"CAST(x AS INT64), CAST(y AS INT64), CAST(z AS INT64), CAST(n AS INT64)"},
		{dSnowflake, "i INT, b BIGINT, s SMALLINT, m INT, n SMALLINT, f SMALLINT",
			"CAST(x AS INT), CAST(y AS BIGINT), CAST(z AS INT), CAST(n AS SMALLINT)"},
		{dRedshift, "i INT, b BIGINT, s SMALLINT, m INT, n SMALLINT, f SMALLINT",
			"CAST(x AS INT), CAST(y AS BIGINT), CAST(z AS INT), CAST(n AS SMALLINT)"},
		{dClickHouse, "i INT, b BIGINT, s SMALLINT, m MEDIUMINT, n TINYINT, f TINYINT",
			"CAST(x AS INT), CAST(y AS BIGINT), CAST(z AS MEDIUMINT), CAST(n AS TINYINT)"},
	} {
		for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
			wantTranspiled(t, ddl, from, tc.to, "CREATE TABLE t ("+tc.columns+")")
			wantTranspiled(t, casts, from, tc.to, "SELECT "+tc.casts+" FROM t")
			wantRefusal(t, "SELECT CAST(x AS INT(11) ZEROFILL) FROM t", from, tc.to, "ZEROFILL")
			wantRefusal(t, "SELECT CAST(x AS UNSIGNED) FROM t", from, tc.to, "UNSIGNED")
		}
	}
	wantTranspiled(t, ddl, dMariaDB, dMySQL, ddl)
	wantTranspiled(t, ddl, dMySQL, dMariaDB, ddl)
}

func TestDumpSigned(t *testing.T) {
	const sql = "SELECT CAST(n AS SIGNED), CONVERT(-3.7, SIGNED), CAST('42' AS SIGNED INTEGER) FROM t"
	const bigint = "CAST(n AS BIGINT), CAST(-3.7 AS BIGINT), CAST('42' AS BIGINT)"
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{dPostgres, bigint}, {dRedshift, bigint}, {dSnowflake, bigint},
		{dBigQuery, "CAST(n AS INT64), CAST(-3.7 AS INT64), CAST('42' AS INT64)"},
		{dSQLServer, "CAST(ROUND(n, 0) AS BIGINT), CAST(ROUND(-3.7, 0) AS BIGINT), CAST('42' AS BIGINT)"},
		{dSQLite, "CAST(CASE WHEN TYPEOF(n) = 'real' THEN ROUND(n, 0) ELSE n END AS INTEGER), CAST(ROUND(-3.7, 0) AS INTEGER), CAST('42' AS INTEGER)"},
		{dOracle, "CAST(n AS NUMBER(19)), CAST(-3.7 AS NUMBER(19)), CAST('42' AS NUMBER(19))"},
		{dClickHouse, "CAST(ROUND(n, 0) AS Nullable(Int64)), CAST(ROUND(-3.7, 0) AS Nullable(Int64)), CAST('42' AS Nullable(Int64))"},
	} {
		for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
			wantTranspiled(t, sql, from, tc.to, "SELECT "+tc.want+" FROM t")
		}
	}
	for _, tc := range []struct {
		to      keywords.SQLDialect
		in, out string
	}{
		{dSQLite, "CAST('12abc' AS SIGNED), CAST('' AS SIGNED)", "CAST('12abc' AS INTEGER), CAST('' AS INTEGER)"},
		{dPostgres, "CAST('12abc' AS SIGNED)", "CAST('12' AS BIGINT)"},
		{dOracle, "CAST('' AS SIGNED), CONVERT('12abc', SIGNED)", "CAST('0' AS NUMBER(19)), CAST('12' AS NUMBER(19))"},
		{dSQLite, "CAST('9007199254740993' AS SIGNED), CAST(9007199254740993 AS SIGNED)", "CAST('9007199254740993' AS INTEGER), CAST(9007199254740993 AS INTEGER)"},
		{dSQLServer, "CAST(3.7 AS SIGNED), CAST(7 AS SIGNED)", "CAST(ROUND(3.7, 0) AS BIGINT), CAST(7 AS BIGINT)"},
		{dClickHouse, "CAST(' -42 ' AS SIGNED)", "CAST('-42' AS Nullable(Int64))"},
		{dClickHouse, "CAST('12abc' AS SIGNED), CONVERT('', SIGNED)", "CAST('12' AS Nullable(Int64)), CAST('0' AS Nullable(Int64))"},
		{dClickHouse, "CAST(2.5 AS SIGNED)", "CAST(3 AS Nullable(Int64))"},
		{dSQLServer, "CAST(9.9 AS SIGNED)", "CAST(10 AS BIGINT)"},
		{dSQLite, "CAST(9007199254740993.5 AS SIGNED)", "CAST(9007199254740994 AS INTEGER)"},
		{dSQLite, "CAST(NULL AS SIGNED)", "CAST(NULL AS INTEGER)"},
		{dMariaDB, "CONVERT(x, SIGNED), CAST(x AS SIGNED)", "CONVERT(x, SIGNED), CAST(x AS SIGNED)"},
	} {
		wantTranspiled(t, "SELECT "+tc.in+" FROM t", dMySQL, tc.to, "SELECT "+tc.out+" FROM t")
	}
	for _, tc := range []struct {
		to            keywords.SQLDialect
		in, construct string
	}{
		{dPostgres, "CAST(9223372036854775808 AS SIGNED)", "SIGNED"},
		{dClickHouse, "CAST('9223372036854775808' AS SIGNED)", "SIGNED"},
		{dPostgres, "CAST(LOWER(x) AS SIGNED)", "SIGNED"},
		{dSQLite, "CONVERT(LOWER(x), SIGNED)", "CONVERT"},
		{dOracle, "CONVERT(x, UNSIGNED)", "UNSIGNED"},
	} {
		if uc := wantRefusal(t, "SELECT "+tc.in+" FROM t", dMariaDB, tc.to, tc.construct); uc != nil && (uc.Pos.Line == 0 || uc.Hint == "") {
			t.Errorf("missing position or hint for %s", tc.in)
		}
	}
}

func TestDumpCalls(t *testing.T) {
	const sql = "SELECT IF(n, a, b), IFNULL(a, b), LOCATE('x', s), INSTR(s, 'x') FROM t"
	const branch = "CASE WHEN n <> 0 THEN a ELSE b END, "
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{dPostgres, branch + "COALESCE(a, b), POSITION('x' IN s), STRPOS(s, 'x')"},
		{dRedshift, branch + "COALESCE(a, b), POSITION('x' IN s), STRPOS(s, 'x')"},
		{dSQLite, "CASE WHEN n THEN a ELSE b END, " + "IFNULL(a, b), INSTR(s, 'x'), INSTR(s, 'x')"},
		{dSQLServer, branch + "COALESCE(a, b), CHARINDEX('x', s), CHARINDEX('x', s)"},
		{dOracle, branch + "COALESCE(a, b), INSTR(s, 'x'), INSTR(s, 'x')"},
		{dSnowflake, "IFF(n <> 0, a, b), IFNULL(a, b), POSITION('x' IN s), POSITION('x' IN s)"},
		{dBigQuery, "IF(n <> 0, a, b), IFNULL(a, b), INSTR(s, 'x'), INSTR(s, 'x')"},
		{dClickHouse, "if(n <> 0, a, b), ifNull(a, b), positionUTF8(s, 'x'), positionUTF8(s, 'x')"},
	} {
		for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB} {
			wantTranspiled(t, sql, from, tc.to, "SELECT "+tc.want+" FROM t")
			if uc := wantRefusal(t, "SELECT TIMESTAMPDIFF(MONTH, a, b) FROM t", from, tc.to, "TIMESTAMPDIFF"); uc != nil && (uc.Pos.Column != 8 || uc.Hint == "") {
				t.Errorf("missing call position or hint for %s", tc.to)
			}
		}
	}
	wantTranspiled(t, "SELECT IF(a IS NULL, 1, IF(n > 0, 2, 3)) FROM t", dMySQL, dPostgres, "SELECT CASE WHEN a IS NULL THEN 1 ELSE CASE WHEN n > 0 THEN 2 ELSE 3 END END FROM t")
	wantTranspiled(t, "SELECT IF(n + 1, 2, 3) FROM t", dMariaDB, dSQLServer, "SELECT CASE WHEN n + 1 <> 0 THEN 2 ELSE 3 END FROM t")
	const userCalls = "SELECT IF(n, a, b), IFNULL(a, b), LOCATE(x, s), INSTR(s, x), TIMESTAMPDIFF(day, a, b) FROM t"
	wantTranspiled(t, userCalls, dPostgres, dSQLServer, userCalls)
	wantTranspiled(t, userCalls, dMariaDB, dMySQL, userCalls)
	wantTranspiled(t, userCalls, dMySQL, dMariaDB, userCalls)
	wantTranspiled(t, "SELECT `IF`(n, a, b), `IFNULL`(a, b), `TIMESTAMPDIFF`(DAY, a, b), `LOCATE`(x, s) FROM t", dMySQL, dPostgres,
		`SELECT "IF"(n, a, b), "IFNULL"(a, b), "TIMESTAMPDIFF"(DAY, a, b), "LOCATE"(x, s) FROM t`)
	wantRefusal(t, "SELECT IF('0', a, b) FROM t", dMySQL, dSQLite, "IF()")
	wantRefusal(t, "SELECT IFNULL('', s) FROM t", dMySQL, dOracle, "IFNULL")
	wantRefusal(t, "SELECT LOCATE('', s) FROM t", dMySQL, dOracle, "LOCATE")
	wantRefusal(t, "SELECT LOCATE('x', s, 2) FROM t", dMariaDB, dPostgres, "LOCATE")
	wantRefusal(t, "SELECT LOCATE('', s) FROM t", dMySQL, dSQLServer, "LOCATE")
	_, err := Transpile("SELECT TIMESTAMPDIFF(DAY, a, b), CAST(LOWER(s) AS SIGNED), TIMESTAMPDIFF(YEAR, a, b) FROM t", dMySQL, dPostgres)
	var all *UnsupportedConstructsError
	if !errors.As(err, &all) || len(all.Errors) != 3 || !strings.Contains(all.Errors[1].Construct, "SIGNED") {
		t.Errorf("want all three refusals in order, got %v", err)
	}
}
