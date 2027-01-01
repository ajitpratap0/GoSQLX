// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestLimitBy(t *testing.T) {
	const sql = "SELECT k, x FROM t ORDER BY x DESC LIMIT 2 OFFSET 1 BY k"
	const outer = "SELECT k, x FROM (SELECT k, x, ROW_NUMBER() OVER (PARTITION BY k ORDER BY x DESC) AS qualify_1 FROM t) qualified WHERE qualify_1 BETWEEN 2 AND 3 ORDER BY x DESC"
	const star = "SELECT * FROM t LIMIT 2 BY k"
	for _, to := range []keywords.SQLDialect{dPostgres, dOracle, dMySQL, dMariaDB, dSQLServer, dSQLite} {
		want := outer
		if to == dPostgres || to == dOracle {
			want = strings.ReplaceAll(want, "DESC", "DESC NULLS LAST")
		}
		wantTranspiled(t, sql, dClickHouse, to, want)
		if e := wantRefusal(t, star, dClickHouse, to, "LIMIT BY"); e != nil && !strings.Contains(e.Hint, "list the columns") {
			t.Errorf("missing hint for %s: %v", to, e)
		}
	}
	for _, tc := range []struct {
		to        keywords.SQLDialect
		sql, want string
	}{
		{dBigQuery, star, "SELECT * FROM t QUALIFY ROW_NUMBER() OVER (PARTITION BY k ORDER BY k NULLS LAST) <= 2"},
		{dSnowflake, star, "SELECT * FROM t QUALIFY ROW_NUMBER() OVER (PARTITION BY k ORDER BY k) <= 2"},
		{dRedshift, star, "SELECT * FROM t t QUALIFY ROW_NUMBER() OVER (PARTITION BY k ORDER BY k) <= 2"},
		{dPostgres, "SELECT a AS qualify_1 FROM t ORDER BY b LIMIT 1 BY k, z LIMIT 10", "SELECT qualify_1 FROM (SELECT a AS qualify_1, ROW_NUMBER() OVER (PARTITION BY k, z ORDER BY b) AS qualify_2, b AS qualify_3 FROM t) qualified WHERE qualify_2 <= 1 ORDER BY qualify_3 LIMIT 10"},
		{dPostgres, "SELECT x AS k FROM t ORDER BY k LIMIT 1 BY k", "SELECT k FROM (SELECT x AS k, ROW_NUMBER() OVER (PARTITION BY x ORDER BY x) AS qualify_1 FROM t) qualified WHERE qualify_1 <= 1 ORDER BY k"},
		{dOracle, "SELECT a FROM t LIMIT 1 BY a", "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (PARTITION BY a ORDER BY a) AS qualify_1 FROM t) qualified WHERE qualify_1 <= 1"},
		{dClickHouse, star, star},
	} {
		wantTranspiled(t, tc.sql, dClickHouse, tc.to, tc.want)
	}
	for _, sql := range []string{
		"SELECT t.* FROM t LIMIT 1 BY k",
		"SELECT DISTINCT x FROM t LIMIT 1 BY k",
		"SELECT a + 1 FROM t LIMIT 1 BY k",
		"SELECT a FROM t ORDER BY rand() LIMIT 1 BY k",
		"SELECT a FROM t LIMIT 9223372036854775807 OFFSET 1 BY k",
		"SELECT a FROM t QUALIFY ROW_NUMBER() OVER (ORDER BY a) = 1 LIMIT 1 BY k",
	} {
		wantRefusal(t, sql, dClickHouse, dPostgres, "LIMIT BY")
	}
}

func TestRownumProjection(t *testing.T) {
	const sql = "SELECT ROWNUM rn, id FROM t"
	for _, tc := range []struct {
		to   keywords.SQLDialect
		over string
	}{
		{dPostgres, "()"}, {dMySQL, "()"}, {dMariaDB, "()"}, {dSQLite, "()"}, {dClickHouse, "()"}, {dRedshift, "()"}, {dBigQuery, "()"},
		{dSQLServer, "(ORDER BY (SELECT NULL))"}, {dSnowflake, "(ORDER BY NULL)"},
	} {
		wantTranspiled(t, sql, dOracle, tc.to, "SELECT ROW_NUMBER() OVER "+tc.over+" AS rn, id FROM t")
		wantRefusal(t, sql+" ORDER BY id", dOracle, tc.to, "ROWNUM")
	}
	for _, tc := range []struct {
		to        keywords.SQLDialect
		sql, want string
	}{
		{dPostgres, "SELECT id FROM t WHERE a=1 AND ROWNUM=1 AND b>2", "SELECT id FROM t WHERE a = 1 AND b > 2 FETCH FIRST 1 ROW ONLY"},
		{dBigQuery, "SELECT ROWNUM FROM dual", "SELECT ROW_NUMBER() OVER ()"},
		{dPostgres, "SELECT id FROM t WHERE id>0 AND (ROWNUM < 5 AND a>0)", "SELECT id FROM t WHERE id > 0 AND a > 0 FETCH FIRST 4 ROWS ONLY"},
		{dBigQuery, "SELECT id FROM t WHERE id>0 AND 3>=ROWNUM", "SELECT id FROM t WHERE id > 0 LIMIT 3"},
		{dRedshift, "SELECT id FROM t WHERE ROWNUM < 4", "SELECT id FROM t LIMIT 3"},
		{dSQLite, "SELECT ROWNUM n, id FROM t WHERE (ROWNUM < 5) AND a>0", "SELECT ROW_NUMBER() OVER () AS n, id FROM t WHERE a > 0 ORDER BY ROW_NUMBER() OVER () LIMIT 4"},
		{dMySQL, "SELECT ROWNUM FROM t WHERE ROWNUM=1", "SELECT ROW_NUMBER() OVER () FROM t ORDER BY ROW_NUMBER() OVER () LIMIT 1"},
		{dPostgres, `SELECT "ROWNUM" FROM t`, `SELECT "ROWNUM" FROM t`},
	} {
		wantTranspiled(t, tc.sql, dOracle, tc.to, tc.want)
	}
	for _, sql := range []string{
		"SELECT ROWNUM, id FROM t GROUP BY id",
		"SELECT DISTINCT ROWNUM, id FROM t",
		"SELECT ROWNUM, COUNT(*) FROM t",
		"SELECT id FROM t WHERE ROWNUM=2",
		"SELECT id FROM t WHERE ROWNUM=1 OR id=1",
		"UPDATE t SET x=1 WHERE ROWNUM<=5",
		"DELETE FROM t WHERE ROWNUM<=5",
	} {
		wantRefusal(t, sql, dOracle, dPostgres, "ROWNUM")
	}
}

func TestOraclePage(t *testing.T) {
	const sql = "SELECT * FROM (SELECT q.*, ROWNUM rn FROM (SELECT * FROM t ORDER BY x) q WHERE ROWNUM <= 20) WHERE rn > 10"
	const start = "SELECT * FROM (SELECT q.*, ROW_NUMBER() OVER (ORDER BY "
	const end = ") AS rn FROM (SELECT * FROM t) q) numbered WHERE rn > 10 AND rn <= 20"
	for _, to := range []keywords.SQLDialect{dPostgres, dRedshift, dSnowflake, dClickHouse, dBigQuery, dSQLite, dSQLServer, dMariaDB, dMySQL} {
		key := "x"
		switch to {
		case dBigQuery, dSQLite:
			key = "x NULLS LAST"
		case dSQLServer, dMariaDB, dMySQL:
			key = "CASE WHEN x IS NULL THEN 1 ELSE 0 END, x"
		}
		wantTranspiled(t, sql, dOracle, to, start+key+end)
	}
	wantTranspiled(t, "SELECT * FROM (SELECT a.*, ROWNUM rnum FROM (SELECT * FROM users ORDER BY created_at DESC) a WHERE ROWNUM <= 30) WHERE rnum > 20", dOracle, dPostgres, "SELECT * FROM (SELECT a.*, ROW_NUMBER() OVER (ORDER BY created_at DESC) AS rnum FROM (SELECT * FROM users) a) numbered WHERE rnum > 20 AND rnum <= 30")
	wantRefusal(t, strings.Replace(sql, "SELECT * FROM t", "SELECT y FROM t", 1), dOracle, dPostgres, "ROWNUM")
}

func TestRownumTopN(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"SELECT * FROM (SELECT id, v FROM t ORDER BY v DESC) WHERE ROWNUM <= 2", "SELECT id, v FROM t ORDER BY v DESC FETCH FIRST 2 ROWS ONLY"},
		{"SELECT id FROM (SELECT * FROM t ORDER BY v) x WHERE ROWNUM < 3", "SELECT id FROM t ORDER BY v FETCH FIRST 2 ROWS ONLY"},
		{"SELECT x.id FROM (SELECT id, v AS w FROM t ORDER BY v) x WHERE ROWNUM = 1", "SELECT id FROM t ORDER BY v FETCH FIRST 1 ROW ONLY"},
		{"SELECT id FROM u WHERE id IN (SELECT id FROM (SELECT id, v FROM t ORDER BY v) WHERE ROWNUM <= 2)", "SELECT id FROM u WHERE id IN (SELECT id FROM t ORDER BY v FETCH FIRST 2 ROWS ONLY)"},
	} {
		wantTranspiled(t, tc.sql, dOracle, dPostgres, tc.want)
	}
	for _, sql := range []string{
		"SELECT id FROM (SELECT id, v AS w FROM t ORDER BY w) WHERE ROWNUM <= 2",
		"SELECT id FROM (SELECT DISTINCT id, v FROM t ORDER BY v) WHERE ROWNUM <= 2",
		"SELECT id + 1 FROM (SELECT id FROM t ORDER BY id) WHERE ROWNUM <= 2",
		"SELECT * FROM (SELECT id FROM t ORDER BY id) WHERE ROWNUM <= 2 AND id > 1",
	} {
		wantRefusal(t, sql, dOracle, dPostgres, "ROWNUM")
	}
}
