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
