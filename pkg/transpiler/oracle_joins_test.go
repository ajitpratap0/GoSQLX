// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestOracleOuterJoins(t *testing.T) {
	const sql = "SELECT a.id FROM a, b WHERE a.id = b.id(+) AND b.x(+) = 1 AND a.y > 2"
	const joined = "SELECT a.id FROM a LEFT JOIN b ON a.id = b.id AND b.x = 1 WHERE a.y > 2"
	for _, to := range []keywords.SQLDialect{dPostgres, dMySQL, dMariaDB, dSQLite, dSQLServer, dSnowflake, dBigQuery, dRedshift} {
		wantTranspiled(t, sql, dOracle, to, joined)
	}
	wantTranspiled(t, sql, dOracle, dClickHouse, joined+" SETTINGS join_use_nulls = 1")
	for _, tc := range []struct{ sql, want string }{
		{"SELECT a.x FROM a,b WHERE (a.x=b.x(+) AND b.y(+)=2) AND b.z IS NULL", "SELECT a.x FROM a LEFT JOIN b ON a.x = b.x AND b.y = 2 WHERE b.z IS NULL"},
		{"SELECT * FROM a, b, c WHERE a.x=b.x(+) AND c.y=b.y(+)", "SELECT a.*, b.*, c.* FROM a CROSS JOIN c LEFT JOIN b ON a.x = b.x AND c.y = b.y"},
		{"SELECT a.x FROM a,b,c WHERE c.y(+)=b.y AND b.x(+)=a.x", "SELECT a.x FROM a LEFT JOIN b ON b.x = a.x LEFT JOIN c ON c.y = b.y"},
		{"SELECT a.x FROM b, a WHERE b.x( + )=a.x AND b.y=1", "SELECT a.x FROM a LEFT JOIN b ON b.x = a.x WHERE b.y = 1"},
		{"SELECT a.id FROM t a, t b WHERE a.id = b.id(+) AND (a.x=1 OR a.z=2)", "SELECT a.id FROM t a LEFT JOIN t b ON a.id = b.id WHERE (a.x = 1 OR a.z = 2)"},
		{"SELECT * FROM (SELECT a.x FROM a, b WHERE a.id=b.id(+)) q", "SELECT * FROM (SELECT a.x FROM a LEFT JOIN b ON a.id = b.id) q"},
	} {
		wantTranspiled(t, tc.sql, dOracle, dPostgres, tc.want)
	}
}

func TestOracleJoinRefusals(t *testing.T) {
	for _, sql := range []string{
		"SELECT a.id FROM a,b WHERE a.x=b.x(+) OR a.y=1",
		"SELECT a.x FROM a,b WHERE b.x(+) IN (SELECT id FROM c)",
		"SELECT a.x FROM a,b JOIN c ON c.x=b.x WHERE a.x=b.x(+)",
		"SELECT * FROM a,b,c WHERE a.x=b.x(+) AND b.x=c.x(+) AND c.x=a.x(+)",
		"SELECT * FROM a,b WHERE a.x(+)=b.x(+)",
		"SELECT * FROM a,b WHERE a.x=x(+)",
		"SELECT * FROM a,b WHERE b.x(+) = 1",
	} {
		for _, to := range []keywords.SQLDialect{dPostgres, dBigQuery, dRedshift} {
			wantRefusal(t, sql, dOracle, to, "(+)")
		}
	}
}
