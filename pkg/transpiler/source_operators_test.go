// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestSourceOpNullSafe(t *testing.T) {
	const prefix = "SELECT * FROM t WHERE "
	wantTranspiled(t, "SELECT 2 <=> TRUE", dMySQL, dSQLite, "SELECT 2 IS 1")
	wantRefusal(t, "SELECT x <=> '' FROM t", dMySQL, dOracle, "<=>")
	for _, tc := range []struct {
		to              keywords.SQLDialect
		equal, distinct string
	}{
		{dPostgres, "a IS NOT DISTINCT FROM b", "a IS DISTINCT FROM b"},
		{dBigQuery, "a IS NOT DISTINCT FROM b", "a IS DISTINCT FROM b"},
		{dSnowflake, "a IS NOT DISTINCT FROM b", "a IS DISTINCT FROM b"},
		{dSQLServer, "EXISTS (SELECT a INTERSECT SELECT b)", "EXISTS (SELECT a EXCEPT SELECT b)"},
		{dOracle, "DECODE(a, b, 1, 0) = 1", "DECODE(a, b, 1, 0) = 0"},
		{dRedshift, "CASE WHEN a = b OR (a IS NULL AND b IS NULL) THEN TRUE ELSE FALSE END", "NOT (CASE WHEN a = b OR (a IS NULL AND b IS NULL) THEN TRUE ELSE FALSE END)"},
		{dClickHouse, "coalesce(a = b OR (a IS NULL AND b IS NULL), 0)", "NOT (coalesce(a = b OR (a IS NULL AND b IS NULL), 0))"},
		{dMySQL, "a <=> b", "NOT (a <=> b)"},
		{dMariaDB, "a <=> b", "NOT (a <=> b)"},
		{dSQLite, "a IS b", "a IS NOT b"},
	} {
		for _, from := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLite} {
			if from == dSQLite {
				wantTranspiled(t, prefix+"a IS NOT b", from, tc.to, prefix+tc.distinct)
				wantTranspiled(t, prefix+"a IS b", from, tc.to, prefix+tc.equal)
			} else {
				wantTranspiled(t, prefix+"a <=> b", from, tc.to, prefix+tc.equal)
			}
		}
	}
	wantTranspiled(t, "SELECT a <=> b FROM t JOIN u ON t.k <=> u.k", dMySQL, dClickHouse, "SELECT coalesce(a = b OR (a IS NULL AND b IS NULL), 0) FROM t INNER JOIN u ON isNotDistinctFrom(t.k, u.k)")
	wantTranspiled(t, "SELECT a IS b + 1 FROM t", dSQLite, dPostgres, "SELECT a IS NOT DISTINCT FROM b + 1 FROM t")
	wantTranspiled(t, "SELECT a IS NOT FALSE FROM t", dSQLite, dPostgres, "SELECT CASE WHEN NOT (a <> 0) THEN 1 ELSE 0 END = 0 FROM t")
	wantTranspiled(t, "SELECT a <=> NULL FROM t", dMySQL, dSQLServer, "SELECT CASE WHEN EXISTS (SELECT a INTERSECT SELECT NULL) THEN 1 ELSE 0 END FROM t")
	wantRefusal(t, "SELECT MAX(a) <=> 1 FROM t", dMariaDB, dSQLServer, "<=>")
	for _, to := range []keywords.SQLDialect{dClickHouse, dRedshift} {
		wantRefusal(t, "SELECT RAND() <=> 1", dMySQL, to, "<=>")
	}
}
