// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestUpdateFormsRows(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dPostgres, dSQLite, dSnowflake, dOracle} {
		for _, to := range []keywords.SQLDialect{dMySQL, dMariaDB, dSQLServer, dClickHouse, dRedshift, dBigQuery} {
			wantTranspiled(t, "UPDATE t SET z = 0, (a, b) = (x, y + 1), c = 2 WHERE id = 1", from, to, "UPDATE t SET z = 0, a = x, b = y + 1, c = 2 WHERE id = 1")
			wantRefusal(t, "UPDATE t SET (a, b) = (SELECT x, y FROM u)", from, to, "SET (a, b)")
			if mysqlFamily(to) {
				wantRefusal(t, "UPDATE t SET (a, b) = (b, a)", from, to, "UPDATE SET that reads a after assigning it")
				wantRefusal(t, "UPDATE t SET z = 0, (a, b) = (x, z)", from, to, "reads z")
			}
		}
	}
}
