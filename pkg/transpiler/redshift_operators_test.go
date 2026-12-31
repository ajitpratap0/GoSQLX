// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Redshift reads its bitwise operators and || from left to right, as
// PostgreSQL does.
func TestRedshiftOperatorOrder(t *testing.T) {
	for _, from := range []keywords.SQLDialect{dPostgres, dRedshift} {
		for _, tc := range []struct {
			to        keywords.SQLDialect
			sql, want string
		}{
			{dMySQL, "5 # 3 << 1", "(5 ^ 3) << 1"},
			{dMySQL, "1 | 6 # 3", "(1 | 6) ^ 3"},
			{dMySQL, "1 | 6 & 3", "(1 | 6) & 3"},
			{dMySQL, "1 & 6 + 3", "1 & 6 + 3"},
			{dClickHouse, "5 # 3 << 1", "bitShiftLeft(bitXor(toInt32(5), 3), 1)"},
			{dSnowflake, "1 | 6 & 3", "BITAND(BITOR(1, 6), 3)"},
			{dSQLite, "a & b || 'x'", "(a & b) || 'x'"},
		} {
			wantTranspiled(t, "SELECT "+tc.sql+" FROM t", from, tc.to, "SELECT "+tc.want+" FROM t")
		}
	}
	wantTranspiled(t, "SELECT 1 | 6 & 3, (1 | 6) & 3 FROM t", dMySQL, dRedshift, "SELECT 1 | (6 & 3), (1 | 6) & 3 FROM t")
}
