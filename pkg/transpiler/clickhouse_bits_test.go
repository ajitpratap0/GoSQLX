// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ClickHouse computes in the width of the operands: bitShiftLeft(1, 10) is 0.
func TestClickHouseBitWidth(t *testing.T) {
	for _, tc := range []struct {
		from      keywords.SQLDialect
		sql, want string
	}{
		{dPostgres, "1 << 10", "bitShiftLeft(toInt32(1), 10)"},
		{dPostgres, "9000000000 << 1", "bitShiftLeft(toInt64(9000000000), 1)"},
		{dPostgres, "a << 10", "bitShiftLeft(a, 10)"},
		{dPostgres, "CAST(a AS BIGINT) << 10", "bitShiftLeft(CAST(a AS BIGINT), 10)"},
		{dPostgres, "a & (1 << 9)", "bitAnd(a, (bitShiftLeft(toInt32(1), 9)))"},
		{dPostgres, "(a % 4) << 10", "bitShiftLeft(toInt64(a % 4), 10)"},
		{dPostgres, "(a & 1) << 10", "bitShiftLeft((bitAnd(a, toInt32(1))), 10)"},
		{dPostgres, "(1 | a) << 2", "bitShiftLeft((bitOr(toInt32(1), a)), 2)"},
		{dPostgres, "(a | b) << 2", "bitShiftLeft((bitOr(a, b)), 2)"},
		{dPostgres, "~(a | 1)", "bitNot((bitOr(a, 1)))"},
		{dSQLite, "(a | 1) << 40", "bitShiftLeft((bitOr(a, toInt64(1))), 40)"},
		{dPostgres, "~(300 >> 1)", "bitNot((bitShiftRight(toInt32(300), 1)))"},
		{dPostgres, "~1", "bitNot(toInt32(1))"},
		{dPostgres, "200 & -1", "bitAnd(toInt32(200), -1)"},
		{dPostgres, "5 & 3", "bitAnd(5, 3)"},
		{dSQLServer, "200 ^ -1", "bitXor(toInt32(200), -1)"},
		{dSQLite, "a << 40", "bitShiftLeft(toInt64(a), 40)"},
		{dMySQL, "a << 40 >> 2", "bitShiftRight(bitShiftLeft(toUInt64(a), 40), 2)"},
		{dMySQL, "-8 >> 1", "bitShiftRight(toUInt64(-8), 1)"},
		{dMySQL, "~a", "bitNot(toUInt64(a))"},
		{dMySQL, "7 ^ -1", "bitXor(toUInt64(7), toUInt64(-1))"},
		{dMySQL, "a & 1", "bitAnd(a, 1)"},
	} {
		wantTranspiled(t, "SELECT "+tc.sql+" FROM t", tc.from, dClickHouse, "SELECT "+tc.want+" FROM t")
	}
}
