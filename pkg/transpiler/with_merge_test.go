// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTranspileWithMerge: a WITH clause before MERGE is carried between the
// engines that run it (PostgreSQL 15+, SQL Server) and refused for targets
// that reject it, instead of being dropped (#1049).
func TestTranspileWithMerge(t *testing.T) {
	const in = "WITH s AS (SELECT id FROM src) MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET x = 1"
	for _, pair := range [][2]keywords.SQLDialect{
		{keywords.DialectPostgreSQL, keywords.DialectSQLServer},
		{keywords.DialectSQLServer, keywords.DialectPostgreSQL},
		{keywords.DialectPostgreSQL, keywords.DialectPostgreSQL},
		{keywords.DialectSQLServer, keywords.DialectSQLServer},
		{keywords.DialectGeneric, keywords.DialectPostgreSQL},
	} {
		out, err := Transpile(in, pair[0], pair[1])
		if err != nil {
			t.Errorf("%s -> %s: %v", pair[0], pair[1], err)
			continue
		}
		if !strings.HasPrefix(out, "WITH s AS (SELECT id FROM src) MERGE INTO t") {
			t.Errorf("%s -> %s lost the WITH clause: %s", pair[0], pair[1], out)
		}
	}
	for _, to := range []keywords.SQLDialect{keywords.DialectOracle, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse} {
		if out, err := Transpile(in, keywords.DialectPostgreSQL, to); err == nil {
			t.Errorf("postgresql -> %s: want a refusal, got %q", to, out)
		}
	}
}
