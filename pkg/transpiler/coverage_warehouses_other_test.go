// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestWarehouseSyntaxRefusals(t *testing.T) {
	for _, tc := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{keywords.DialectDuckDB, dPostgres, "CREATE VIEW v WITH (a = 1) AS SELECT 1", "DuckDB CREATE VIEW WITH"},
		{keywords.DialectDuckDB, dBigQuery, "SELECT ARRAY_AGG(x ORDER BY ALL) FROM t", "ORDER BY ALL"},
		{dSQLite, dPostgres, "INSERT INTO t VALUES (1) ON CONFLICT (lower(a) COLLATE NOCASE ASC) DO NOTHING", "ON CONFLICT target ASC"},
		{dSQLite, dBigQuery, "INSERT INTO t VALUES (1) ON CONFLICT (a DESC) DO NOTHING", "ON CONFLICT target DESC"},
	} {
		out, err := Transpile(tc.sql, tc.from, tc.to)
		if err == nil || out != "" || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s to %s: want refusal naming %q, got %q, %v", tc.from, tc.to, tc.want, out, err)
		}
	}
}
