// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestGroupPositions(t *testing.T) {
	for _, to := range []keywords.SQLDialect{ms, ora} {
		for _, tc := range []struct{ sql, want string }{
			{"SELECT a AS b, x+1 AS y, SUM(v) FROM t GROUP BY 1,2", "SELECT a AS b, x + 1 AS y, SUM(v) FROM t GROUP BY a, x + 1"},
			{"SELECT 3 AS c, a, COUNT(*) FROM t GROUP BY 1,2", "SELECT 3 AS c, a, COUNT(*) FROM t GROUP BY a"},
			{"SELECT 'x', a, COUNT(*) FROM t GROUP BY a,1", "SELECT 'x', a, COUNT(*) FROM t GROUP BY a"},
			{"SELECT * FROM (SELECT lower(a) AS l, COUNT(*) AS n FROM t GROUP BY 1) x", "SELECT * FROM (SELECT lower(a) AS l, COUNT(*) AS n FROM t GROUP BY lower(a)) x"},
		} {
			wantTranspiled(t, tc.sql, pg, to, tc.want)
		}
		for _, sql := range []string{
			"SELECT 3, COUNT(*) FROM t GROUP BY 1", "SELECT 1, 2 FROM t GROUP BY 1, 2",
			"SELECT SUM(v) FROM t GROUP BY 1", "SELECT ABS(SUM(v)) FROM t GROUP BY 1",
			"SELECT ROW_NUMBER() OVER (ORDER BY v) AS n FROM t GROUP BY 1",
			"SELECT RANDOM() FROM t GROUP BY 1", `SELECT "UPPER"(a) FROM t GROUP BY 1`,
			"SELECT a FROM t GROUP BY 0", "SELECT a FROM t GROUP BY 2", "SELECT *, a FROM t GROUP BY 2",
			"SELECT a FROM t GROUP BY ROLLUP(1)", "SELECT a FROM t GROUP BY CUBE(1)", "SELECT a FROM t GROUP BY GROUPING SETS ((1),())",
		} {
			wantRefusal(t, sql, pg, to, "GROUP BY position")
		}
	}
	const month = "SELECT TO_CHAR(d, 'YYYY-MM') AS ym, SUM(total) FROM orders GROUP BY "
	wantTranspiled(t, month+"1", pg, ora, month+"TO_CHAR(d, 'YYYY-MM')")
	wantRefusal(t, month+"1", pg, ms, "TO_CHAR")
	for _, to := range []keywords.SQLDialect{my, mar, sl, sf, bq, rs, ch} {
		const sql = "SELECT a, SUM(v) FROM t GROUP BY 1"
		wantTranspiled(t, sql, pg, to, sql)
	}
}
