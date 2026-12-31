// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDistinctOnTargets(t *testing.T) {
	const sql = "SELECT DISTINCT ON (user_id) user_id, amount FROM orders ORDER BY user_id, ordered_on DESC"
	const start = "SELECT user_id, amount FROM (SELECT user_id, amount, ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY "
	const last = " FROM orders) distinct_on WHERE distinct_on_row = 1 ORDER BY "
	const rank = ") AS distinct_on_row, ordered_on AS distinct_on_sort"
	const userNull = "CASE WHEN user_id IS NULL THEN 1 ELSE 0 END"
	const dateNull = "CASE WHEN ordered_on IS NULL THEN 0 ELSE 1 END"
	const byCase = start + userNull + ", user_id, " + dateNull + ", ordered_on DESC) AS distinct_on_row, " + userNull + " AS distinct_on_sort, " + dateNull + " AS distinct_on_sort_2, ordered_on AS distinct_on_sort_3" + last + "distinct_on_sort, user_id, distinct_on_sort_2, distinct_on_sort_3 DESC"
	const byClause = start + "user_id NULLS LAST, ordered_on DESC NULLS FIRST" + rank + last + "user_id NULLS LAST, distinct_on_sort DESC NULLS FIRST"
	const plain = start + "user_id, ordered_on DESC" + rank + last + "user_id, distinct_on_sort DESC"
	for _, tc := range []struct {
		to   keywords.SQLDialect
		want string
	}{
		{pg, sql}, {ch, sql + " NULLS FIRST"}, {my, byCase}, {mar, byCase}, {ms, byCase},
		{sl, byClause}, {bq, byClause}, {ora, plain}, {sf, plain}, {rs, plain},
	} {
		wantTranspiled(t, sql, pg, tc.to, tc.want)
	}
}

func TestDistinctOnKeys(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"SELECT DISTINCT ON (a,b) a,b,n FROM t", "SELECT a, b, n FROM (SELECT a, b, n, ROW_NUMBER() OVER (PARTITION BY a, b ORDER BY a, b) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1"},
		{"SELECT DISTINCT ON (k) k, v FROM t ORDER BY k, v LIMIT 3 OFFSET 2", "SELECT k, v FROM (SELECT k, v, ROW_NUMBER() OVER (PARTITION BY k ORDER BY k, v) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1 ORDER BY k, v OFFSET 2 ROWS FETCH FIRST 3 ROWS ONLY"},
		{"SELECT DISTINCT ON (1) LOWER(k) AS key_name, v FROM t ORDER BY key_name, 2", "SELECT key_name, v FROM (SELECT LOWER(k) AS key_name, v, ROW_NUMBER() OVER (PARTITION BY LOWER(k) ORDER BY LOWER(k), v) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1 ORDER BY key_name, v"},
		{`SELECT DISTINCT ON ("Key") t."Key", t.v AS "Value" FROM t ORDER BY t."Key", t.v`, `SELECT "Key", "Value" FROM (SELECT t."Key", t.v AS "Value", ROW_NUMBER() OVER (PARTITION BY t."Key" ORDER BY t."Key", t.v) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1 ORDER BY "Key", "Value"`},
		{"SELECT DISTINCT ON (k) k, v AS distinct_on_row FROM t ORDER BY k, z", "SELECT k, distinct_on_row FROM (SELECT k, v AS distinct_on_row, ROW_NUMBER() OVER (PARTITION BY k ORDER BY k, z) AS distinct_on_row_2, z AS distinct_on_sort FROM t) distinct_on WHERE distinct_on_row_2 = 1 ORDER BY k, distinct_on_sort"},
		{"SELECT DISTINCT ON (a) a FROM t ORDER BY a, a+1", "SELECT a FROM (SELECT a, ROW_NUMBER() OVER (PARTITION BY a ORDER BY a, a + 1) AS distinct_on_row, a + 1 AS distinct_on_sort FROM t) distinct_on WHERE distinct_on_row = 1 ORDER BY a, distinct_on_sort"},
	} {
		wantTranspiled(t, tc.sql, pg, ora, tc.want)
	}
}

func TestDistinctOnSQLServerOrder(t *testing.T) {
	for _, tc := range []struct{ sql, want string }{
		{"SELECT DISTINCT ON (1) 1 AS k FROM t", "SELECT k FROM (SELECT 1 AS k, ROW_NUMBER() OVER (PARTITION BY 1 ORDER BY (SELECT NULL)) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1"},
		{"SELECT DISTINCT ON (k) k FROM t LIMIT 0 OFFSET 1", "SELECT TOP 0 k FROM (SELECT k, ROW_NUMBER() OVER (PARTITION BY k ORDER BY k) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1"},
		{"SELECT * FROM (SELECT DISTINCT ON (k) k FROM t ORDER BY k NULLS FIRST) x", "SELECT * FROM (SELECT k FROM (SELECT k, ROW_NUMBER() OVER (PARTITION BY k ORDER BY k) AS distinct_on_row FROM t) distinct_on WHERE distinct_on_row = 1 ORDER BY k OFFSET 0 ROWS) x"},
	} {
		wantTranspiled(t, tc.sql, pg, ms, tc.want)
	}
}

func TestDistinctOnRefusals(t *testing.T) {
	for _, tc := range []struct{ sql, hint string }{
		{"SELECT DISTINCT ON (k) * FROM t", "list the columns"},
		{"SELECT DISTINCT ON (k) t.* FROM t", "list the columns"},
		{"SELECT DISTINCT ON (k) k,v + 1 FROM t", "alias"},
		{"SELECT DISTINCT ON (k) k,v AS k FROM t", "alias"},
		{"SELECT DISTINCT ON (k) k FROM t GROUP BY k", "separate SELECT"},
		{"SELECT DISTINCT ON (k) k FROM t HAVING COUNT(*)>1", "separate SELECT"},
		{"SELECT DISTINCT ON (k) k FROM t UNION SELECT k FROM u", "set operation"},
		{"SELECT k FROM u UNION ALL SELECT DISTINCT ON (k) k FROM t", "set operation"},
		{"SELECT DISTINCT ON (k) k,ROW_NUMBER() OVER (ORDER BY v) AS rn FROM t", "separate SELECT"},
		{"SELECT DISTINCT ON (k) k FROM t ORDER BY k, RANK() OVER (ORDER BY v)", "separate SELECT"},
		{"SELECT DISTINCT ON (RANDOM()) k FROM t", "derived table"},
		{"SELECT DISTINCT ON (k) k FROM t ORDER BY k, RANDOM()", "repeatable"},
	} {
		for _, to := range []keywords.SQLDialect{my, mar, ms, sl, bq, ora, sf, rs} {
			e := wantRefusal(t, tc.sql, pg, to, "DISTINCT ON")
			if e != nil && (e.Pos.Line != 1 || !strings.Contains(e.Hint, tc.hint)) {
				t.Errorf("%s: missing position or hint %q in %v", tc.sql, tc.hint, e)
			}
		}
	}
}
