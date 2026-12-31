// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestApplyTargets(t *testing.T) {
	const prefix = "SELECT c.Id, t.OrderId FROM dbo.Customers c "
	const body = "o.OrderId FROM dbo.Orders o WHERE o.CustomerId = c.Id ORDER BY "
	const key = "o.OrderDate DESC"
	const nulls = "CASE WHEN o.OrderDate IS NULL THEN 0 ELSE 1 END, "
	const outer = prefix + "OUTER APPLY (SELECT TOP (1) " + body + key + ") t"
	const cross = prefix + "CROSS APPLY (SELECT " + body + key + " FETCH FIRST 3 ROWS ONLY) t"
	const left = prefix + "LEFT JOIN LATERAL (SELECT " + body + key
	const lateral = prefix + "CROSS JOIN LATERAL (SELECT " + body
	for _, tc := range []struct {
		to         keywords.SQLDialect
		top, fetch string
	}{
		{pg, left + " NULLS LAST LIMIT 1) t ON TRUE", lateral + key + " FETCH FIRST 3 ROWS ONLY) t"},
		{sf, left + " NULLS LAST LIMIT 1) t ON TRUE", lateral + key + " FETCH FIRST 3 ROWS ONLY) t"},
		{my, left + " LIMIT 1) t ON TRUE", lateral + nulls + key + " LIMIT 3) t"},
		{ora, prefix + "OUTER APPLY (SELECT " + body + key + " NULLS LAST FETCH FIRST 1 ROW ONLY) t", cross},
		{ms, outer, prefix + "CROSS APPLY (SELECT " + body + nulls + key + " OFFSET 0 ROWS FETCH FIRST 3 ROWS ONLY) t"},
	} {
		wantTranspiled(t, outer, ms, tc.to, tc.top)
		wantTranspiled(t, cross, ora, tc.to, tc.fetch)
	}
	for _, to := range []keywords.SQLDialect{mar, sl, ch, rs, bq} {
		for _, tc := range []struct {
			sql  string
			from keywords.SQLDialect
			kind string
		}{
			{outer, ms, "OUTER APPLY"}, {cross, ora, "CROSS APPLY"},
			{"SELECT * FROM u CROSS JOIN LATERAL (SELECT d.a FROM d WHERE d.i = u.i LIMIT 3) x", pg, "LATERAL"},
		} {
			e := wantRefusal(t, tc.sql, tc.from, to, tc.kind)
			if e != nil && (!strings.Contains(e.Hint, "ROW_NUMBER()") || e.Pos.Column == 0 || to == rs && !strings.Contains(e.Construct, "Redshift") || to == bq && !strings.Contains(e.Construct, "BigQuery")) {
				t.Errorf("missing source position, target name or ranking hint in %v", e)
			}
		}
	}
}

func TestLateralToApply(t *testing.T) {
	const top = "SELECT u.id, o.* FROM users u CROSS JOIN LATERAL (SELECT * FROM orders WHERE user_id = u.id ORDER BY created_at DESC LIMIT 3) o"
	const total = "SELECT u.id, o.total FROM users u LEFT JOIN LATERAL (SELECT SUM(total) AS total FROM orders WHERE user_id = u.id) o ON true"
	wantTranspiled(t, top, pg, ora, "SELECT u.id, o.* FROM users u CROSS JOIN LATERAL (SELECT * FROM orders WHERE user_id = u.id ORDER BY created_at DESC FETCH FIRST 3 ROWS ONLY) o")
	wantTranspiled(t, total, pg, ora, strings.Replace(total, "ON true", "ON 1 = 1", 1))
	for _, tc := range []struct{ sql, want string }{
		{top, "SELECT u.id, o.* FROM users u CROSS APPLY (SELECT TOP 3 * FROM orders WHERE user_id = u.id ORDER BY CASE WHEN created_at IS NULL THEN 0 ELSE 1 END, created_at DESC) o"},
		{total, "SELECT u.id, o.total FROM users u OUTER APPLY (SELECT SUM(total) AS total FROM orders WHERE user_id = u.id) o"},
		{"SELECT * FROM u, LATERAL (SELECT x FROM t WHERE t.i=u.i) x", "SELECT * FROM u CROSS APPLY (SELECT x FROM t WHERE t.i = u.i) x"},
		{"SELECT * FROM t JOIN LATERAL (SELECT t.a AS n) x ON x.n > 0", "SELECT * FROM t CROSS APPLY (SELECT t.a AS n WHERE t.a > 0) x"},
		{"SELECT * FROM t JOIN LATERAL (SELECT * FROM d WHERE id = t.id) x ON x.a>0", "SELECT * FROM t CROSS APPLY (SELECT * FROM d WHERE id = t.id AND a > 0) x"},
		{"SELECT * FROM t JOIN LATERAL (SELECT d.a FROM d) x ON TRUE", "SELECT * FROM t CROSS APPLY (SELECT d.a FROM d) x"},
		{"SELECT * FROM t INNER JOIN LATERAL (SELECT d.a AS y FROM d WHERE d.i=t.i OR d.i=1) x ON x.y > 0", "SELECT * FROM t CROSS APPLY (SELECT d.a AS y FROM d WHERE (d.i = t.i OR d.i = 1) AND d.a > 0) x"},
		{"SELECT * FROM t LEFT JOIN LATERAL (SELECT d.a FROM d WHERE d.i=t.i ORDER BY d.a NULLS FIRST LIMIT 2) x ON x.a > 1", "SELECT * FROM t OUTER APPLY (SELECT * FROM (SELECT TOP 2 d.a FROM d WHERE d.i = t.i ORDER BY d.a) x WHERE x.a > 1) x"},
		{"SELECT * FROM t LEFT JOIN LATERAL (SELECT COUNT(*) AS n FROM d WHERE d.id=t.id) x ON x.n > 0", "SELECT * FROM t OUTER APPLY (SELECT * FROM (SELECT COUNT(*) AS n FROM d WHERE d.id = t.id) x WHERE x.n > 0) x"},
		{"SELECT * FROM t JOIN LATERAL (SELECT d.a, ROW_NUMBER() OVER (ORDER BY d.a NULLS FIRST) AS rn FROM d) x ON x.rn = 1", "SELECT * FROM t CROSS APPLY (SELECT * FROM (SELECT d.a, ROW_NUMBER() OVER (ORDER BY d.a) AS rn FROM d) x WHERE x.rn = 1) x"},
		{"SELECT * FROM t JOIN LATERAL (SELECT DISTINCT d.a FROM d) x ON x.a > 1", "SELECT * FROM t CROSS APPLY (SELECT * FROM (SELECT DISTINCT d.a FROM d) x WHERE x.a > 1) x"},
		{"SELECT * FROM t JOIN LATERAL (SELECT d.a FROM d GROUP BY d.a) x ON x.a > 1", "SELECT * FROM t CROSS APPLY (SELECT * FROM (SELECT d.a FROM d GROUP BY d.a) x WHERE x.a > 1) x"},
		{"SELECT * FROM t JOIN LATERAL (SELECT t.a FROM d t) x ON x.a = t.a", "SELECT * FROM t CROSS APPLY (SELECT * FROM (SELECT t.a FROM d t) x WHERE x.a = t.a) x"},
	} {
		wantTranspiled(t, tc.sql, pg, ms, tc.want)
	}
}

func TestIndependentApply(t *testing.T) {
	for _, to := range []keywords.SQLDialect{mar, sl, ch} {
		order, setting := "", ""
		if to == ch {
			order = " NULLS FIRST"
			setting = " SETTINGS join_use_nulls = 1"
		}
		const query = "(SELECT TOP (2) d.id FROM d ORDER BY d.id) b"
		derived := "(SELECT d.id FROM d ORDER BY d.id" + order + " LIMIT 2) b"
		wantTranspiled(t, "SELECT * FROM t CROSS APPLY "+query, ms, to, "SELECT * FROM t CROSS JOIN "+derived)
		wantTranspiled(t, "SELECT * FROM t OUTER APPLY "+query, ms, to, "SELECT * FROM t LEFT JOIN "+derived+" ON TRUE"+setting)
		wantTranspiled(t, "SELECT t.id FROM t, LATERAL (SELECT d.id FROM d) x", pg, to, "SELECT t.id FROM t CROSS JOIN (SELECT d.id FROM d) x")
		for _, body := range []string{"SELECT id FROM d", "SELECT t.id FROM d WHERE d.id = 2", "SELECT d.id FROM d WHERE i = 1", "SELECT d.id FROM d WHERE EXISTS (SELECT 1 FROM t)", "SELECT random() AS x"} {
			wantRefusal(t, "SELECT * FROM t CROSS JOIN LATERAL ("+body+") x", pg, to, "LATERAL")
		}
	}
}

func TestApplyTableFunctions(t *testing.T) {
	for _, tc := range []struct {
		sql, name string
		from      keywords.SQLDialect
	}{
		{"SELECT * FROM t CROSS APPLY STRING_SPLIT(t.s, ',') ss", "STRING_SPLIT", ms},
		{"SELECT * FROM t OUTER APPLY OPENJSON(t.doc) j", "OPENJSON", ms},
		{"SELECT * FROM t CROSS APPLY dbo.f(t.i) x", "dbo.f", ms},
		{"SELECT * FROM t CROSS APPLY t.doc.nodes('/n') x(n)", "nodes", ms},
		{"SELECT * FROM t, LATERAL f(t.x) x", "f()", pg},
		{"SELECT * FROM t JOIN LATERAL unnest(t.x) g ON true", "unnest", pg},
	} {
		for _, to := range []keywords.SQLDialect{pg, ms, my, mar, sl, ora, sf, ch, bq, rs} {
			if tc.from != to {
				wantRefusal(t, tc.sql, tc.from, to, tc.name)
			}
		}
	}
}
