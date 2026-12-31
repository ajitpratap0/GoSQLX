// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler_test

import (
	"errors"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler"
)

// Statements both dialects accept but read differently. An empty want means
// the pair is refused.
func TestMeaningChanges(t *testing.T) {
	const (
		my = keywords.DialectMySQL
		ma = keywords.DialectMariaDB
		pg = keywords.DialectPostgreSQL
		lt = keywords.DialectSQLite
		ms = keywords.DialectSQLServer
		or = keywords.DialectOracle
		sf = keywords.DialectSnowflake
		ch = keywords.DialectClickHouse
		rs = keywords.DialectRedshift
		bq = keywords.DialectBigQuery
	)
	type tc struct {
		from, to  keywords.SQLDialect
		sql, want string
	}
	run := func(name string, cases []tc) {
		t.Run(name, func(t *testing.T) {
			for _, c := range cases {
				got, err := transpiler.Transpile(c.sql, c.from, c.to)
				if c.want == "" {
					var uc *transpiler.UnsupportedConstructError
					if !errors.As(err, &uc) || uc.Hint == "" {
						t.Errorf("%s -> %s %q: got %q, %v; want a refusal with a hint", c.from, c.to, c.sql, got, err)
					}
					continue
				}
				if err != nil || got != c.want {
					t.Errorf("%s -> %s %q:\n got  %q, %v\n want %q", c.from, c.to, c.sql, got, err, c.want)
				}
			}
		})
	}

	run("isnull", []tc{
		{my, lt, "SELECT ISNULL(a OR b), ISNULL(NOT a), ISNULL(a = b), ISNULL(a + b) FROM t",
			"SELECT (a OR b) IS NULL, (NOT a) IS NULL, (a = b) IS NULL, a + b IS NULL FROM t"},
		{ma, lt, "SELECT ISNULL(a BETWEEN 1 AND 2), ISNULL(a IN (1)) FROM t",
			"SELECT (a BETWEEN 1 AND 2) IS NULL, (a IN (1)) IS NULL FROM t"},
		{ch, lt, "SELECT ISNULL(a AND b) FROM t", "SELECT (a AND b) IS NULL FROM t"},
	})

	run("clickhouse alias operand", []tc{
		{ch, pg, "SELECT a OR b AS x, NOT x, x = 1, x AND c, x IS NULL, x IN (1) FROM t",
			"SELECT a OR b AS x, NOT (a OR b), (a OR b) = 1, (a OR b) AND c, (a OR b) IS NULL, (a OR b) IN (1) FROM t"},
		{ch, pg, "SELECT a + b AS x, -x, x * 2 FROM t", "SELECT a + b AS x, -(a + b), (a + b) * 2 FROM t"},
	})

	const join = " FROM orders o INNER JOIN c ON c.id = o.cid WHERE c.vip = 1"
	run("repeated target", []tc{
		{ms, pg, "UPDATE orders SET s = 1" + join, "UPDATE orders o SET s = 1 FROM c WHERE c.id = o.cid AND c.vip = 1"},
		{ms, lt, "UPDATE o SET s = 1" + join, "UPDATE orders AS o SET s = 1 FROM c WHERE c.id = o.cid AND c.vip = 1"},
		{ms, sf, "UPDATE orders SET s = 1 FROM orders AS o", "UPDATE orders o SET s = 1"},
		{ms, rs, "UPDATE dbo.orders SET s = 1" + join, "UPDATE dbo.orders o SET s = 1 FROM c WHERE c.id = o.cid AND c.vip = 1"},
		{ms, sf, "DELETE o" + join, "DELETE FROM orders o USING c WHERE c.id = o.cid AND c.vip = 1"},
		{ms, pg, "DELETE FROM orders" + join, "DELETE FROM orders o USING c WHERE c.id = o.cid AND c.vip = 1"},
		{pg, ms, "UPDATE t SET a = o.b FROM t o WHERE t.id = o.pid", ""},
		{ms, pg, "UPDATE orders SET s = 1 FROM c WHERE c.id = orders.cid",
			"UPDATE orders SET s = 1 FROM c WHERE c.id = orders.cid"},
		{pg, ms, "UPDATE t SET a = u.b FROM u WHERE t.id = u.id", "UPDATE t SET a = u.b FROM u WHERE t.id = u.id"},
		{pg, sf, "UPDATE t SET a = o.b FROM t o WHERE t.id = o.pid", "UPDATE t SET a = o.b FROM t o WHERE t.id = o.pid"},
		{ms, my, "DELETE o FROM orders o INNER JOIN c ON c.id = o.cid", "DELETE o FROM orders o INNER JOIN c ON c.id = o.cid"},
	})

	run("assignment order", []tc{
		{my, pg, "UPDATE t SET a = b, b = a", ""},
		{pg, my, "UPDATE t SET a = b, b = a", ""},
		{lt, ma, "UPDATE t SET a = 1, b = t.a + 1", ""},
		{ma, ms, "UPDATE t SET a = a + 1, b = a", ""},
		{my, pg, "UPDATE t SET a = a + 1, b = 2", "UPDATE t SET a = a + 1, b = 2"},
		{pg, my, "UPDATE t SET a = b, b = 2", "UPDATE t SET a = b, b = 2"},
		{my, ma, "UPDATE t SET a = b, b = a", "UPDATE t SET a = b, b = a"},
	})

	const call = "SELECT REGEXP_REPLACE(a, 'x', 'y') FROM t"
	pgCall := func(rest string) string { return "SELECT REGEXP_REPLACE(a, 'x', 'y'" + rest + ") FROM t" }
	run("regexp_replace", []tc{
		{my, pg, call, pgCall(", 'g'")},
		{ma, pg, call, pgCall(", 'g'")},
		{or, pg, call, pgCall(", 'g'")},
		{sf, pg, call, pgCall(", 'g'")},
		{rs, pg, call, pgCall(", 'g'")},
		{bq, pg, call, pgCall(", 'g'")},
		{sf, pg, pgCall(", 1, 0, 'i'"), pgCall(", 'gi'")},
		{or, pg, pgCall(", 1, 1"), call},
		{or, pg, pgCall(", 2"), ""},
		// MySQL's default collations ignore case, so it is told to match it.
		{pg, my, call, pgCall(", 1, 1, 'c'")},
		{pg, my, pgCall(", 'g'"), pgCall(", 1, 0, 'c'")},
		{bq, my, call, pgCall(", 1, 0, 'c'")},
		{or, my, call, pgCall(", 1, 0, 'c'")},
		{sf, my, pgCall(", 2"), pgCall(", 2, 0, 'c'")},
		{ms, my, pgCall(", 2, 1"), pgCall(", 2, 1, 'c'")},
		{or, my, pgCall(", 1, 0, 'i'"), pgCall(", 1, 0, 'i'")},
		{ma, my, call, call},
		{my, or, call, call},
		{pg, or, call, pgCall(", 1, 1")},
		{pg, sf, call, pgCall(", 1, 1")},
		{pg, ms, call, pgCall(", 1, 1")},
		{pg, ch, call, "SELECT replaceRegexpOne(a, 'x', 'y') FROM t"},
		{pg, ma, call, ""},
		{pg, rs, call, ""},
		{pg, bq, call, ""},
		{pg, ma, pgCall(", 'g'"), call},
		{pg, my, pgCall(", 'gi'"), pgCall(", 1, 0, 'i'")},
		{pg, rs, pgCall(", 'gi'"), pgCall(", 1, 'i'")},
		{pg, my, pgCall(", 'gm'"), ""},
		{pg, ch, pgCall(", 'gi'"), ""},
		{my, pg, "SELECT REGEXP_REPLACE(a, '(x)', '$1') FROM t", ""},
		{pg, my, `SELECT REGEXP_REPLACE(a, '(x)', '\1', 'g') FROM t`, ""},
		{ms, pg, "SELECT REGEXP_REPLACE(a, 'x', '<&>') FROM t", ""},
		{or, pg, `SELECT REGEXP_REPLACE(a, '(x)', '\1') FROM t`, `SELECT REGEXP_REPLACE(a, '(x)', '\1', 'g') FROM t`},
	})

	run("greatest and least", []tc{
		{my, pg, "SELECT GREATEST(a, b) FROM t",
			"SELECT CASE WHEN a IS NULL OR b IS NULL THEN NULL ELSE GREATEST(a, b) END FROM t"},
		{sf, ms, "SELECT LEAST(a, 1) FROM t", "SELECT CASE WHEN a IS NULL THEN NULL ELSE LEAST(a, 1) END FROM t"},
		{pg, my, "SELECT LEAST(a, b, 3) FROM t",
			"SELECT LEAST(COALESCE(a, b, 3), COALESCE(b, 3, a), 3) FROM t"},
		{my, pg, "SELECT GREATEST(1, 2), LEAST(COALESCE(a, 0), 5) FROM t",
			"SELECT GREATEST(1, 2), LEAST(COALESCE(a, 0), 5) FROM t"},
		{my, sf, "SELECT GREATEST(a, b) FROM t", "SELECT GREATEST(a, b) FROM t"},
		{pg, ch, "SELECT GREATEST(a, b) FROM t", "SELECT GREATEST(a, b) FROM t"},
		{my, pg, "SELECT GREATEST(SUM(x), 0), LEAST(COUNT(*), 10) FROM t",
			"SELECT CASE WHEN SUM(x) IS NULL THEN NULL ELSE GREATEST(SUM(x), 0) END, LEAST(COUNT(*), 10) FROM t"},
		{my, pg, "SELECT GREATEST(SUM(x) OVER (), 0) FROM t", ""},
		{my, pg, "SELECT GREATEST(ROUND(RAND()), 0) FROM t", ""},
		{my, pg, "SELECT GREATEST(a, f(b)) FROM t", ""},
		{my, pg, "SELECT GREATEST(a, ?) FROM t", ""},
		{my, pg, "SELECT GREATEST(a, (SELECT 1)) FROM t", ""},
		{my, pg, "SELECT GREATEST(a, b, c, d, e, f, g, h, i) FROM t", ""},
	})

	run("anti-join", []tc{
		{pg, ch, "SELECT 1 FROM a LEFT JOIN b ON a.id = b.id WHERE b.id IS NULL", ""},
		{my, ch, "SELECT 1 FROM a LEFT JOIN b x ON a.id = x.id WHERE a.v > 1 AND (x.id IS NULL)", ""},
		{pg, ch, "SELECT 1 FROM a LEFT JOIN b ON a.id = b.id WHERE a.id IS NULL",
			"SELECT 1 FROM a LEFT JOIN b ON a.id = b.id WHERE a.id IS NULL"},
	})
}
