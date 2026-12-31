// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestDMLJoins(t *testing.T) {
	const products = "UPDATE products p JOIN categories c ON c.id = p.category_id SET p.active = 0 WHERE c.archived = 1"
	const normal = "UPDATE products p SET active = 0 FROM categories c WHERE c.id = p.category_id AND c.archived = 1"
	const del = "DELETE o FROM orders o JOIN users u ON u.id = o.user_id WHERE u.active = 0"
	const using = "DELETE FROM orders o USING users u WHERE u.id = o.user_id AND u.active = 0"
	const exists = " WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = o.user_id AND u.active = 0)"
	const derived = "UPDATE users SET name = v.name FROM (SELECT 1 AS id, 'a' AS name) v WHERE v.id = users.id"
	for _, c := range []struct {
		from, to  keywords.SQLDialect
		sql, want string
	}{
		{ms, my, "UPDATE t SET x = u.x FROM u WHERE t.i = u.i", "UPDATE t INNER JOIN u ON t.i = u.i SET t.x = u.x"},
		{dRedshift, ms, "UPDATE t a SET x = b.y FROM u b WHERE b.i = a.i", "UPDATE a SET x = b.y FROM t a INNER JOIN u b ON b.i = a.i"},
		{sl, my, "UPDATE t SET x = u.x FROM u", "UPDATE t CROSS JOIN u SET t.x = u.x"},
		{my, ms, "UPDATE t a LEFT JOIN u b ON a.i = b.i SET a.x = b.y", "UPDATE a SET x = b.y FROM t a LEFT JOIN u b ON a.i = b.i"},
		{ms, pg, "UPDATE a SET x = b.y FROM u b JOIN t a ON a.i = b.i", "UPDATE t a SET x = b.y FROM u b WHERE a.i = b.i"},
		{pg, sl, "UPDATE t SET x = u.x FROM u JOIN v ON v.i = u.i WHERE t.j = u.j", "UPDATE t SET x = u.x FROM u, v WHERE v.i = u.i AND t.j = u.j"},
		{my, pg, "WITH changed AS (UPDATE t JOIN u ON t.id = u.id SET t.x = u.x RETURNING t.id) SELECT id FROM changed", "WITH changed AS (UPDATE t SET x = u.x FROM u WHERE t.id = u.id RETURNING t.id) SELECT id FROM changed"},
		{my, pg, "DELETE a FROM t a LEFT JOIN u ON a.i = u.i WHERE u.i IS NULL", "DELETE FROM t a WHERE NOT EXISTS (SELECT 1 FROM u WHERE a.i = u.i)"},
		{my, pg, products, normal}, {mar, sf, products, normal}, {my, dRedshift, products, normal},
		{my, sl, products, "UPDATE products AS p SET active = 0 FROM categories c WHERE c.id = p.category_id AND c.archived = 1"},
		{my, ms, products, "UPDATE p SET active = 0 FROM products p INNER JOIN categories c ON c.id = p.category_id WHERE c.archived = 1"},
		{pg, my, normal, "UPDATE products p INNER JOIN categories c ON c.id = p.category_id SET p.active = 0 WHERE c.archived = 1"},
		{my, pg, "UPDATE target t INNER JOIN source s ON s.id = t.id SET t.a = s.a, t.b = s.b WHERE t.a <> s.a OR t.b <> s.b", "UPDATE target t SET a = s.a, b = s.b FROM source s WHERE s.id = t.id AND (t.a <> s.a OR t.b <> s.b)"},
		{ms, pg, "UPDATE o SET Status = N'x' FROM dbo.Orders o JOIN dbo.Customers c ON c.Id = o.CustomerId WHERE c.Country = N'US'", "UPDATE dbo.Orders o SET Status = N'x' FROM dbo.Customers c WHERE c.Id = o.CustomerId AND c.Country = N'US'"},
		{my, pg, "UPDATE t, u SET t.x = u.x WHERE t.id = u.id", "UPDATE t SET x = u.x FROM u WHERE t.id = u.id"},
		{my, pg, "UPDATE a JOIN b ON a.i = b.i OR a.j = b.j JOIN c ON b.k = c.k SET a.x = c.x WHERE a.y = 2", "UPDATE a SET x = c.x FROM b, c WHERE (a.i = b.i OR a.j = b.j) AND b.k = c.k AND a.y = 2"},
		{ms, mar, "UPDATE a SET x = b.y FROM t a LEFT JOIN u b ON a.i = b.i", "UPDATE t a LEFT JOIN u b ON a.i = b.i SET a.x = b.y"},
		{my, ms, "DELETE a FROM t a LEFT JOIN u ON a.i = u.i WHERE u.i IS NULL", "DELETE a FROM t a LEFT JOIN u ON a.i = u.i WHERE u.i IS NULL"},
		{my, pg, del, using}, {ms, dRedshift, del, using}, {mar, sf, del, using},
		{my, sl, del, "DELETE FROM orders AS o" + exists}, {ms, ora, del, "DELETE FROM orders o" + exists}, {pg, dBigQuery, using, "DELETE FROM orders o" + exists},
		{my, pg, "DELETE FROM o USING orders o JOIN users u ON u.id = o.user_id WHERE u.active = 0", using},
		{pg, ms, using, "DELETE o FROM orders o INNER JOIN users u ON u.id = o.user_id WHERE u.active = 0"},
		{sf, mar, using, "DELETE o FROM orders o INNER JOIN users u ON u.id = o.user_id WHERE u.active = 0"},
		{pg, sl, "DELETE FROM t USING (SELECT 1 AS k) b WHERE id = b.k", "DELETE FROM t WHERE EXISTS (SELECT 1 FROM (SELECT 1 AS k) b WHERE id = b.k)"},
		{pg, dBigQuery, derived, derived},
		{pg, ora, derived, "MERGE INTO users USING (SELECT 1 AS id, 'a' AS name FROM DUAL) v ON (v.id = users.id) WHEN MATCHED THEN UPDATE SET name = v.name"},
		{pg, my, derived, "UPDATE users INNER JOIN (SELECT 1 AS id, 'a' AS name) v ON v.id = users.id SET users.name = v.name"},
	} {
		wantTranspiled(t, c.sql, c.from, c.to, c.want)
	}
}

func TestDMLJoinRefusals(t *testing.T) {
	const joined = "UPDATE t JOIN u ON t.i = u.i SET t.x = u.x"
	for _, c := range []struct {
		from, to  keywords.SQLDialect
		sql, what string
	}{
		{my, pg, "UPDATE t SET u.x = 1", "SET u.x"},
		{pg, my, "UPDATE t SET x = u.x FROM u JOIN v ON k = v.i WHERE t.i = u.i", "unqualified column k"},
		{my, sl, "UPDATE t JOIN u ON t.i = u.i SET t.a = 1, t.b = t.a", "after assigning"},
		{ms, pg, "DELETE a FROM t a RIGHT JOIN u ON a.id = u.id", "RIGHT JOIN"},
		{my, pg, "DELETE a FROM t b JOIN u ON b.id = u.id", "missing from FROM"},
		{pg, sf, "WITH changed AS (DELETE FROM t RETURNING id) SELECT id FROM changed", "inside WITH"},
		{pg, ora, "UPDATE t SET x = v.s FROM (SELECT '' AS s) v", "empty string"},
		{pg, dBigQuery, "WITH changed AS (DELETE FROM t RETURNING id) SELECT id FROM changed", "inside WITH"},
		{my, ora, joined, "UPDATE ... JOIN"}, {my, dBigQuery, joined, "UPDATE ... JOIN"}, {my, ch, joined, "UPDATE ... JOIN"},
		{my, ch, "DELETE a FROM t a JOIN u ON a.id = u.id", "DELETE"},
		{my, pg, "UPDATE t JOIN u ON t.i = u.i SET t.x = u.x, u.x = 1", "SET u.x"},
		{my, ms, "UPDATE t, u SET u.a = 1", "SET u.a"},
		{my, pg, "UPDATE t JOIN u ON t.i = u.i SET x = 1", "SET x"},
		{my, pg, "DELETE t,u FROM t JOIN u ON t.i = u.i", "multiple tables"},
		{mar, sl, "DELETE FROM t,u USING t JOIN u ON t.i = u.i", "multiple tables"},
		{ms, sl, "UPDATE a SET x = u.x FROM t a LEFT JOIN u ON a.i = u.i", "LEFT JOIN"},
		{pg, sl, "DELETE FROM t USING u WHERE t.i = u.i AND active = 0", "unqualified column active"},
		{my, ora, "DELETE t FROM t JOIN u ON id = u.i", "unqualified column id"},
		{my, sf, "UPDATE t JOIN u USING (id) SET t.x = u.x", "USING"},
		{ms, pg, "UPDATE t SET x = 1 FROM t a JOIN t b ON a.i = b.i", "named again"},
		{pg, ora, "UPDATE t SET i = s.k FROM (SELECT 1 AS k) s WHERE t.i = s.k", "assigning join column"},
	} {
		if e := wantRefusal(t, c.sql, c.from, c.to, c.what); e != nil && (e.Hint == "" || e.Pos.Line == 0) {
			t.Errorf("missing hint or position for %s", c.sql)
		}
	}
}

func TestDMLFastPath(t *testing.T) {
	for _, stmt := range []ast.Statement{&ast.SelectStatement{}, &ast.InsertStatement{}, &ast.UpdateStatement{Assignments: []ast.UpdateExpression{{Column: &ast.Identifier{Name: "x"}}}}, &ast.DeleteStatement{}} {
		if n := testing.AllocsPerRun(100, func() {
			r := refusals{to: pg}
			translateDML(stmt, my, pg, 0, &r)
		}); n != 0 {
			t.Errorf("%T allocated %g times", stmt, n)
		}
	}
}
