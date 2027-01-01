// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestClickHouseWarehouseSyntaxErrors(t *testing.T) {
	checkWarehouseSyntaxErrors(t, keywords.DialectClickHouse, []warehouseSyntaxCase{
		{"materialized view refresh period", "CREATE MATERIALIZED VIEW mv REFRESH EVERY many HOUR TO dst AS SELECT id FROM t", "expected refresh period,", 1, 43},
		{"describe query closing parenthesis", "DESCRIBE (SELECT 1;", "expected ) after query,", 1, 19},
		{"describe function name", "DESCRIBE 123(10)", "expected identifier,", 1, 10},
		{"describe function argument", "DESCRIBE numbers(,)", "unexpected token: COMMA (',')", 1, 18},
		{"insert wildcard modifier", "INSERT INTO t (* EXCEPT ()) SELECT * FROM src", "expected column name,", 1, 26},
		{"insert wildcard closing parenthesis", "INSERT INTO t (* EXCEPT id SELECT * FROM src", "expected ) after wildcard,", 1, 28},
		{"infile compression string", "INSERT INTO t FROM INFILE 'data.csv.gz' COMPRESSION 123 FORMAT CSV", "expected compression method,", 1, 53},
		{"infile format name", "INSERT INTO t FROM INFILE 'data.csv' FORMAT 123", "expected format name after FORMAT,", 1, 45},
	})
}

func TestClickHouseWarehousePasteJoinSubquery(t *testing.T) {
	const sql = "SELECT * FROM lhs PASTE JOIN (SELECT rhs.id FROM rhs INNER JOIN dim ON rhs.id = dim.id) r"
	stmt := parseWarehouseStatement[*ast.SelectStatement](t, keywords.DialectClickHouse, sql)
	if len(stmt.From) != 1 || stmt.From[0].Name != "lhs" || stmt.From[0].Alias != "" || len(stmt.Joins) != 1 {
		t.Fatalf("expected lhs with one join, got sources %#v and joins %#v", stmt.From, stmt.Joins)
	}
	join := stmt.Joins[0]
	subquery := join.Right.Subquery
	if join.Type != "PASTE" || join.Condition != nil || join.Right.Alias != "r" || subquery == nil ||
		len(subquery.Joins) != 1 {
		t.Fatalf("expected a PASTE JOIN to a subquery with its own join, got %#v", join)
	}
	condition, ok := subquery.Joins[0].Condition.(*ast.BinaryExpression)
	if !ok || condition.Operator != "=" {
		t.Fatalf("expected an equality inside the subquery, got %#v", subquery.Joins[0].Condition)
	}
	left, leftOK := condition.Left.(*ast.Identifier)
	right, rightOK := condition.Right.(*ast.Identifier)
	if !leftOK || left.Table != "rhs" || left.Name != "id" || !rightOK || right.Table != "dim" || right.Name != "id" {
		t.Fatalf("expected rhs.id = dim.id inside the subquery, got %#v", condition)
	}
}
