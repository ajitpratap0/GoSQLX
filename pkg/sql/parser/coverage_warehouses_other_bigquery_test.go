// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestWarehouseBigQueryAggregateTails(t *testing.T) {
	const sql = "SELECT STRING_AGG(x, ',' LIMIT 2), ARRAY_AGG(x RESPECT NULLS ORDER BY y ASC LIMIT 5), ARRAY_AGG(DISTINCT x LIMIT 5), ANY_VALUE(x HAVING MIN y) FROM t"
	s := warehouseTree[*ast.SelectStatement](t, keywords.DialectBigQuery, sql)
	str := s.Columns[0].(*ast.FunctionCall)
	arr := s.Columns[1].(*ast.FunctionCall)
	distinct := s.Columns[2].(*ast.FunctionCall)
	any := s.Columns[3].(*ast.FunctionCall)
	if len(str.Arguments) != 2 || str.Extras.Limit.(*ast.LiteralValue).Value != "2" ||
		arr.Extras.NullsInside != "RESPECT NULLS" || !arr.OrderBy[0].ExplicitAsc ||
		arr.Extras.Limit.(*ast.LiteralValue).Value != "5" ||
		!distinct.Distinct || distinct.Extras.Limit == nil ||
		any.Extras.HavingKind != "MIN" || any.Extras.Having.(*ast.Identifier).Name != "y" {
		t.Fatalf("unexpected aggregate tails: %s", s.SQL())
	}
	rejectWarehouseForm(t, "SELECT STRING_AGG(x, ',' LIMIT 2) FROM t",
		keywords.DialectPostgreSQL, keywords.DialectRedshift, keywords.DialectSQLite, keywords.DialectDuckDB)
	rejectWarehouseForm(t, "SELECT ANY_VALUE(x HAVING MAX y) FROM t",
		keywords.DialectPostgreSQL, keywords.DialectDuckDB)
	rejectWarehouseForm(t, "SELECT SUM(x LIMIT 1) FROM t", keywords.DialectBigQuery)
}

func TestWarehouseBigQueryBitwisePrecedence(t *testing.T) {
	const sql = "SELECT a | b ^ c & d << 2, ~a ^ b + c FROM t"
	s := warehouseTree[*ast.SelectStatement](t, keywords.DialectBigQuery, sql)
	or := s.Columns[0].(*ast.BinaryExpression)
	xor := or.Right.(*ast.BinaryExpression)
	and := xor.Right.(*ast.BinaryExpression)
	shift := and.Right.(*ast.BinaryExpression)
	second := s.Columns[1].(*ast.BinaryExpression)
	if or.Operator != "|" || xor.Operator != "^" || !xor.BitwiseXor || and.Operator != "&" || shift.Operator != "<<" ||
		second.Left.(*ast.UnaryExpression).Operator != ast.PGBitwiseNot || second.Right.(*ast.BinaryExpression).Operator != "+" {
		t.Fatalf("unexpected bitwise precedence: %s", s.SQL())
	}
	rejectWarehouseForm(t, "SELECT a ^ b FROM t", keywords.DialectSQLite, keywords.DialectOracle)
}

func TestWarehouseBigQueryLiteralChunks(t *testing.T) {
	const sql = `SELECT 'foo' 'bar', r'a' "b", b'x' br'y' rb'z'`
	s := warehouseTree[*ast.SelectStatement](t, keywords.DialectBigQuery, sql)
	plain := s.Columns[0].(*ast.LiteralValue)
	raw := s.Columns[1].(*ast.LiteralValue)
	bytes := s.Columns[2].(*ast.LiteralValue)
	if plain.Value != "foobar" || raw.Value != "ab" || bytes.Value != "xyz" ||
		raw.DialectExtras().Pieces.BigQueryPrefixes[0] != "r" ||
		bytes.DialectExtras().Prefix != "b" || bytes.DialectExtras().Pieces.BigQueryPrefixes[1] != "br" ||
		bytes.DialectExtras().Pieces.BigQueryPrefixes[2] != "rb" {
		t.Fatalf("unexpected literal chunks: %s", s.SQL())
	}
	rejectWarehouseForm(t, "SELECT 'x' b'y'", keywords.DialectBigQuery)
	rejectWarehouseForm(t, "SELECT b'x' r'y'", keywords.DialectBigQuery)
	rejectWarehouseForm(t, "SELECT 'x'r'y'", keywords.DialectBigQuery)
	rejectWarehouseForm(t, "SELECT r'a' 'b'", keywords.DialectSQLite, keywords.DialectPostgreSQL, keywords.DialectRedshift)
}

func TestWarehouseBigQueryBacktickEscape(t *testing.T) {
	const sql = "SELECT q.`a\\`b` AS `x\\`y` FROM `t\\`1` AS q"
	s := warehouseTree[*ast.SelectStatement](t, keywords.DialectBigQuery, sql)
	col := s.Columns[0].(*ast.AliasedExpression)
	if col.Expr.(*ast.Identifier).Name != "a`b" || col.Alias != "x`y" || s.From[0].Name != "t`1" {
		t.Fatalf("incorrect escaped names: %s", s.SQL())
	}
	rejectWarehouseForm(t, sql, keywords.DialectMySQL, keywords.DialectPostgreSQL, keywords.DialectDuckDB)
}

func TestWarehouseBigQueryAnnotatedStruct(t *testing.T) {
	const sql = "CREATE TABLE t (a ARRAY<STRUCT<b ARRAY<STRUCT<c NUMERIC(10, 2) NOT NULL OPTIONS (description = 'nested')>> NOT NULL, d STRING COLLATE 'und:ci'>>)"
	s := warehouseTree[*ast.CreateTableStatement](t, keywords.DialectBigQuery, sql)
	outer := s.Columns[0].BigQueryType()
	first := outer.Element.Fields[0]
	inner := first.Type.Element.Fields[0]
	second := outer.Element.Fields[1]
	if first.Name.Name != "b" || !first.NotNull || inner.Name.Name != "c" || !inner.NotNull ||
		len(inner.Type.Parameters) != 2 || len(inner.Options) != 1 ||
		second.Collation.Value != "und:ci" {
		t.Fatalf("unexpected annotated type: %s", s.SQL())
	}
	rejectWarehouseForm(t, sql, keywords.DialectRedshift, keywords.DialectDuckDB, keywords.DialectPostgreSQL)
}
