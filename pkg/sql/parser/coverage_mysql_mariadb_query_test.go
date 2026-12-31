// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"context"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoverageMySQLTableQueryTree(t *testing.T) {
	const sql = "CREATE TABLE a TABLE b; INSERT INTO t TABLE u; SELECT 1 UNION TABLE t; (TABLE t) UNION (SELECT 1); VALUES ROW(1, 2), ROW(3, 4) INTO OUTFILE '/tmp/a.txt'"
	tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect("mysql"), gosqlx.WithStrict())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Release()
	stmts := tree.Raw().Statements
	ct := stmts[0].(*ast.CreateTableStatement)
	if table := ct.AsQuery.(*ast.TableQuery); table.Table.Name != "b" || !ct.OmitQueryAS || table.Standalone {
		t.Fatalf("CREATE TABLE query = %+v", table)
	}
	if table := stmts[1].(*ast.InsertStatement).Query.(*ast.TableQuery); table.Table.Name != "u" || table.Standalone {
		t.Fatalf("INSERT source = %+v", table)
	}
	if table := stmts[2].(*ast.SetOperation).Right.(*ast.TableQuery); table.Table.Name != "t" || table.Standalone {
		t.Fatalf("UNION TABLE = %+v", table)
	}
	set := stmts[3].(*ast.SetOperation)
	if !set.LeftParenthesized || !set.RightParenthesized || set.Left.(*ast.TableQuery).Table.Name != "t" {
		t.Fatalf("parenthesized TABLE = %+v", set)
	}
	values := stmts[4].(*ast.Values)
	if len(values.Rows) != 2 || !values.RowConstructor || values.Tail.Into.Kind != ast.SelectIntoOutfile ||
		values.Tail.Into.File.(*ast.LiteralValue).Value != "/tmp/a.txt" {
		t.Fatalf("VALUES ROW INTO OUTFILE = %+v", values)
	}
}

func TestCoverageMySQLMariaDBQueryTailsTree(t *testing.T) {
	const sql = "TABLE t ORDER BY a LIMIT 1 INTO OUTFILE '/tmp/a.txt'; (SELECT 1 UNION ALL (SELECT 2) ORDER BY 1 LIMIT 1) ORDER BY 1"
	for _, d := range []string{"mysql", "mariadb"} {
		t.Run(d, func(t *testing.T) {
			tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect(d), gosqlx.WithStrict())
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			stmts := tree.Raw().Statements
			table := stmts[0].(*ast.TableQuery)
			if !table.Standalone || table.Table.Name != "t" || len(table.Tail.OrderBy) != 1 || table.Tail.Limit == nil || table.Tail.Into.Kind != ast.SelectIntoOutfile {
				t.Fatalf("TABLE query = %+v", table)
			}
			outer := stmts[1].(*ast.ParenthesizedQuery)
			inner := outer.Body.(*ast.SetOperation)
			if len(outer.Tail.OrderBy) != 1 || outer.Tail.Limit != nil || !inner.All || !inner.RightParenthesized ||
				len(inner.Tail.OrderBy) != 1 || inner.Tail.Limit == nil || *inner.Tail.Limit != 1 {
				t.Fatalf("query tails = outer %+v, inner %+v", outer.Tail, inner.Tail)
			}
		})
	}
}

func TestCoverageMySQLMariaDBQueryRejection(t *testing.T) {
	for _, sql := range []string{
		"CREATE TABLE a TABLE b",
		"INSERT INTO t TABLE u",
		"SELECT 1 UNION TABLE t",
		"(TABLE t) UNION (SELECT 1)",
		"VALUES ROW(1, 2), ROW(3, 4) INTO OUTFILE '/tmp/a.txt'",
	} {
		coverageRejects(t, keywords.DialectMariaDB, sql)
		coverageRejects(t, keywords.DialectPostgreSQL, sql)
	}
	coverageRejects(t, keywords.DialectPostgreSQL, "TABLE t ORDER BY a LIMIT 1 INTO OUTFILE '/tmp/a.txt'")
	coverageRejects(t, keywords.DialectPostgreSQL, "(SELECT 1 UNION ALL (SELECT 2) ORDER BY 1 LIMIT 1) ORDER BY 1")
}
