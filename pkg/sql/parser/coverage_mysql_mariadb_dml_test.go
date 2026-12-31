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

func TestCoverageMySQLMariaDBWriteTree(t *testing.T) {
	const sql = "INSERT INTO t VALUE (1); INSERT INTO t (t.a,t.b) SELECT 1,2; INSERT INTO t SET a := 1, b = DEFAULT; REPLACE LOW_PRIORITY INTO t PARTITION (p0) VALUE (1); DELETE FROM t1, t2.* USING t1 JOIN t2 ON t1.a=t2.a; UPDATE t FORCE KEY FOR JOIN (i) SET a=1"
	for _, d := range []string{"mysql", "mariadb"} {
		t.Run(d, func(t *testing.T) {
			tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect(d), gosqlx.WithStrict())
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			stmts := tree.Raw().Statements
			i := stmts[0].(*ast.InsertStatement)
			if i.Extras == nil || !i.Extras.SingularValue || len(i.Values) != 1 {
				t.Fatalf("INSERT VALUE = %+v", i)
			}
			if col := stmts[1].(*ast.InsertStatement).Columns[0].(*ast.Identifier); col.Table != "t" || col.Name != "a" {
				t.Fatalf("qualified column = %+v", col)
			}
			x := stmts[2].(*ast.InsertStatement).Extras
			if x == nil || ast.InsertSetOperator(x.SetColons, 0) != ":=" || ast.InsertSetOperator(x.SetColons, 1) != "=" {
				t.Fatalf("INSERT SET extras = %+v", x)
			}
			r := stmts[3].(*ast.MySQLReplaceStatement)
			if r.Modifier != "LOW_PRIORITY" || !r.SingularValue || len(r.Partitions) != 1 || r.Partitions[0].Name != "p0" {
				t.Fatalf("REPLACE = %+v", r)
			}
			del := stmts[4].(*ast.DeleteStatement)
			if del.TableName != "t1" || del.Extras.HasTargetStar(0) || !del.Extras.HasTargetStar(1) || del.Extras.Tables[0].Name != "t2" {
				t.Fatalf("DELETE targets = %+v", del.Extras)
			}
			u := stmts[5].(*ast.UpdateStatement)
			hints := u.Extras.FirstIndexHints()
			if len(hints) != 1 || hints[0].Action != "FORCE" || hints[0].Keyword != "KEY" || hints[0].For != "JOIN" || hints[0].Names[0] != "i" {
				t.Fatalf("UPDATE hints = %+v", hints)
			}
		})
	}
}

func TestCoverageMySQLMariaDBWriteRejection(t *testing.T) {
	for _, sql := range []string{
		"INSERT INTO t VALUE (1)",
		"INSERT INTO t SET a := 1",
		"DELETE FROM t.*, u USING t JOIN u ON t.a = u.a",
		"UPDATE t USE INDEX (i) SET a = 1",
	} {
		coverageRejects(t, keywords.DialectPostgreSQL, sql)
	}
	for _, sql := range []string{
		"INSERT INTO t (t.a) SELECT 1",
		"REPLACE LOW_PRIORITY INTO t SET a = 1",
		"REPLACE INTO t PARTITION (p0) VALUES (1)",
	} {
		coverageRejects(t, keywords.DialectSQLite, sql)
	}
	coverageRejects(t, keywords.DialectMySQL, "DELETE FROM t.* WHERE a = 1")
}
