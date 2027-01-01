// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoveragePostgreSQLOperatorClassTree(t *testing.T) {
	tree := parseCoveragePostgres(t, `CREATE INDEX i ON t USING brin (a pg_catalog.int4_bloom_ops(false_positive_rate = 0.05));
CREATE TABLE t (a int, b text) PARTITION BY RANGE (a int4_ops, lower(b) COLLATE "C" text_ops);
INSERT INTO t VALUES (1, 'a') ON CONFLICT (a, b text_pattern_ops) DO NOTHING`)
	ix := tree.Statements[0].(*ast.CreateIndexStatement)
	class := ix.Columns[0].OpClassDetails
	if class == nil || class.Name != "pg_catalog.int4_bloom_ops" || len(class.Parameters) != 1 || class.Parameters[0].Value != "0.05" {
		t.Fatalf("operator class = %#v", class)
	}
	part := tree.Statements[1].(*ast.CreateTableStatement).PartitionBy
	key := part.Expressions[1].(*ast.IndexKeyExpression)
	if key.Expr.(*ast.CollateExpression).Collation != "C" || key.OperatorClass.Name != "text_ops" || len(key.Children()) != 2 {
		t.Fatalf("partition key = %#v", key)
	}
	conflict := tree.Statements[2].(*ast.InsertStatement).OnConflict
	key = conflict.Target[1].(*ast.IndexKeyExpression)
	if key.Expr.(*ast.Identifier).Name != "b" || key.OperatorClass.Name != "text_pattern_ops" || !conflict.Action.DoNothing {
		t.Fatalf("inference key = %#v", key)
	}
}

func TestCoveragePostgreSQLOperatorClassDialects(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectGeneric, keywords.DialectMySQL, keywords.DialectSQLite} {
		for _, sql := range []string{
			"CREATE INDEX i ON t (a gist_trgm_ops(siglen=32))",
			"CREATE TABLE t (a int) PARTITION BY RANGE (a int4_ops)",
			"INSERT INTO t VALUES (1) ON CONFLICT (a text_pattern_ops) DO NOTHING",
		} {
			if err := ValidateWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
}
