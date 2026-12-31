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

func TestCoverageMySQLMariaDBStorageTree(t *testing.T) {
	const sql = "CREATE TABLE t (a INT) DEFAULT CHAR SET utf8mb4 PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (10) COMMENT = 'one' ENGINE InnoDB, PARTITION p1 VALUES LESS THAN MAXVALUE ENGINE InnoDB)"
	for _, d := range []string{"mysql", "mariadb"} {
		t.Run(d, func(t *testing.T) {
			tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect(d), gosqlx.WithStrict())
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			stmt := tree.Raw().Statements[0].(*ast.CreateTableStatement)
			if stmt.Options[0].Name != "DEFAULT CHAR SET" || stmt.Options[0].Value != "utf8mb4" {
				t.Fatalf("table options = %+v", stmt.Options)
			}
			part := stmt.Partitions[0]
			if len(part.Options) != 2 || part.Options[0].Name != "COMMENT" || part.Options[0].ValueKind != ast.TableOptionString ||
				part.Options[1].Name != "ENGINE" || part.Options[1].Form != ast.TableOptionSpaced {
				t.Fatalf("partition options = %+v", part.Options)
			}
			if !stmt.Partitions[1].LessThanBare {
				t.Fatal("unparenthesized MAXVALUE lost")
			}
		})
	}
}

func TestCoverageMySQLMariaDBIndexAndDropTree(t *testing.T) {
	const sql = "CREATE UNIQUE INDEX i USING BTREE ON t (a); CREATE FULLTEXT INDEX f ON t (a) WITH PARSER ngram COMMENT 'note'; DROP INDEX i ON t LOCK NONE; DROP TEMPORARY TABLES a, b;"
	tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect("mysql"), gosqlx.WithStrict())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Release()
	stmts := tree.Raw().Statements
	idx := stmts[0].(*ast.CreateIndexStatement)
	if !idx.UsingBeforeOn || idx.Using != "BTREE" {
		t.Fatalf("index method = (%v, %q)", idx.UsingBeforeOn, idx.Using)
	}
	opts := stmts[1].(*ast.CreateIndexStatement).Options
	if len(opts) != 2 || opts[0].Name != "WITH PARSER" || opts[0].Value != "ngram" {
		t.Fatalf("full-text index options = %+v", opts)
	}
	drop := stmts[2].(*ast.DropStatement)
	if len(drop.IndexOptions) != 1 || drop.IndexOptions[0].Name != "LOCK" || drop.IndexOptions[0].Value != "NONE" {
		t.Fatalf("DROP INDEX options = %+v", drop.IndexOptions)
	}
	tables := stmts[3].(*ast.DropStatement)
	if !tables.Temporary || !tables.PluralTables || tables.ObjectType != "TABLE" || len(tables.Names) != 2 {
		t.Fatalf("DROP TABLES = %+v", tables)
	}
}

func TestCoverageMySQLMariaDBStorageRejection(t *testing.T) {
	for _, sql := range []string{
		"CREATE TABLE t (a INT) DEFAULT CHAR SET utf8mb4",
		"CREATE TABLE t (a INT) PARTITION BY RANGE (a) (PARTITION p0 VALUES LESS THAN (10) ENGINE InnoDB)",
		"CREATE INDEX i USING BTREE ON t (a)",
		"CREATE FULLTEXT INDEX i ON t (a) WITH PARSER ngram",
		"DROP TABLES IF EXISTS a, b",
		"DROP INDEX i ON t ALGORITHM INPLACE",
		"DROP INDEX i ON t LOCK NONE",
	} {
		coverageRejects(t, keywords.DialectPostgreSQL, sql)
	}
	coverageRejects(t, keywords.DialectMariaDB, "DROP INDEX i ON t ALGORITHM INPLACE")
	coverageRejects(t, keywords.DialectMariaDB, "DROP INDEX i ON t LOCK NONE")
	coverageRejects(t, keywords.DialectMySQL, "DROP INDEX i ON t LOCK ONLINE")
}
