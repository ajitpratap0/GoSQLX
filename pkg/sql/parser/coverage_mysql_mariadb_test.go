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

func TestCoverageMySQLMariaDBColumnAndKeyTree(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectMariaDB} {
		t.Run(string(d), func(t *testing.T) {
			tree, err := gosqlx.ParseTree(context.Background(),
				"CREATE TABLE t (a INT KEY, b INT UNIQUE KEY, c VARCHAR(16) BINARY, d TEXT UNICODE, CONSTRAINT PRIMARY KEY pk (a), UNIQUE uq (b), INDEX USING BTREE (b), FOREIGN KEY fk (b) REFERENCES p (b))",
				gosqlx.WithDialect(string(d)), gosqlx.WithStrict(),
			)
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			stmt := tree.Raw().Statements[0].(*ast.CreateTableStatement)
			if stmt.Columns[0].Constraints[0].Type != "KEY" ||
				stmt.Columns[1].Constraints[0].Keyword != "KEY" ||
				stmt.Columns[2].Constraints[0].Type != "BINARY" ||
				stmt.Columns[3].Constraints[0].Type != "UNICODE" {
				t.Fatalf("column constraints = %+v", stmt.Columns)
			}
			if pk := stmt.Constraints[0]; pk.Type != "PRIMARY KEY" || pk.IndexName != "pk" || !pk.ExplicitConstraint {
				t.Fatalf("primary key = %+v", pk)
			}
			if uq := stmt.Constraints[1]; uq.Type != "UNIQUE" || uq.IndexName != "uq" {
				t.Fatalf("unique = %+v", uq)
			}
			if idx := stmt.Constraints[2]; idx.Type != "INDEX" || idx.IndexName != "" || idx.Using != "BTREE" {
				t.Fatalf("unnamed index = %+v", idx)
			}
			if fk := stmt.Constraints[3]; fk.IndexName != "fk" || fk.References == nil || fk.References.Table != "p" {
				t.Fatalf("foreign key = %+v", fk)
			}
		})
	}
}

func TestCoverageMySQLMariaDBColumnAndKeyRejection(t *testing.T) {
	for _, sql := range []string{
		"CREATE TABLE t (id INT KEY)",
		"CREATE TABLE t (id INT UNIQUE KEY)",
		"CREATE TABLE t (a VARCHAR(16) BINARY)",
		"CREATE TABLE t (id INT, UNIQUE uq (id))",
		"CREATE TABLE t (a INT, INDEX USING BTREE (a))",
		"CREATE TABLE t (a INT, FOREIGN KEY fk (a) REFERENCES p (a))",
		"ALTER TABLE t ADD PRIMARY KEY pk (a)",
	} {
		coverageRejects(t, keywords.DialectPostgreSQL, sql)
	}
	for _, d := range []keywords.SQLDialect{keywords.DialectMariaDB, keywords.DialectPostgreSQL} {
		coverageRejects(t, d, "CREATE TABLE t (a INT COLUMN_FORMAT FIXED STORAGE DISK)")
	}
	for _, sql := range []string{
		"CREATE TABLE t (a INT BINARY)",
		"CREATE TABLE t (a INT COLUMN_FORMAT MEMORY)",
		"CREATE TABLE t (a INT STORAGE FIXED)",
	} {
		coverageRejects(t, keywords.DialectMySQL, sql)
	}
}

func coverageRejects(t *testing.T, d keywords.SQLDialect, sql string) {
	t.Helper()
	tree, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithDialect(string(d)), gosqlx.WithStrict())
	if err == nil {
		tree.Release()
		t.Errorf("%s accepted %q", d, sql)
	}
}
