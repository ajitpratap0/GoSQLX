// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoveragePostgreSQLTableTree(t *testing.T) {
	tree := parseCoveragePostgres(t, "CREATE TABLE t (); CREATE TABLE p PARTITION OF t (a DEFAULT 1, CONSTRAINT c CHECK (a > 0)) FOR VALUES WITH (MODULUS 2, REMAINDER 0); CREATE TABLE u (a text STORAGE EXTERNAL COMPRESSION lz4) WITH (autovacuum_vacuum_scale_factor = -1)")
	empty := tree.Statements[0].(*ast.CreateTableStatement)
	if !empty.EmptyColumns || !empty.HasColumnList() || len(empty.Columns) != 0 {
		t.Fatalf("empty table = %#v", empty)
	}
	part := tree.Statements[1].(*ast.CreateTableStatement)
	if part.PartitionOf != "t" || part.PartitionBound.Modulus == nil || part.PartitionBound.Remainder == nil ||
		len(part.Columns) != 1 || part.Columns[0].Type != "" || part.Columns[0].Constraints[0].Default == nil || part.Constraints[0].Check == nil {
		t.Fatalf("partition table = %#v", part)
	}
	table := tree.Statements[2].(*ast.CreateTableStatement)
	attrs := table.Columns[0].Constraints
	if len(attrs) != 2 || attrs[0].Type != "STORAGE" || attrs[0].Value != "EXTERNAL" || attrs[1].Type != "COMPRESSION" {
		t.Fatalf("column attributes = %#v", attrs)
	}
	param := table.Options[0].Sub[0]
	if param.ValueKind != ast.TableOptionNumeric || param.Value != "-1" {
		t.Fatalf("storage parameter = %#v", param)
	}
}

func TestCoveragePostgreSQLTableDialects(t *testing.T) {
	for _, d := range []keywords.SQLDialect{keywords.DialectMySQL, keywords.DialectSQLite, keywords.DialectSQLServer} {
		for _, sql := range []string{"CREATE TABLE t ()", "CREATE TABLE p PARTITION OF t (a DEFAULT 1) DEFAULT", "CREATE TABLE t (a text STORAGE EXTERNAL)", "CREATE TABLE t (i int) WITH (autovacuum_vacuum_scale_factor = -1)"} {
			// SQLite reads these words as part of the column's declared type.
			if d == keywords.DialectSQLite && sql == "CREATE TABLE t (a text STORAGE EXTERNAL)" {
				continue
			}
			if err := ValidateWithDialect(sql, d); err == nil {
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
}
