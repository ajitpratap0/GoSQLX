// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoverageSQLServerKeyAndTargetHints(t *testing.T) {
	const d = keywords.DialectSQLServer
	s := parseOne(t, d, "ALTER TABLE dbo.t ADD CONSTRAINT pk PRIMARY KEY CLUSTERED (id ASC, v DESC) WITH (PAD_INDEX = OFF) ON ps([id])").(*ast.AlterStatement)
	op := s.Operation.(*ast.AlterTableOperation)
	c := op.Constraint
	if op.Clustering != "CLUSTERED" || c.Name != "pk" || !slices.Equal(c.Columns, []string{"id", "v"}) || !slices.Equal(c.ColumnSuffix, []string{"ASC", "DESC"}) {
		t.Fatalf("unexpected key: %+v", c)
	}
	x := c.Tail.SQLServer
	if op.Unchecked || x.On.Name != "ps" || x.On.PartitionColumn.Name != "id" || len(x.With) != 1 || x.With[0].Name != "PAD_INDEX" || x.With[0].Value != "OFF" {
		t.Fatalf("unexpected key options: %+v", x)
	}
	if children := c.Children(); len(children) != 1 || children[0] != x.On.PartitionColumn {
		t.Fatalf("constraint children: %+v", children)
	}
	table := parseOne(t, d, "CREATE TABLE t (g uniqueidentifier NOT NULL DEFAULT NEWID() ROWGUIDCOL)").(*ast.CreateTableStatement)
	cs := table.Columns[0].Constraints
	if len(cs) != 3 || cs[1].Default == nil || cs[2].Type != "ROWGUIDCOL" {
		t.Fatalf("unexpected column constraints: %+v", cs)
	}
	update := parseOne(t, d, "UPDATE t WITH (ROWLOCK, UPDLOCK) SET a = 1").(*ast.UpdateStatement)
	del := parseOne(t, d, "DELETE t WITH (TABLOCKX) WHERE a = 1").(*ast.DeleteStatement)
	if !slices.Equal(update.Extras.TableHints, []string{"ROWLOCK", "UPDLOCK"}) || !slices.Equal(del.Extras.TableHints, []string{"TABLOCKX"}) {
		t.Fatalf("unexpected target hints: %v, %v", update.Extras.TableHints, del.Extras.TableHints)
	}
	for _, stmt := range []ast.Statement{s, table, update, del} {
		first := sqlOf(t, stmt)
		if again := sqlOf(t, parseOne(t, d, first)); again != first {
			t.Fatalf("SQL round trip: %q became %q", first, again)
		}
	}
}

func TestCoverageSQLServerRejectsInOtherDialects(t *testing.T) {
	for _, sql := range []string{
		"ALTER TABLE t ADD CONSTRAINT pk PRIMARY KEY CLUSTERED (id ASC)",
		"ALTER TABLE t ADD CONSTRAINT uq UNIQUE NONCLUSTERED (a ASC, b DESC)",
		"CREATE TABLE t (g uniqueidentifier ROWGUIDCOL NOT NULL)",
		"UPDATE t WITH (ROWLOCK) SET a = 1",
		"DELETE FROM t WITH (ROWLOCK) WHERE a = 1",
	} {
		t.Run(sql, func(t *testing.T) {
			for _, d := range []keywords.SQLDialect{
				keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
				keywords.DialectSQLite, keywords.DialectOracle, keywords.DialectSnowflake,
				keywords.DialectBigQuery, keywords.DialectRedshift, keywords.DialectClickHouse,
				keywords.DialectDuckDB,
			} {
				tree, err := gosqlx.ParseWithDialect(sql, d)
				if err == nil {
					ast.ReleaseAST(tree)
					t.Errorf("%s accepted SQL Server syntax", d)
				}
			}
		})
	}
	for _, sql := range []string{
		"UPDATE t WITH () SET a = 1",
		"DELETE FROM t WITH (ROWLOCK,) WHERE a = 1",
		"CREATE TABLE t (g uniqueidentifier [ROWGUIDCOL] NOT NULL)",
	} {
		if tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectSQLServer); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("unexpectedly parsed %s", sql)
		}
	}
}

func TestCoverageSQLServerOptions(t *testing.T) {
	const src = "ALTER TABLE t ADD UNIQUE (id DESC) WITH (ONLINE = ON (WAIT_AT_LOW_PRIORITY (MAX_DURATION = 2 MINUTES, ABORT_AFTER_WAIT = SELF)), DATA_COMPRESSION = PAGE ON PARTITIONS (2, 5 TO 7))"
	s := parseOne(t, keywords.DialectSQLServer, src).(*ast.AlterStatement)
	opts := s.Operation.(*ast.AlterTableOperation).Constraint.Tail.SQLServer.With
	if len(opts) != 2 || len(opts[0].WaitAtLowPriority) != 2 || !opts[0].WaitAtLowPriority[0].Minutes ||
		!slices.Equal(opts[1].Partitions, []ast.SQLServerPartitionRange{{First: "2"}, {First: "5", Last: "7"}}) {
		t.Fatalf("unexpected option list: %+v", opts)
	}
	if got := sqlOf(t, s); !strings.Contains(got, "PAGE ON PARTITIONS (2, 5 TO 7)") {
		t.Errorf("partition range missing: %s", got)
	}
}
