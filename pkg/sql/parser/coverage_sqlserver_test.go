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
		"CREATE TABLE t (s xml COLUMN_SET FOR ALL_SPARSE_COLUMNS)",
		"CREATE TABLE t (email varchar(50) MASKED WITH (FUNCTION = 'email()') NOT NULL)",
		"CREATE TABLE t (id int NOT NULL, INDEX ix NONCLUSTERED (id))",
		"CREATE TABLE t (id int NOT NULL, INDEX cci CLUSTERED COLUMNSTORE)",
		"CREATE TABLE t (c int INDEX ix NONCLUSTERED, d int)",
		"CREATE TABLE t (c int, INDEX ix NONCLUSTERED COLUMNSTORE (c))",
		"CREATE TABLE t (id int NOT NULL PRIMARY KEY NONCLUSTERED HASH WITH (BUCKET_COUNT = 1000))",
		"CREATE TABLE t (f varbinary(max) FILESTREAM NULL)",
		"CREATE TABLE t (a int, b varbinary(85) GENERATED ALWAYS AS SUSER_SID START HIDDEN NOT NULL)",
		"CREATE TABLE e (CONSTRAINT ec CONNECTION (n1 TO n2)) AS EDGE",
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

func TestCoverageSQLServerCreateTableExtensions(t *testing.T) {
	const d = keywords.DialectSQLServer
	table := parseOne(t, d, "CREATE TABLE t (c int INDEX ix NONCLUSTERED, email varchar(20) MASKED WITH (FUNCTION = 'email()'), INDEX ci CLUSTERED COLUMNSTORE ORDER (c))").(*ast.CreateTableStatement)
	ix := table.Columns[0].Constraints[0].Expr.(*ast.TableConstraint)
	mask := table.Columns[1].Constraints[0]
	maskFn, ok := mask.Expr.(*ast.LiteralValue)
	ci := &table.Constraints[0]
	if ix.IndexName != "ix" || ix.Cluster != "NONCLUSTERED" || len(ix.Columns) != 0 ||
		mask.Type != "MASKED" || !ok || maskFn.Value != "email()" ||
		!ci.Tail.SQLServer.Columnstore || !slices.Equal(ci.Tail.SQLServer.OrderColumns, []string{"c"}) {
		t.Fatalf("unexpected column mask or inline indexes: %+v %+v %+v", ix, mask, ci)
	}
	edge := parseOne(t, d, "CREATE TABLE e (CONSTRAINT ec CONNECTION (dbo.n1 TO [n2], n3 TO n4) ON DELETE NO ACTION) AS EDGE").(*ast.CreateTableStatement)
	c := &edge.Constraints[0]
	x := c.Tail.SQLServer.Connection
	if edge.GraphKind != "EDGE" || c.Name != "ec" || x.OnDelete != "NO ACTION" ||
		len(x.Pairs) != 2 || x.Pairs[0].From.Name != "dbo.n1" || x.Pairs[0].To.Name != "n2" || len(c.Children()) != 4 {
		t.Fatalf("unexpected edge constraint: %+v", x)
	}
	// EDGEs and inline indexes use the same clauses in the AST SQL writer.
	for _, s := range []ast.Statement{table, edge} {
		first := sqlOf(t, s)
		if second := sqlOf(t, parseOne(t, d, first)); second != first {
			t.Fatalf("SQL round trip: %q became %q", first, second)
		}
	}
}
