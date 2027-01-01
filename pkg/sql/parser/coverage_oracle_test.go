// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func coverageOracleStatement(t *testing.T, sql string) ast.Statement {
	t.Helper()
	tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectOracle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	return tree.Statements[0]
}

func coverageOracleRejectOtherDialects(t *testing.T, sql string, except ...keywords.SQLDialect) {
	t.Helper()
	for _, d := range []keywords.SQLDialect{
		keywords.DialectGeneric,
		keywords.DialectPostgreSQL,
		keywords.DialectMySQL,
		keywords.DialectMariaDB,
		keywords.DialectSQLServer,
		keywords.DialectSQLite,
		keywords.DialectSnowflake,
		keywords.DialectBigQuery,
		keywords.DialectRedshift,
		keywords.DialectClickHouse,
		keywords.DialectDuckDB,
	} {
		skip := false
		for _, other := range except {
			skip = skip || d == other
		}
		if skip {
			continue
		}
		if tree, err := gosqlx.ParseWithDialect(sql, d); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %q", d, sql)
		}
	}
}

func TestCoverageOracleIndex(t *testing.T) {
	const physical = `CREATE INDEX i ON t (a) PCTFREE 10 INITRANS 2 STORAGE (INITIAL 64K NEXT 1M) TABLESPACE "USERS"`
	idx := coverageOracleStatement(t, physical).(*ast.CreateIndexStatement)
	if len(idx.Options) != 4 || idx.Options[0].Value != "10" || idx.Options[1].Value != "2" {
		t.Fatalf("index options = %+v", idx.Options)
	}
	storage := idx.Options[2]
	if storage.Form != ast.TableOptionStorage || len(storage.Sub) != 2 ||
		storage.Sub[0].Name != "INITIAL" || storage.Sub[0].Value != "64K" ||
		storage.Sub[1].Name != "NEXT" || storage.Sub[1].Value != "1M" {
		t.Fatalf("STORAGE = %+v", storage)
	}
	tablespace := idx.Options[3].Args[0].(*ast.Identifier)
	if tablespace.Name != "USERS" || tablespace.Quotes == 0 || idx.SQL() != physical {
		t.Fatalf("TABLESPACE = %+v, SQL = %s", tablespace, idx.SQL())
	}

	const hash = `CREATE INDEX i ON t (a) GLOBAL PARTITION BY HASH (a) PARTITIONS 4 STORE IN (ts1, "ts2")`
	idx = coverageOracleStatement(t, hash).(*ast.CreateIndexStatement)
	if idx.Partitioning.Type != "HASH" || idx.Partitioning.Partitions.TokenLiteral() != "4" ||
		len(idx.Children()) != 3 || idx.SQL() != hash {
		t.Fatalf("index partitions = %+v, SQL = %s", idx.Partitioning, idx.SQL())
	}

	const using = `CREATE TABLE t (a NUMBER, CONSTRAINT pk PRIMARY KEY (a) USING INDEX PCTFREE 10 TABLESPACE "USERS" ENABLE)`
	table := coverageOracleStatement(t, using).(*ast.CreateTableStatement)
	tail := table.Constraints[0].Tail
	if len(tail.UsingIndex.Options) != 2 || tail.State != "ENABLE" || table.SQL() != using {
		t.Fatalf("constraint tail = %+v, SQL = %s", tail, table.SQL())
	}

	const inline = "CREATE TABLE t (a NUMBER UNIQUE USING INDEX (CREATE UNIQUE INDEX i ON t (a) INITRANS 2) ENABLE)"
	table = coverageOracleStatement(t, inline).(*ast.CreateTableStatement)
	nested := table.Columns[0].Constraints[0].Tail.UsingIndex.Index
	if !nested.Unique || nested.Name != "i" || len(nested.Options) != 1 || table.SQL() != inline {
		t.Fatalf("inline index = %+v, SQL = %s", nested, table.SQL())
	}

	for _, sql := range []string{
		physical, hash, using, inline,
		"CREATE INDEX i ON t (a, b) COMPRESS 1 NOSORT ONLINE",
		"CREATE INDEX i ON t (a) LOCAL STORE IN (ts1, ts2)",
		"CREATE INDEX i ON t (a) TABLESPACE ts MAXTRANS 4",
		"CREATE INDEX i ON t (a) COMPRESS ADVANCED LOW",
	} {
		coverageOracleRejectOtherDialects(t, sql)
	}
}

func TestCoverageOracleAlter(t *testing.T) {
	const modify = "ALTER TABLE t MODIFY (a NOT NULL ENABLE)"
	stmt := coverageOracleStatement(t, modify).(*ast.AlterStatement)
	op := stmt.Operations[0].(*ast.AlterTableOperation)
	def := op.ColumnDef
	if op.Type != ast.ModifyColumn || !op.Parenthesized || def.Name != "a" ||
		def.Type != "" || len(def.Constraints) != 1 || def.Constraints[0].Type != "NOT NULL" ||
		def.Constraints[0].Tail.State != "ENABLE" || stmt.SQL() != modify {
		t.Fatalf("MODIFY = %+v, SQL = %s", op, stmt.SQL())
	}

	const rename = "ALTER TABLE t RENAME PARTITION p TO q"
	stmt = coverageOracleStatement(t, rename).(*ast.AlterStatement)
	op = stmt.Operations[0].(*ast.AlterTableOperation)
	if op.Type != ast.RenamePartition || op.Keyword != "PARTITION" || op.OldName.Name != "p" ||
		op.NewName.Name != "q" || len(op.Children()) != 2 || stmt.SQL() != rename {
		t.Fatalf("RENAME = %+v, SQL = %s", op, stmt.SQL())
	}

	const values = `ALTER TABLE t RENAME SUBPARTITION FOR (1, 'x') TO "new"`
	stmt = coverageOracleStatement(t, values).(*ast.AlterStatement)
	op = stmt.Operations[0].(*ast.AlterTableOperation)
	if op.Type != ast.RenamePartition || op.Keyword != "SUBPARTITION" ||
		len(op.PartitionValues) != 2 || len(op.Children()) != 3 || stmt.SQL() != values {
		t.Fatalf("RENAME FOR = %+v, SQL = %s", op, stmt.SQL())
	}
	for _, sql := range []string{modify, rename, values} {
		coverageOracleRejectOtherDialects(t, sql)
	}
}

func TestCoverageOracleQueries(t *testing.T) {
	const day = "SELECT (a - b) DAY(9) TO SECOND FROM t"
	stmt := coverageOracleStatement(t, day).(*ast.SelectStatement)
	diff := stmt.Columns[0].(*ast.DatetimeDifference)
	sub := diff.Difference.(*ast.BinaryExpression)
	if diff.YearToMonth || diff.LeadingPrecision != "9" || diff.FractionalPrecision != "" ||
		sub.Operator != "-" || len(diff.Children()) != 1 || stmt.SQL() != day {
		t.Fatalf("datetime difference = %+v, SQL = %s", diff, stmt.SQL())
	}

	const year = "SELECT (a - b) YEAR(3) TO MONTH FROM t"
	stmt = coverageOracleStatement(t, year).(*ast.SelectStatement)
	if diff = stmt.Columns[0].(*ast.DatetimeDifference); !diff.YearToMonth || diff.LeadingPrecision != "3" || stmt.SQL() != year {
		t.Fatalf("datetime difference = %+v, SQL = %s", diff, stmt.SQL())
	}

	const table = "SELECT * FROM TABLE(SELECT nt FROM t WHERE a = 1)"
	stmt = coverageOracleStatement(t, table).(*ast.SelectStatement)
	fn := stmt.From[0].TableFunc
	query := fn.Arguments[0].(*ast.SubqueryExpression)
	if fn.Name != "TABLE" || !query.Bare || query.Subquery.(*ast.SelectStatement).Where == nil || stmt.SQL() != table {
		t.Fatalf("table subquery = %+v, SQL = %s", query, stmt.SQL())
	}

	const nth = "SELECT NTH_VALUE(a, 2) FROM FIRST IGNORE NULLS OVER (ORDER BY b) FROM t"
	stmt = coverageOracleStatement(t, nth).(*ast.SelectStatement)
	fn = stmt.Columns[0].(*ast.FunctionCall)
	if fn.Extras.NthValueFrom != ast.NthValueFirst || fn.NullTreatment != "IGNORE NULLS" ||
		fn.Over == nil || stmt.SQL() != nth {
		t.Fatalf("NTH_VALUE = %+v, SQL = %s", fn, stmt.SQL())
	}
	for _, sql := range []string{day, year, table} {
		coverageOracleRejectOtherDialects(t, sql)
	}
	coverageOracleRejectOtherDialects(t, nth, keywords.DialectSnowflake)

	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
		origin  ast.NthValueOrigin
	}{
		{keywords.DialectSnowflake, "SELECT NTH_VALUE(a, 2) FROM LAST IGNORE NULLS OVER (ORDER BY b) FROM t", ast.NthValueLast},
		{keywords.DialectMySQL, "SELECT NTH_VALUE(a, 2) FROM FIRST RESPECT NULLS OVER (ORDER BY b) FROM t", ast.NthValueFirst},
	} {
		tree, err := gosqlx.ParseWithDialect(tc.sql, tc.dialect)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		fn := tree.Statements[0].(*ast.SelectStatement).Columns[0].(*ast.FunctionCall)
		if fn.Extras.NthValueFrom != tc.origin {
			t.Errorf("%s did not record %s", tc.dialect, tc.origin)
		}
	}
}

func TestCoverageOracleDMLPartition(t *testing.T) {
	const insert = `INSERT INTO t SUBPARTITION ("p.a") (a) VALUES (1)`
	i := coverageOracleStatement(t, insert).(*ast.InsertStatement)
	part := i.Extras.OraclePartition
	if !part.Subpartition || part.Name.Name != "p.a" || part.Name.Quotes == 0 ||
		len(part.Children()) != 1 || i.SQL() != insert {
		t.Fatalf("insert partition = %+v, SQL = %s", part, i.SQL())
	}

	const update = "UPDATE t PARTITION FOR (1, 'x') v SET v.a = 1"
	u := coverageOracleStatement(t, update).(*ast.UpdateStatement)
	part = u.Extras.OraclePartition
	if part.Name != nil || len(part.ForValues) != 2 || u.Alias != "v" || u.SQL() != update {
		t.Fatalf("update partition = %+v, SQL = %s", part, u.SQL())
	}

	const deleteSQL = "DELETE FROM t PARTITION (p) WHERE a = 1"
	d := coverageOracleStatement(t, deleteSQL).(*ast.DeleteStatement)
	part = d.Extras.OraclePartition
	if part.Subpartition || part.Name.Name != "p" || d.Where == nil || d.SQL() != deleteSQL {
		t.Fatalf("delete partition = %+v, SQL = %s", part, d.SQL())
	}

	const multi = "INSERT ALL INTO t PARTITION (p) VALUES (a) SELECT a FROM u"
	i = coverageOracleStatement(t, multi).(*ast.InsertStatement)
	part = i.Extras.MultiTable.Branches[0].Into[0].Partition
	if part.Name == nil || part.Name.Name != "p" || i.SQL() != multi {
		t.Fatalf("multitable insert partition = %+v, SQL = %s", part, i.SQL())
	}

	for _, sql := range []string{insert, update, deleteSQL, multi} {
		coverageOracleRejectOtherDialects(t, sql)
	}
	coverageOracleRejectOtherDialects(t, "INSERT INTO t PARTITION (p) VALUES (1)", keywords.DialectMySQL, keywords.DialectMariaDB)
}

func TestCoverageOracleMerge(t *testing.T) {
	const sql = `MERGE INTO t d USING u s ON (d.id = s.id) WHEN MATCHED THEN UPDATE SET d.a = s.a DELETE WHERE d.a = 0 WHEN NOT MATCHED THEN INSERT (d.id, d.a) VALUES (s.id, s.a) WHERE s.a > 0`
	stmt := coverageOracleStatement(t, sql).(*ast.MergeStatement)
	update, insert := stmt.WhenClauses[0].Action, stmt.WhenClauses[1].Action
	if update.DeleteWhere == nil || insert.Where == nil ||
		len(insert.InsertColumnRefs) != 2 || insert.InsertColumnRefs[0].Table != "d" ||
		insert.InsertColumnRefs[0].Name != "id" || insert.InsertColumnRefs[1].Name != "a" ||
		len(insert.Children()) != 5 || stmt.SQL() != sql {
		t.Fatalf("UPDATE = %+v, INSERT = %+v, SQL = %s", update, insert, stmt.SQL())
	}
	coverageOracleRejectOtherDialects(t, sql)
	coverageOracleRejectOtherDialects(t, "MERGE INTO t d USING u s ON (d.id = s.id) WHEN NOT MATCHED THEN INSERT (d.id) VALUES (s.id)")
}

func TestCoverageOracleTableDDL(t *testing.T) {
	const blockchain = `CREATE BLOCKCHAIN TABLE t (a NUMBER) NO DROP UNTIL 16 DAYS IDLE NO DELETE LOCKED HASHING USING "SHA2_512" VERSION "v1"`
	stmt := coverageOracleStatement(t, blockchain).(*ast.CreateTableStatement)
	opts := stmt.Blockchain
	if stmt.Kind != "BLOCKCHAIN" || opts.DropIdleDays != "16" || !opts.DeleteLocked ||
		opts.DeleteAfterDays != "" || opts.HashAlgorithm != "SHA2_512" || opts.HashVersion != "v1" ||
		stmt.SQL() != blockchain {
		t.Fatalf("blockchain options = %+v, SQL = %s", opts, stmt.SQL())
	}

	const list = "CREATE TABLE t (a NUMBER) PARTITION BY LIST (a) AUTOMATIC (PARTITION p VALUES (1))"
	stmt = coverageOracleStatement(t, list).(*ast.CreateTableStatement)
	if !stmt.PartitionBy.Automatic || stmt.PartitionBy.Type != "LIST" ||
		len(stmt.Partitions) != 1 || len(stmt.Partitions[0].Values) != 1 || stmt.SQL() != list {
		t.Fatalf("automatic partitions = %+v, SQL = %s", stmt.PartitionBy, stmt.SQL())
	}

	const annotations = `CREATE TABLE t (a NUMBER ANNOTATIONS (Display 'x', "Flag")) ANNOTATIONS (GroupName 'b')`
	stmt = coverageOracleStatement(t, annotations).(*ast.CreateTableStatement)
	column := stmt.Columns[0].Constraints[0].Expr.(*ast.AnnotationsClause)
	table := stmt.Options[0].Args[0].(*ast.AnnotationsClause)
	if column.Entries[0].Name.Name != "Display" || column.Entries[0].Value.(*ast.LiteralValue).Value != "x" ||
		column.Entries[1].Name.Quote == 0 || column.Entries[1].Value != nil ||
		table.Entries[0].Name.Name != "GroupName" || stmt.SQL() != annotations {
		t.Fatalf("column annotations = %+v, table annotations = %+v, SQL = %s", column, table, stmt.SQL())
	}

	for _, sql := range []string{blockchain, list, annotations, "CREATE INDEX i ON t (a) ANNOTATIONS (Flag)"} {
		coverageOracleRejectOtherDialects(t, sql)
	}
	for _, sql := range []string{
		`CREATE BLOCKCHAIN TABLE t (a NUMBER) NO DROP NO DELETE HASHING USING "SHA2_512" VERSION "v3"`,
		"CREATE TABLE t (a NUMBER) PARTITION BY LIST (a) AUTOMATIC",
		"CREATE TABLE t (a NUMBER) PARTITION BY LIST (a) AUTOMATIC (PARTITION p VALUES (DEFAULT))",
		"CREATE TABLE t (a NUMBER ANNOTATIONS ())",
	} {
		if tree, err := gosqlx.ParseWithDialect(sql, keywords.DialectOracle); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("Oracle accepted %q", sql)
		}
	}
}
