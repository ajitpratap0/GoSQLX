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
	if !slices.Equal(update.Extras.SQLServerHints.Items, []string{"ROWLOCK", "UPDLOCK"}) || !slices.Equal(del.Extras.SQLServerHints.Items, []string{"TABLOCKX"}) {
		t.Fatalf("unexpected target hints: %v, %v", update.Extras.SQLServerHints.Items, del.Extras.SQLServerHints.Items)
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
		"ALTER TABLE t WITH CHECK CHECK CONSTRAINT ALL",
		"ALTER TABLE t WITH NOCHECK CHECK CONSTRAINT fk",
		"ALTER TABLE t ALTER COLUMN c int NOT NULL WITH (ONLINE = ON)",
		"ALTER TABLE t ALTER COLUMN c ADD MASKED WITH (FUNCTION = 'default()')",
		"ALTER TABLE t ALTER COLUMN c DROP MASKED",
		"ALTER TABLE t ALTER COLUMN c ADD SPARSE",
		"ALTER TABLE t ADD c int NOT NULL CONSTRAINT df DEFAULT 0 WITH VALUES",
		"DROP INDEX i ON t WITH (ONLINE = ON)",
		"SELECT a INTO b ON [PRIMARY] FROM c",
		"SELECT @a += 1",
		"SELECT * FROM OPENROWSET(BULK 'https://x/y.csv', FORMAT = 'CSV', PARSER_VERSION = '2.0') WITH (region varchar(100), n int 2) AS r",
		"SELECT * FROM n1, e FOR PATH AS e1, n2 FOR PATH AS n3 WHERE MATCH(SHORTEST_PATH(n1(-(e1)->n3)+))",
		"SELECT d.*, p.s FROM PREDICT(MODEL = @m, DATA = dbo.t AS d) WITH (s float) AS p",
		"DELETE t OUTPUT deleted.a INTO @x (a) OUTPUT deleted.b",
		"CREATE PRIMARY XML INDEX px ON t (x)",
		"CREATE SPATIAL INDEX si ON t (g) USING GEOMETRY_GRID WITH (BOUNDING_BOX = (0, 0, 500, 200))",
		"BEGIN CONVERSATION TIMER (@h) TIMEOUT = 120",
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

func TestCoverageSQLServerAlterAndDropOptions(t *testing.T) {
	const d = keywords.DialectSQLServer
	state := parseOne(t, d, "ALTER TABLE t WITH NOCHECK CHECK CONSTRAINT [foreign key], fk2").(*ast.AlterStatement).Operation.(*ast.AlterTableOperation)
	if state.Type != ast.SetConstraintChecking || state.Modifier != "WITH NOCHECK" || !state.SQLServer.Check ||
		state.SQLServer.AllConstraints || len(state.ExtraNames) != 2 || state.ExtraNames[0].Name != "foreign key" {
		t.Fatalf("unexpected constraint state: %+v", state)
	}
	col := parseOne(t, d, "ALTER TABLE t ALTER COLUMN c ADD MASKED WITH (FUNCTION = 'default()')").(*ast.AlterStatement).Operation.(*ast.AlterTableOperation)
	if col.SQLServer.Property != "MASKED" || !col.SQLServer.Add || col.SQLServer.Mask == nil ||
		*col.AlterColumnOp != ast.AlterColumnSQLServerProperty || col.Unchecked {
		t.Fatalf("unexpected ALTER COLUMN property: %+v", col)
	}
	def := parseOne(t, d, "ALTER TABLE t ADD c int NOT NULL CONSTRAINT df DEFAULT 0 WITH VALUES").(*ast.AlterStatement).Operation.(*ast.AlterTableOperation)
	if cs := def.ColumnDef.Constraints; len(cs) != 2 || !cs[1].Tail.SQLServer.WithValues {
		t.Fatalf("unexpected ADD COLUMN definition: %+v", def.ColumnDef)
	}
	drop := parseOne(t, d, "DROP INDEX IF EXISTS i ON t WITH (ONLINE = ON, MOVE TO ps(c)), j ON dbo.u").(*ast.DropStatement)
	if !drop.IfExists || !slices.Equal(drop.Names, []string{"i", "j"}) || len(drop.SQLServerIndexes.Targets) != 2 ||
		len(drop.SQLServerIndexes.Targets[0].Options) != 2 || drop.SQLServerIndexes.Targets[0].Options[1].Placement.PartitionColumn.Name != "c" ||
		drop.SQLServerIndexes.Targets[1].Table.Name != "dbo.u" {
		t.Fatalf("unexpected DROP INDEX targets: %+v", drop.SQLServerIndexes)
	}
	if first := sqlOf(t, drop); sqlOf(t, parseOne(t, d, first)) != first {
		t.Fatalf("DROP INDEX did not survive SQL round trip: %s", first)
	}
}

func TestCoverageSQLServerSelectExtensions(t *testing.T) {
	const d = keywords.DialectSQLServer
	s := parseOne(t, d, "SELECT a INTO dbo.[new table] ON [my filegroup] FROM t (NOLOCK) AS a").(*ast.SelectStatement)
	if s.Extras.Into.Table != "dbo.new table" || s.Extras.Into.Filegroup.Name != "my filegroup" ||
		s.From[0].Alias != "a" || !s.From[0].AliasAS || !s.From[0].SQLServerHintsBeforeAlias() ||
		!slices.Equal(s.From[0].TableHints, []string{"NOLOCK"}) {
		t.Fatalf("unexpected SELECT INTO or FROM: %+v %+v", s.Extras.Into, s.From[0])
	}
	q := parseOne(t, d, "SELECT @a += 1, @b ^= 2 FROM t").(*ast.SelectStatement)
	for i, op := range []string{"+", "^"} {
		a, ok := q.Columns[i].(*ast.SQLServerSelectAssignment)
		if !ok || a.Operator != op || len(a.Children()) != 2 {
			t.Fatalf("unexpected assignment: %+v", q.Columns[i])
		}
	}
	// A parenthesized argument without SQL Server's hint grammar retains
	// its own meaning in an engine that reads this as a table function.
	pg := parseOne(t, keywords.DialectPostgreSQL, "SELECT * FROM t (NOLOCK) AS a").(*ast.SelectStatement)
	if r := &pg.From[0]; r.TableFunc == nil || len(r.TableHints) != 0 || r.SQLServerHintsBeforeAlias() {
		t.Fatalf("SQL Server table hint leaked into PostgreSQL: %+v", r)
	}
	for _, stmt := range []ast.Statement{s, q} {
		first := sqlOf(t, stmt)
		if again := sqlOf(t, parseOne(t, d, first)); first != again {
			t.Fatalf("SQL round trip: %q became %q", first, again)
		}
	}
}

func TestCoverageSQLServerRowsetSchemas(t *testing.T) {
	const d = keywords.DialectSQLServer
	s := parseOne(t, d, "SELECT T.c.query('.') FROM @x.nodes('/Root/row') AS T(c)").(*ast.SelectStatement)
	r := &s.From[0]
	m := r.SQLServerSource().Method
	if r.Alias != "T" || !slices.Equal(r.ColumnAliases.Names, []string{"c"}) || m.Field != "nodes" ||
		!m.IsCall || m.Expr.TokenLiteral() != "@x" || len(m.Args) != 1 || !slices.Contains(r.Children(), ast.Node(m)) {
		t.Fatalf("unexpected XML rowset: %+v", r)
	}
	seenMethod := false
	ast.Inspect(s, func(n ast.Node) bool {
		if n == m {
			seenMethod = true
		}
		return true
	})
	if !seenMethod {
		t.Fatal("AST traversal did not visit the XML rowset method")
	}
	q := parseOne(t, d, "SELECT * FROM OPENROWSET(BULK 'file.csv', FORMAT = 'CSV') WITH (region varchar(100) COLLATE Latin1_General_BIN2, n int 2, p varchar(20) '$.path') AS r").(*ast.SelectStatement)
	bulk := &q.From[0]
	cols := bulk.SQLServerSource().Schema
	if bulk.TableFunc.Name != "OPENROWSET" || len(cols) != 3 || cols[0].Name.Name != "region" ||
		cols[0].Collation.Name != "Latin1_General_BIN2" || cols[1].Ordinal == nil || cols[1].Ordinal.TokenLiteral() != "2" ||
		cols[2].Path == nil {
		t.Fatalf("unexpected OPENROWSET schema: %+v", cols)
	}
	for _, stmt := range []ast.Statement{s, q} {
		first := sqlOf(t, stmt)
		if again := sqlOf(t, parseOne(t, d, first)); first != again {
			t.Fatalf("SQL round trip: %q became %q", first, again)
		}
	}
}

func TestCoverageSQLServerShortestPath(t *testing.T) {
	const sql = "SELECT * FROM n1, e FOR PATH AS e1, n2 FOR PATH AS n3 WHERE MATCH(SHORTEST_PATH(n1(<-(e1)-n3){1,3}) AND LAST_NODE(n3) = LAST_NODE(n3))"
	const d = keywords.DialectSQLServer
	s := parseOne(t, d, sql).(*ast.SelectStatement)
	m := s.Where.(*ast.SQLServerGraphMatch)
	if len(m.Patterns) != 2 || !s.From[1].Modifiers.ForPath || !s.From[1].AliasAS {
		t.Fatalf("unexpected graph pattern or table modifier: %+v", m)
	}
	p := m.Patterns[0].Shortest
	h := p.Repeat.Hops[0]
	if p.Anchor.Alias.Name != "n1" || p.LowerBound != "1" || p.MaxHops.TokenLiteral() != "3" ||
		!h.Reverse || h.Edge.Name != "e1" || h.To.Alias.Name != "n3" || !m.Patterns[1].EqualLast.Last ||
		len(m.Children()) != 6 {
		t.Fatalf("unexpected shortest path: %+v", p)
	}
	first := sqlOf(t, s)
	if again := sqlOf(t, parseOne(t, d, first)); first != again {
		t.Fatalf("SQL round trip: %q became %q", first, again)
	}
}

func TestCoverageSQLServerPredict(t *testing.T) {
	const d = keywords.DialectSQLServer
	s := parseOne(t, d, "SELECT * FROM PREDICT(MODEL = (SELECT model FROM dbo.models), DATA = dbo.t AS d, RUNTIME = ONNX) WITH (s float) AS p").(*ast.SelectStatement)
	r := &s.From[0]
	x := r.SQLServerSource()
	if x.Predict.Model == nil || x.Predict.Data.Name != "dbo.t" || x.Predict.Data.Alias != "d" ||
		!x.Predict.Data.AliasAS || !x.Predict.ONNX || r.Alias != "p" || len(x.Schema) != 1 ||
		x.Schema[0].Name.Name != "s" || !slices.Contains(r.Children(), ast.Node(x.Predict)) {
		t.Fatalf("unexpected PREDICT rowset: %+v", x)
	}
	first := sqlOf(t, s)
	if again := sqlOf(t, parseOne(t, d, first)); first != again {
		t.Fatalf("SQL round trip: %q became %q", first, again)
	}
}

func TestCoverageSQLServerOutputAfterInto(t *testing.T) {
	const d = keywords.DialectSQLServer
	const sql = "DELETE FROM t OUTPUT deleted.a INTO [dbo].[row.log] (a) OUTPUT deleted.b AS [removed] FROM t INNER JOIN u ON t.a = u.a"
	stmt := parseOne(t, d, sql).(*ast.DeleteStatement)
	target := stmt.Extras.OutputInto
	if len(stmt.Extras.Output) != 1 || target.Target != "dbo.row.log" || len(target.Columns) != 1 ||
		len(target.Following.Items) != 1 || len(target.Children()) != 2 || len(stmt.From) != 1 || stmt.NoFrom {
		t.Fatalf("unexpected OUTPUT clauses or DELETE sources: %+v", stmt)
	}
	got := sqlOf(t, stmt)
	if !strings.Contains(got, "[row.log]") || !strings.Contains(got, "DELETE FROM t OUTPUT") ||
		sqlOf(t, parseOne(t, d, got)) != got {
		t.Fatalf("SQL round trip failed: %s", got)
	}
}

func TestCoverageSQLServerSpecialIndexes(t *testing.T) {
	const d = keywords.DialectSQLServer
	xml := parseOne(t, d, "CREATE XML INDEX sx ON t ([x]) USING XML INDEX px FOR PATH").(*ast.CreateIndexStatement)
	si := parseOne(t, d, "CREATE SPATIAL INDEX si ON t (g) USING GEOMETRY_GRID WITH (BOUNDING_BOX = (0, 0, 500, 200)) ON [PRIMARY]").(*ast.CreateIndexStatement)
	if xml.Kind != "XML" || xml.Columns[0].Column != "x" || xml.SQLServer.PrimaryXML.Name != "px" ||
		xml.SQLServer.XMLKind != "PATH" || len(xml.Children()) != 2 {
		t.Fatalf("unexpected secondary XML index: %+v", xml)
	}
	if si.Kind != "SPATIAL" || si.SQLServer.Tessellation != "GEOMETRY_GRID" || si.SQLServer.On.Name != "PRIMARY" ||
		len(si.SQLServer.With) != 1 || len(si.SQLServer.With[0].Arguments) != 4 || len(si.Children()) != 5 {
		t.Fatalf("unexpected spatial index: %+v", si)
	}
	for _, stmt := range []ast.Statement{xml, si} {
		first := sqlOf(t, stmt)
		if again := sqlOf(t, parseOne(t, d, first)); first != again {
			t.Fatalf("SQL round trip: %q became %q", first, again)
		}
	}
}

func TestCoverageSQLServerConversationTimer(t *testing.T) {
	const d = keywords.DialectSQLServer
	const sql = "BEGIN CONVERSATION TIMER (@conversation) TIMEOUT = @seconds"
	timer := parseOne(t, d, sql).(*ast.ConversationTimerStatement)
	if timer.Conversation.TokenLiteral() != "@conversation" || timer.Timeout.TokenLiteral() != "@seconds" ||
		len(timer.Children()) != 2 || sqlOf(t, timer) != sql {
		t.Fatalf("unexpected conversation timer: %+v", timer)
	}
	if parts := gosqlx.SplitStatements(sql+"; SELECT 1;", string(d)); len(parts) != 2 {
		t.Fatalf("timer swallowed the following statement: %v", parts)
	}
	tree, err := gosqlx.ParseWithDialect("BEGIN\n"+sql+";\nSELECT 1;\nEND;", d)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 || len(tree.UncheckedStatements()) != 0 {
		t.Fatalf("timer block was not fully parsed: %+v", tree)
	}
}

func TestCoverageSQLServerCopy(t *testing.T) {
	const d = keywords.DialectSQLServer
	const sql = "COPY INTO dbo.t (a DEFAULT 0 1, [b] 2) FROM 'https://x/a.csv', 'https://x/b.csv' WITH (FILE_TYPE = 'CSV', FIRSTROW = 2, CREDENTIAL = (IDENTITY = 'Managed Identity'))"
	stmt := parseOne(t, d, sql).(*ast.CopyIntoStatement)
	x := stmt.SQLServer
	if stmt.Into.Name != "dbo.t" || len(stmt.Columns) != 2 || len(x.Locations) != 2 ||
		x.ColumnMappings[0].Default == nil || x.ColumnMappings[0].Ordinal.TokenLiteral() != "1" ||
		x.ColumnMappings[1].Ordinal.TokenLiteral() != "2" || stmt.Option("FIRSTROW").Expr.TokenLiteral() != "2" ||
		len(stmt.Option("CREDENTIAL").Options) != 1 || len(stmt.Children()) != 8 {
		t.Fatalf("unexpected COPY input or options: %+v", stmt)
	}
	first := sqlOf(t, stmt)
	if again := sqlOf(t, parseOne(t, d, first)); first != again {
		t.Fatalf("SQL round trip: %q became %q", first, again)
	}
	for _, dialect := range []keywords.SQLDialect{
		keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB,
		keywords.DialectSQLite, keywords.DialectOracle, keywords.DialectSnowflake,
		keywords.DialectBigQuery, keywords.DialectRedshift, keywords.DialectClickHouse,
		keywords.DialectDuckDB,
	} {
		tree, err := gosqlx.ParseWithDialect(sql, dialect)
		if err == nil {
			if len(tree.UncheckedStatements()) == 0 {
				t.Errorf("%s accepted the SQL Server COPY INTO options", dialect)
			}
			ast.ReleaseAST(tree)
		}
	}
}
