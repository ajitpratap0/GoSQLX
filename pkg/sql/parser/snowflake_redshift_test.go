// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parser_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Exercise the AST writer independently of the formatter's guide tests.
func warehouseTree[T ast.Statement](t *testing.T, dialect keywords.SQLDialect, sql string) T {
	t.Helper()
	tree, err := parser.ParseWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	if len(tree.Statements) != 1 {
		t.Fatalf("%s split into %d statements", sql, len(tree.Statements))
	}
	stmt, ok := tree.Statements[0].(T)
	if !ok {
		t.Fatalf("%s: unexpected %T", sql, tree.Statements[0])
	}
	out := tree.SQL()
	again, err := parser.ParseWithDialect(out, dialect)
	if err != nil {
		t.Fatalf("reparse %s: %v", out, err)
	}
	defer ast.ReleaseAST(again)
	if again.SQL() != out {
		t.Errorf("unstable SQL: %s -> %s", out, again.SQL())
	}
	return stmt
}

func TestSnowflakeStructuredForms(t *testing.T) {
	const sf = keywords.DialectSnowflake
	m := warehouseTree[*ast.MergeStatement](t, sf, "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE ALL BY NAME WHEN NOT MATCHED THEN INSERT ALL BY NAME")
	if len(m.WhenClauses) != 2 {
		t.Fatal("missing MERGE arms")
	}
	for i, kind := range []string{"UPDATE", "INSERT"} {
		a := m.WhenClauses[i].Action
		if a == nil || a.ActionType != kind || !a.AllColumns || a.By != "NAME" {
			t.Errorf("action %d: %+v", i, a)
		}
	}
	s := warehouseTree[*ast.SelectStatement](t, sf, "SELECT {* EXCLUDE a}, TRANSFORM(arr, x INT -> x + 1) FROM db..t START WITH parent IS NULL CONNECT BY PRIOR id = parent")
	if s.StartWith == nil || s.ConnectBy == nil || s.From[0].Name != "db..t" {
		t.Fatal("missing hierarchy or omitted schema")
	}
	var wildcard, typed bool
	ast.Inspect(s, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.StarExpression:
			wildcard = len(x.Exclude) == 1 && x.Exclude[0] == "a"
		case *ast.LambdaParameter:
			typed = x.Name.Name == "x" && x.DataType == "INT"
		}
		return true
	})
	if !wildcard || !typed {
		t.Fatalf("wildcard=%v, typed parameter=%v", wildcard, typed)
	}
	c := warehouseTree[*ast.CreateTableStatement](t, sf, "CREATE OR ALTER TABLE t (a INT WITH MASKING POLICY p USING (a, b), b INT WITH TAG (t = 'v')) WITH ROW ACCESS POLICY rp ON (b)")
	if !c.OrAlter || c.RowAccess == nil || c.RowAccess.Name != "rp" || len(c.RowAccess.Columns) != 1 {
		t.Fatal("missing table properties")
	}
	mask, ok := c.Columns[0].Constraints[0].Expr.(*ast.PolicyBinding)
	if !ok || mask.Name != "p" || len(mask.Columns) != 2 || mask.Columns[1] != "b" {
		t.Fatalf("mask: %+v", mask)
	}
	v := warehouseTree[*ast.CreateViewStatement](t, sf, "CREATE VIEW v (a COMMENT 'hi') COPY GRANTS AS SELECT a FROM t")
	if v.ColumnComments[0] != "hi" || len(v.Options) != 1 || v.Options[0].Name != "COPY GRANTS" {
		t.Fatal("missing view properties")
	}
	template := warehouseTree[*ast.CreateTableStatement](t, sf, "CREATE TABLE t USING TEMPLATE (SELECT * FROM src)")
	if !template.UsingTemplate || template.AsQuery == nil {
		t.Fatal("missing template query")
	}
	flow := warehouseTree[*ast.FlowStatement](t, sf, "SHOW TABLES ->> SELECT * FROM $1")
	if len(flow.Children()) != 2 || !strings.HasSuffix(flow.SQL(), "FROM $1") {
		t.Fatalf("flow: %s", flow.SQL())
	}
	if _, ok := flow.Steps[0].(*ast.ShowStatement); !ok {
		t.Fatalf("flow head: %T", flow.Steps[0])
	}
	proc := warehouseTree[*ast.AnonymousProcedureStatement](t, sf, "WITH p AS PROCEDURE () RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN 1; END; $$ CALL p()")
	if proc.Returns != "INT" || proc.Body == nil || proc.Call.Name != "p" {
		t.Fatal("missing anonymous procedure fields")
	}
}

func TestRedshiftStructuredForms(t *testing.T) {
	const rs = keywords.DialectRedshift
	s := warehouseTree[*ast.SelectStatement](t, rs, "SELECT s.a[0].b FROM t, t.arr AS x AT i, UNPIVOT t.o AS v AT k")
	field, ok := s.Columns[0].(*ast.FieldAccessExpression)
	if !ok || field.Field != "b" || !field.Bare {
		t.Fatalf("SUPER field: %+v", field)
	}
	if _, ok := field.Expr.(*ast.ArraySubscriptExpression); !ok {
		t.Fatalf("SUPER subscript: %T", field.Expr)
	}
	if len(s.From) != 3 || s.From[1].Modifiers.WithOffset.Alias != "i" || !s.From[2].Modifiers.UnpivotObject || s.From[2].Modifiers.WithOffset.Alias != "k" {
		t.Fatal("missing PartiQL fields")
	}
	set := warehouseTree[*ast.SetOperation](t, rs, "SELECT a FROM t MINUS SELECT a FROM s")
	if !set.Minus || set.Operator != "EXCEPT" {
		t.Fatal("MINUS must be a set operation")
	}
	m := warehouseTree[*ast.MergeStatement](t, rs, "MERGE INTO t USING s ON t.id = s.id REMOVE DUPLICATES")
	if !m.RemoveDuplicates || len(m.WhenClauses) != 0 {
		t.Fatal("missing simplified MERGE")
	}
	a := warehouseTree[*ast.AlterStatement](t, rs, "ALTER TABLE t ADD PARTITION (dt = '2025') LOCATION 's3://b/'")
	op, ok := a.Operation.(*ast.AlterTableOperation)
	if !ok || op.Type != ast.AddExternalPartition || op.Location != "s3://b/" || len(op.Children()) != 1 {
		t.Fatalf("partition: %+v", op)
	}
	p := warehouseTree[*ast.RedshiftPolicyStatement](t, rs, "CREATE MASKING POLICY p WITH (a INT) USING (a + 1)")
	if p.Kind != "MASKING" || len(p.Parameters) != 1 || p.Using == nil {
		t.Fatal("missing policy input or expression")
	}
	attach := warehouseTree[*ast.RedshiftPolicyStatement](t, rs, "ATTACH RLS POLICY p ON t TO ROLE r")
	if !attach.Attach || attach.Table.Name != "t" || attach.Principal.Name != "r" {
		t.Fatal("missing policy target")
	}
	ds := warehouseTree[*ast.DatashareStatement](t, rs, "ALTER DATASHARE ds ADD TABLE public.t")
	if ds.Action != "ADD" || len(ds.Objects) != 1 || ds.Objects[0].Name != "public.t" {
		t.Fatal("missing datashare object")
	}
	warehouseTree[*ast.UseStatement](t, rs, "USE db")
	warehouseTree[*ast.CancelStatement](t, rs, "CANCEL 123")
	warehouseTree[*ast.CreateGroupStatement](t, rs, "CREATE GROUP g WITH USER u")
}

// TestSnowflakeTypedLambdaLists covers parameter lists with types, which keep
// their parentheses, and lists that only look like one.
func TestSnowflakeTypedLambdaLists(t *testing.T) {
	const sf = keywords.DialectSnowflake
	for sql, types := range map[string][]string{
		"SELECT REDUCE(a, 0, (acc INT, x INT) -> acc + x) FROM t":                          {"acc INT", "x INT"},
		"SELECT REDUCE(a, 0, (acc INT, x) -> acc + x) FROM t":                              {"acc INT"},
		"SELECT REDUCE(a, 0, (acc, x INT) -> acc + x) FROM t":                              {"x INT"},
		"SELECT REDUCE(a, 0, (acc NUMBER(10,2), \"X y\" VARIANT) -> acc + \"X y\") FROM t": {"acc NUMBER(10,2)", "\"X y\" VARIANT"},
		"SELECT TRANSFORM(a, (x INT) -> x + 1) FROM t":                                     {"x INT"},
		"SELECT FILTER(a, (x INT) -> x > 1) FROM t":                                        {"x INT"},
	} {
		s := warehouseTree[*ast.SelectStatement](t, sf, sql)
		var got []string
		ast.Inspect(s, func(n ast.Node) bool {
			if p, ok := n.(*ast.LambdaParameter); ok {
				got = append(got, p.SQL())
			}
			return true
		})
		if !slices.Equal(got, types) {
			t.Errorf("%s: typed parameters %q, want %q", sql, got, types)
		}
		if out := s.SQL(); out != sql {
			t.Errorf("SQL() = %s, want %s", out, sql)
		}
	}
	for _, sql := range []string{
		"SELECT (a b) FROM t",
		"SELECT (a INT, x INT) FROM t",
		"SELECT (a INT, x INT",
		"SELECT (a INT,",
		"SELECT (a INT, 1) -> a",
		"SELECT (a INT, x + 1) -> a",
		"SELECT (t.a INT) -> 1",
		"SELECT (a + 1 INT) -> 1",
	} {
		_, err := parser.ParseWithDialect(sql, sf)
		if err == nil || !strings.Contains(err.Error(), "expected )") {
			t.Errorf("%s: error %v, want the missing parenthesis", sql, err)
		}
	}
	if _, err := parser.ParseWithDialect("SELECT f((a INT, x INT) -> a) FROM t", keywords.DialectClickHouse); err == nil {
		t.Error("ClickHouse accepted types in a lambda's parameter list")
	}
}

func TestSnowflakeRedshiftDialectBoundaries(t *testing.T) {
	for _, sql := range []string{
		"SELECT id FROM t START WITH parent IS NULL CONNECT BY PRIOR id = parent",
		"MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE ALL BY NAME WHEN NOT MATCHED THEN INSERT ALL BY NAME",
		"SELECT {*} FROM t",
		"SELECT {* EXCLUDE a} FROM t",
		"SELECT OBJECT_CONSTRUCT(* EXCLUDE a) FROM t",
		"SELECT TRANSFORM(arr, x INT -> x + 1) FROM t",
		"SELECT * FROM db..t",
		"CREATE OR ALTER TABLE t (a INT)",
		"CREATE TABLE t USING TEMPLATE (SELECT * FROM src)",
		"CREATE TABLE t (a INT WITH MASKING POLICY p USING (a, b), b INT)",
		"CREATE TABLE t (a INT WITH TAG (t = 'v'))",
		"CREATE TABLE t (a INT) WITH ROW ACCESS POLICY p ON (a)",
		"CREATE VIEW v WITH ROW ACCESS POLICY p ON (a) AS SELECT a FROM t",
		"CREATE VIEW v (a COMMENT 'hi') COPY GRANTS AS SELECT a FROM t",
		"ALTER TABLE t ADD COLUMN a INT, b INT",
		"ALTER TABLE t DROP CLUSTERING KEY",
		"ALTER TABLE t SUSPEND RECLUSTER",
		"ALTER TABLE t RESUME RECLUSTER",
		"DESC RESULT 'abc'",
		"COMMENT IF EXISTS ON TABLE t IS 'hi'",
		"SELECT * FROM SEMANTIC_VIEW(sales DIMENSIONS customers.region METRICS orders.total)",
		"SHOW TABLES ->> SELECT * FROM $1",
		"WITH p AS PROCEDURE () RETURNS INT LANGUAGE SQL AS $$ BEGIN RETURN 1; END; $$ CALL p()",
		"SELECT * FROM t, t.arr AS x AT i",
		"SELECT * FROM t, UNPIVOT t.o AS v AT k",
		"SELECT a INTO #tmp FROM t",
		"SELECT * FROM #tmp",
		"MERGE INTO t USING s ON t.id = s.id REMOVE DUPLICATES",
		"SELECT APPROXIMATE PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY a) FROM t",
		"ALTER TABLE t ALTER COLUMN a ENCODE zstd",
		"ALTER TABLE t ADD PARTITION (dt = '2025-01-01') LOCATION 's3://bucket/path'",
		"ALTER TABLE t ROW LEVEL SECURITY ON",
		"CREATE RLS POLICY p WITH (a INT) USING (a = 1)",
		"ATTACH RLS POLICY p ON t TO ROLE r",
		"CREATE MASKING POLICY p WITH (a INT) USING (a + 1)",
		"ATTACH MASKING POLICY p ON t (a) TO ROLE r",
		"CREATE DATASHARE ds SET PUBLICACCESSIBLE TRUE",
		"ALTER DATASHARE ds ADD TABLE public.t",
		"DROP DATASHARE ds",
		"CANCEL 123",
		"USE db",
		"GRANT USAGE ON DATASHARE ds TO NAMESPACE 'abc'",
		"REVOKE USAGE ON DATASHARE ds FROM ACCOUNT '123456789012'",
		"ALTER DATASHARE ds ADD SCHEMA public",
		"ALTER DATASHARE ds ADD ALL TABLES IN SCHEMA public",
		"ALTER DATASHARE ds SET PUBLICACCESSIBLE FALSE",
		"ATTACH MASKING POLICY p ON t (a) TO PUBLIC PRIORITY 10",
		"CREATE TABLE t (a INT MASKING POLICY p TAG (k = 'v'))",
		"CREATE VIEW v (a MASKING POLICY p) AS SELECT a FROM t",
		"CREATE TABLE t (a INT) TAG (k = 'v')",
		"CREATE VIEW v WITH TAG (k = 'v') AS SELECT a FROM t",
		"WITH p AS PROCEDURE () RETURNS INT LANGUAGE JAVASCRIPT AS $$ return 1; $$ CALL p()",
		"DETACH MASKING POLICY p ON t (a) FROM ROLE r",
		"DETACH RLS POLICY p ON TABLE t, u FROM user, ROLE r, PUBLIC",
		"ALTER DATASHARE d ADD FUNCTION f(int)",
		"ALTER TABLE t ROW LEVEL SECURITY ON FOR DATASHARES",
		"CANCEL 123 'cancelled'",
	} {
		for _, d := range []keywords.SQLDialect{keywords.DialectPostgreSQL, keywords.DialectSQLite} {
			if tree, err := parser.ParseWithDialect(sql, d); err == nil {
				ast.ReleaseAST(tree)
				t.Errorf("%s accepted %s", d, sql)
			}
		}
	}
	const group = "CREATE GROUP g WITH USER u"
	warehouseTree[*ast.UtilityStatement](t, keywords.DialectPostgreSQL, group)
	if tree, err := parser.ParseWithDialect(group, keywords.DialectSQLite); err == nil {
		ast.ReleaseAST(tree)
		t.Errorf("SQLite accepted %s", group)
	}
	for _, tc := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{"sqlite", "SELECT s.a[0].b FROM t"},
		{"snowflake", "SELECT * FROM t START WITH parent IS NULL"},
		{"snowflake", "SELECT * FROM t CONNECT BY NOCYCLE PRIOR id = parent"},
		{"snowflake", "SELECT {* EXCLUDE a, 'k':1} FROM t"},
		{"snowflake", "SELECT * FROM $1"},
		{"snowflake", "SELECT 1 ->>"},
		{"snowflake", "CREATE TABLE t (a INT WITH MASKING POLICY p USING ())"},
		{"snowflake", "MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN UPDATE ALL BY POSITION"},
		{"redshift", "SELECT APPROXIMATE PERCENTILE_DISC(0.5) FROM t"},
		{"redshift", "SELECT * FROM t, t.arr AS x AT"},
		{"redshift", "ALTER TABLE t ADD PARTITION (a = 1)"},
		{"redshift", "CREATE MASKING POLICY p WITH (a INT) USING ()"},
		{"redshift", "ATTACH MASKING POLICY p ON t TO PUBLIC"},
		{"redshift", "CANCEL foo"},
		{"redshift", "MERGE INTO t USING s ON t.id=s.id REMOVE"},
		{"clickhouse", "ATTACH RLS POLICY p ON t TO ROLE r"},
		{"mysql", "ALTER TABLE t ADD PARTITION (dt = '2025') LOCATION 's3://b/'"},
		{"sqlserver", "GRANT USAGE ON DATASHARE ds TO NAMESPACE 'abc'"},
	} {
		if tree, err := parser.ParseWithDialect(tc.sql, tc.d); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %s", tc.d, tc.sql)
		}
	}
}

// With a FROM clause, the legacy parse outside the three MINUS dialects
// is an implicit table alias followed by a second SELECT. Without FROM,
// only SQL Server accepts the adjacent statements.
func TestMinusCompatibility(t *testing.T) {
	for _, sql := range []string{"SELECT a FROM t MINUS SELECT a FROM s", "SELECT 1 MINUS SELECT 2"} {
		for _, d := range []keywords.SQLDialect{"", "generic", "postgresql", "sqlserver", "mysql", "mariadb", "sqlite", "clickhouse", "bigquery"} {
			var tree *ast.AST
			var err error
			if d == "" {
				tree, err = gosqlx.Parse(sql)
			} else {
				tree, err = gosqlx.ParseWithDialect(sql, d)
			}
			if sql == "SELECT 1 MINUS SELECT 2" && d != "sqlserver" {
				if err == nil {
					ast.ReleaseAST(tree)
					t.Errorf("%q accepted %s", d, sql)
				}
				continue
			}
			if err != nil {
				t.Errorf("%q: %s: %v", d, sql, err)
				continue
			}
			if len(tree.Statements) != 2 {
				t.Errorf("%q: unexpected MINUS parse: %s", d, tree.SQL())
			}
			ast.ReleaseAST(tree)
		}
		for _, d := range []keywords.SQLDialect{"snowflake", "oracle", "redshift"} {
			if !warehouseTree[*ast.SetOperation](t, d, sql).Minus {
				t.Errorf("%s lost MINUS", d)
			}
		}
	}
}

func TestRedshiftAdjacentXOR(t *testing.T) {
	for _, left := range []string{"a", "1", "(a)", "a[1]", "'a'", "α", `"a"`} {
		s := warehouseTree[*ast.SelectStatement](t, "redshift", "SELECT "+left+"#b FROM #tmp")
		if b, ok := s.Columns[0].(*ast.BinaryExpression); !ok || b.Operator != "#" || s.From[0].Name != "#tmp" {
			t.Errorf("unexpected XOR or temporary name: %s", s.SQL())
		}
	}
}

func TestRedshiftMaskingIfNotExists(t *testing.T) {
	p := warehouseTree[*ast.RedshiftPolicyStatement](t, "redshift", "CREATE MASKING POLICY IF NOT EXISTS p WITH (a INT) USING (a + 1)")
	if !p.IfNotExists || p.Name.Name != "p" || p.Using == nil {
		t.Fatal(p.SQL())
	}
}

func TestRedshiftAdministrativeForms(t *testing.T) {
	const rs = keywords.DialectRedshift
	g := warehouseTree[*ast.CreateGroupStatement](t, rs, "CREATE GROUP g USER a, b")
	if g.With || len(g.Users) != 2 {
		t.Fatal(g.SQL())
	}
	if len(warehouseTree[*ast.CreateGroupStatement](t, rs, "CREATE GROUP g").Users) != 0 {
		t.Fatal("unexpected members")
	}
	share := warehouseTree[*ast.DatashareStatement](t, rs, "CREATE DATASHARE d PUBLICACCESSIBLE = TRUE MANAGEDBY ADX")
	if share.Set || !share.Equals || !share.ManagedByADX || share.PublicAccessible == nil || !*share.PublicAccessible {
		t.Fatal(share.SQL())
	}
	inc := warehouseTree[*ast.DatashareStatement](t, rs, "ALTER DATASHARE d SET INCLUDENEW FALSE FOR SCHEMA s")
	if inc.IncludeNew == nil || *inc.IncludeNew || inc.Schema.Name != "s" {
		t.Fatal(inc.SQL())
	}
	fn := warehouseTree[*ast.DatashareStatement](t, rs, "ALTER DATASHARE d ADD FUNCTION f(int), s.g()")
	if len(fn.Functions) != 2 || len(fn.Functions[0].Types) != 1 || len(fn.Children()) != 3 {
		t.Fatal(fn.SQL())
	}
	policy := warehouseTree[*ast.RedshiftPolicyStatement](t, rs, "CREATE RLS POLICY p WITH (a INT) AS t USING (t.a = 1)")
	if policy.Alias.Name != "t" || policy.Using == nil {
		t.Fatal(policy.SQL())
	}
	detach := warehouseTree[*ast.RedshiftPolicyStatement](t, rs, "DETACH RLS POLICY p ON TABLE t, u FROM user, ROLE r, PUBLIC")
	if !detach.Detach || !detach.TableKeyword || len(detach.MoreTables) != 1 || len(detach.MorePrincipals) != 2 || detach.MorePrincipals[1].Kind != "PUBLIC" || len(detach.Children()) != 5 {
		t.Fatal(detach.SQL())
	}
	rls := warehouseTree[*ast.AlterStatement](t, rs, "ALTER TABLE t ROW LEVEL SECURITY ON CONJUNCTION TYPE OR FOR DATASHARES").Operation.(*ast.AlterTableOperation)
	if !rls.ForDatashares || rls.Conjunction != "OR" {
		t.Fatal("missing row security options")
	}
	parts := warehouseTree[*ast.AlterStatement](t, rs, "ALTER TABLE t ADD PARTITION (a = 1) LOCATION 's3://b/1' PARTITION (a = 2) LOCATION 's3://b/2'").Operation.(*ast.AlterTableOperation)
	if len(parts.MorePartitions) != 1 || parts.MorePartitions[0].Location != "s3://b/2" || len(parts.Children()) != 2 {
		t.Fatal("missing partition")
	}
}

func TestSnowflakePolicyAndHandlerFields(t *testing.T) {
	const sf = keywords.DialectSnowflake
	table := warehouseTree[*ast.CreateTableStatement](t, sf, "CREATE TABLE t (a INT MASKING POLICY p TAG (k = 'v')) ROW ACCESS POLICY rp ON (a) WITH TAG (k = 'v')")
	if table.RowAccess == nil || table.RowAccess.With || table.Tags == nil || table.Tags.Type != "WITH TAG" || len(table.Columns[0].Constraints) != 2 {
		t.Fatal(table.SQL())
	}
	view := warehouseTree[*ast.CreateViewStatement](t, sf, "CREATE VIEW v (a WITH MASKING POLICY p USING (a, b) TAG (k = 'v') COMMENT 'hi', b) WITH ROW ACCESS POLICY rp ON (a) TAG (k = 'v') AS SELECT a,b FROM t")
	if len(view.ColumnPolicies[0]) != 2 || view.ColumnComments[0] != "hi" || view.Tags == nil || view.Tags.Type != "TAG" || view.RowAccess == nil || !view.RowAccess.With {
		t.Fatal(view.SQL())
	}
	var bindings, tags int
	ast.Inspect(view, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.PolicyBinding:
			bindings++
		case *ast.ColumnConstraint:
			if x.Type == "TAG" {
				tags++
			}
		}
		return true
	})
	if bindings != 2 || tags != 2 {
		t.Fatalf("walk saw %d policies and %d tags", bindings, tags)
	}
	proc := warehouseTree[*ast.AnonymousProcedureStatement](t, sf, "WITH p AS PROCEDURE (x INT) RETURNS TABLE (a INT) LANGUAGE PYTHON RUNTIME_VERSION = '3.11' PACKAGES = ('snowflake-snowpark-python') IMPORTS = ('@s/p.py') HANDLER = 'p.run' CALL p(1)")
	if proc.Language != "PYTHON" || !proc.ReturnsTable || len(proc.ReturnColumns) != 1 || proc.RuntimeVersion == nil || len(proc.Packages) != 1 || len(proc.Imports) != 1 || proc.Handler == nil || proc.Body != nil || len(proc.Children()) != 8 {
		t.Fatal(proc.SQL())
	}
}
