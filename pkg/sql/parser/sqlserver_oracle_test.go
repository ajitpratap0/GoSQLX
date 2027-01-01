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
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func vendorNode[T any](t *testing.T, n any) T {
	t.Helper()
	v, ok := n.(T)
	if !ok {
		t.Fatalf("got %T, want %T", n, v)
	}
	return v
}

func TestSQLServerVendorTree(t *testing.T) {
	stmt := func(sql string) ast.Statement { return parseOne(t, keywords.DialectSQLServer, sql) }
	m := vendorNode[*ast.MergeStatement](t, stmt("MERGE TOP (10) INTO t WITH (HOLDLOCK) AS d USING s ON d.id=s.id WHEN MATCHED THEN DELETE;"))
	if m.Top == nil || !m.Top.Parenthesized || len(m.TargetTable.TableHints) != 1 || m.TargetTable.TableHints[0] != "HOLDLOCK" || !m.TargetAliasAS {
		t.Fatal(m.SQL())
	}
	i := vendorNode[*ast.InsertStatement](t, stmt("INSERT INTO t WITH (TABLOCK) (a) SELECT a FROM s"))
	if i.Extras == nil || len(i.Extras.TableHints) != 1 || i.Extras.TableHints[0] != "TABLOCK" || i.Query == nil {
		t.Fatal(i.SQL())
	}
	q := vendorNode[*ast.SelectStatement](t, stmt("WITH XMLNAMESPACES ('u' AS ns) SELECT NEXT VALUE FOR s OVER (ORDER BY a) FROM OPENXML(@h, '/a', 1) WITH (a INT '@a') AS x"))
	if q.With == nil || q.With.Prefix == nil || len(q.With.Prefix.XMLNamespaces) != 1 || q.With.Prefix.XMLNamespaces[0].Prefix != "ns" {
		t.Fatal(q.SQL())
	}
	seq := vendorNode[*ast.NextValueForExpression](t, q.Columns[0])
	if seq.Over == nil || len(seq.Over.OrderBy) != 1 {
		t.Fatal(seq.SQL())
	}
	f := q.From[0].TableFunc
	if f == nil || f.Extras == nil || len(f.Extras.OpenXML) != 1 || f.Extras.OpenXML[0].Type != "INT" || len(f.Children()) != 5 {
		t.Fatal(q.SQL())
	}
	u := vendorNode[*ast.UpdateStatement](t, stmt("WITH CHANGE_TRACKING_CONTEXT (@c) UPDATE t SET a.WRITE('x', 0, 1), b = 2"))
	w := vendorNode[*ast.WriteExpression](t, u.Assignments[0].Value)
	if u.With == nil || u.With.Prefix == nil || u.With.Prefix.ChangeTrackingContext == nil || len(w.Children()) != 3 || len(u.Assignments) != 2 {
		t.Fatal(u.SQL())
	}
	part := vendorNode[*ast.TruncateStatement](t, stmt("TRUNCATE TABLE t WITH (PARTITIONS (1, 3 TO 5))"))
	if len(part.Partitions) != 2 || part.Partitions[0].End != nil || part.Partitions[1].End.SQL() != "5" || len(part.Children()) != 3 {
		t.Fatal(part.SQL())
	}
	key := vendorNode[*ast.SymmetricKeyStatement](t, stmt("OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE cert"))
	if key.Action != "OPEN" || key.Protection != "CERTIFICATE" || key.Protector.Name != "cert" {
		t.Fatal(key.SQL())
	}
	vendorNode[*ast.SymmetricKeyStatement](t, stmt("CLOSE SYMMETRIC KEY k"))
	vendorNode[*ast.SendStatement](t, stmt("SEND ON CONVERSATION @h MESSAGE TYPE m (@body)"))
	vendorNode[*ast.ReceiveStatement](t, stmt("RECEIVE TOP (1) message_body FROM q"))
}

func TestOracleVendorTree(t *testing.T) {
	stmt := func(sql string) ast.Statement { return parseOne(t, keywords.DialectOracle, sql) }
	q := vendorNode[*ast.SelectStatement](t, stmt("SELECT CAST(a AS NUMBER DEFAULT 0 ON CONVERSION ERROR), CURSOR(SELECT a FROM t), INTERVAL '1' YEAR(2) TO MONTH, 1.5f, 1.5d FROM t WHERE a IS OF (TYPE ty) FETCH APPROX FIRST 5 ROWS ONLY"))
	c := vendorNode[*ast.CastExpression](t, q.Columns[0])
	if c.ConversionDefault == nil || len(c.Children()) != 2 || q.Fetch == nil || !q.Fetch.Approx {
		t.Fatal(q.SQL())
	}
	cursor := vendorNode[*ast.FunctionCall](t, q.Columns[1])
	if !vendorNode[*ast.SubqueryExpression](t, cursor.Arguments[0]).Bare {
		t.Fatal(cursor.SQL())
	}
	interval := vendorNode[*ast.IntervalExpression](t, q.Columns[2])
	if interval.YearPrecision == nil || *interval.YearPrecision != 2 {
		t.Fatal(interval.SQL())
	}
	for _, n := range q.Columns[3:] {
		if vendorNode[*ast.LiteralValue](t, n).Type != "float" {
			t.Fatal(q.SQL())
		}
	}
	pred := vendorNode[*ast.IsPredicateExpression](t, q.Where)
	if !pred.TypeKeyword || len(pred.TypeNames) != 1 {
		t.Fatal(pred.SQL())
	}
	v := vendorNode[*ast.CreateViewStatement](t, stmt("CREATE JSON RELATIONAL DUALITY VIEW dv AS SELECT JSON {'_id' : t.id} FROM t WITH INSERT UPDATE DELETE"))
	json := vendorNode[*ast.ObjectLiteral](t, vendorNode[*ast.SelectStatement](t, v.Query).Columns[0])
	if !v.Duality || len(v.DualityActions) != 3 || !json.JSON || len(json.Children()) != 2 {
		t.Fatal(v.SQL())
	}
	idx := vendorNode[*ast.CreateIndexStatement](t, stmt("CREATE VECTOR INDEX vi ON t (v) ORGANIZATION INMEMORY NEIGHBOR GRAPH DISTANCE COSINE WITH TARGET ACCURACY 95"))
	if idx.Vector == nil || idx.Vector.Distance != "COSINE" || idx.Vector.Accuracy == nil {
		t.Fatal(idx.SQL())
	}
}

func TestSQLServerOracleRejections(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{keywords.DialectPostgreSQL, "MERGE TOP (10) INTO t USING s ON t.a=s.a WHEN MATCHED THEN DELETE"},
		{keywords.DialectPostgreSQL, "INSERT INTO t WITH (TABLOCK) SELECT a FROM s"},
		{keywords.DialectOracle, "WITH XMLNAMESPACES ('u' AS ns) SELECT a FROM t"},
		{keywords.DialectMariaDB, "SELECT NEXT VALUE FOR s OVER (ORDER BY a) FROM t"},
		{keywords.DialectMySQL, "SELECT JSON_ARRAY(1, 2 NULL ON NULL)"},
		{keywords.DialectPostgreSQL, "SELECT 1.5f FROM t"},
		{keywords.DialectSQLServer, "SELECT CURSOR(SELECT a FROM t) FROM dual"},
		{keywords.DialectMySQL, "SELECT * FROM t WHERE a MEMBER OF b"},
		{keywords.DialectSQLServer, "SELECT CAST(a AS NUMBER DEFAULT 0 ON CONVERSION ERROR) FROM t"},
		{keywords.DialectPostgreSQL, "SELECT INTERVAL '1' YEAR(2) TO MONTH"},
		{keywords.DialectPostgreSQL, "SELECT a MULTISET UNION DISTINCT b FROM t"},
		{keywords.DialectPostgreSQL, "ALTER TABLE t DROP (a, b)"},
		{keywords.DialectOracle, "CREATE VECTOR INDEX vi ON t (v) WITH (METRIC = 'cosine')"},
		{keywords.DialectSQLServer, "CREATE VECTOR INDEX vi ON t (v) ORGANIZATION INMEMORY NEIGHBOR GRAPH"},
		{keywords.DialectSQLServer, "UPDATE t SET a.WRITE('x', 1)"},
		{keywords.DialectSQLServer, "SELECT NEXT VALUE FOR s OVER (PARTITION BY a ORDER BY b) FROM t"},
		{keywords.DialectSQLServer, "TRUNCATE TABLE t WITH (PARTITIONS (1 TO))"},
		{keywords.DialectOracle, "SELECT XMLQUERY('/a' PASSING x) FROM t"},
		{keywords.DialectOracle, "SELECT CAST(x AS NUMBER DEFAULT 0) FROM t"},
		{keywords.DialectOracle, "SELECT * FROM t WHERE a IS OF (TYPE)"},
	} {
		tree, err := parseIn(tc.dialect, tc.sql)
		if err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %s", tc.dialect, tc.sql)
		}
	}
}

func TestVendorSQLMutations(t *testing.T) {
	tree, err := parseIn(keywords.DialectSQLServer, "SELECT NEXT VALUE FOR s OVER (ORDER BY oldcol) FROM OPENXML(@h, '/a') WITH (oldcol INT '@a')")
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	ast.Inspect(tree, func(n ast.Node) bool {
		if id, ok := n.(*ast.Identifier); ok && id.Name == "oldcol" {
			id.Name = "newcol"
		}
		return true
	})
	if got := tree.SQL(); strings.Count(got, "newcol") != 2 || strings.Contains(got, "oldcol") {
		t.Fatal(got)
	}
}

// Some of the same tokens already have interpretations in other dialects,
// including ordinary function calls, cursor commands and implicit aliases.
func TestSQLServerOraclePreserveAcceptance(t *testing.T) {
	for _, tc := range []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{"", "SELECT JSON_OBJECT(*) FROM t"},
		{"generic", "SELECT JSON_OBJECT(*) FROM t"},
		{"postgresql", "SELECT JSON_OBJECT(*) FROM t"},
		{"", "CLOSE SYMMETRIC KEY k"},
		{"generic", "CLOSE SYMMETRIC KEY k"},
		{"redshift", "CLOSE SYMMETRIC KEY k"},
		{"sqlserver", "SELECT XMLAGG(XMLELEMENT(e, a) ORDER BY a).getClobVal() FROM t"},
		{"sqlserver", "SELECT * FROM t FETCH APPROX FIRST 5 ROWS ONLY"},
		{"oracle", "SELECT XMLQUERY(x) FROM t"},
		{"oracle", "SELECT a member FROM t"},
		{"oracle", "SELECT a multiset UNION SELECT b FROM t"},
		{"sqlserver", "SELECT CHANGETABLE(changes + 1)"},
		{"sqlserver", "WITH XMLNAMESPACES(a) AS (SELECT 1) SELECT a FROM XMLNAMESPACES"},
	} {
		tree, err := parseIn(tc.dialect, tc.sql)
		if err != nil {
			t.Errorf("%s: %s: %v", tc.dialect, tc.sql, err)
		} else {
			ast.ReleaseAST(tree)
		}
	}
}
