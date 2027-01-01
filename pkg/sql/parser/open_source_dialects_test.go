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

package parser

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The expected sets include the base parser's accepted spellings, even
// when they have a different tree, e.g. a SQLite type name or the Snowflake
// GET stage command. Only the vendor grammar builds the new nodes.
func TestOpenSourceDialectGates(t *testing.T) {
	pg, my, ma, sl := keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLite
	for _, tc := range []struct {
		sql      string
		dialects []keywords.SQLDialect
	}{
		{`SELECT a IS NOT JSON OBJECT, a IS JSON ARRAY, a IS JSON SCALAR FROM t`, []keywords.SQLDialect{pg, keywords.DialectOracle, keywords.DialectGeneric}},
		{`CREATE TABLE t (a text COMPRESSION lz4)`, []keywords.SQLDialect{pg, sl}},
		{`CREATE TABLE t (a int GENERATED ALWAYS AS (b * 2) VIRTUAL)`, gateDialects},
		{`INSERT INTO t (comp.f) VALUES (1)`, []keywords.SQLDialect{pg, keywords.DialectClickHouse}},
		{`CREATE TABLE t (j JSON, INDEX i ((CAST(j->'$.a' AS UNSIGNED ARRAY))))`, []keywords.SQLDialect{pg, my, sl, keywords.DialectGeneric, keywords.DialectSQLServer, keywords.DialectOracle, keywords.DialectSnowflake, keywords.DialectBigQuery, keywords.DialectRedshift, keywords.DialectClickHouse}},
		{`CREATE TABLE t (a TEXT COMPRESSED=zlib)`, []keywords.SQLDialect{ma}},
		{`CREATE TABLE t (a int UNIQUE NULLS NOT DISTINCT)`, []keywords.SQLDialect{pg}},
		{`CREATE TABLE t (a int, UNIQUE NULLS NOT DISTINCT (a))`, []keywords.SQLDialect{pg}},
		{`CREATE TABLE t (a int, EXCLUDE USING gist (a WITH =))`, []keywords.SQLDialect{pg}},
		{`CREATE TABLE t (a int, FOREIGN KEY (a) REFERENCES u(a) ON DELETE SET NULL (a))`, []keywords.SQLDialect{pg}},
		{`CREATE TABLE t (a text COMPRESSION pglz)`, []keywords.SQLDialect{pg, sl}},
		{`CREATE TABLE t (a int, p daterange, PRIMARY KEY (a, p WITHOUT OVERLAPS))`, []keywords.SQLDialect{pg, ma}},
		{`SELECT JSON_OBJECT('a' VALUE a NULL ON NULL WITH UNIQUE KEYS RETURNING jsonb) FROM t`, []keywords.SQLDialect{pg, keywords.DialectOracle}},
		{`SELECT JSON_ARRAY(a,b ABSENT ON NULL RETURNING jsonb) FROM t`, []keywords.SQLDialect{pg, keywords.DialectOracle}},
		{`SELECT JSON('{"a":1}' WITH UNIQUE KEYS)`, []keywords.SQLDialect{pg}},
		{`UPDATE t SET arr[1] = 2`, []keywords.SQLDialect{pg}},
		{`INSERT INTO t (arr[1], comp.f) VALUES (2, 1)`, []keywords.SQLDialect{pg}},
		{`UPDATE t SET a = 1 RETURNING WITH (OLD AS o, NEW AS n) o.a, n.a`, []keywords.SQLDialect{pg}},
		{`SELECT * FROM a JOIN b USING (x) AS j`, []keywords.SQLDialect{pg}},
		{`SELECT ts AT LOCAL FROM t`, []keywords.SQLDialect{pg, keywords.DialectOracle}},
		{`SELECT f(VARIADIC arr) FROM t`, []keywords.SQLDialect{pg}},
		{`SELECT a IS NFC NORMALIZED FROM t`, []keywords.SQLDialect{pg, sl}},
		{`SELECT INTERVAL(3) '1 s'`, []keywords.SQLDialect{pg, my, ma}},
		{`CREATE TABLE t OF ty (a WITH OPTIONS PRIMARY KEY)`, []keywords.SQLDialect{pg}},
		{`CREATE VIEW v WITH (security_barrier) AS SELECT a FROM t`, []keywords.SQLDialect{pg}},
		{`CREATE TABLE t IGNORE SELECT * FROM s`, []keywords.SQLDialect{my, ma}},
		{`CREATE TABLE t REPLACE SELECT * FROM s`, []keywords.SQLDialect{my, ma}},
		{`CREATE TABLE t SELECT * FROM s`, []keywords.SQLDialect{my, ma}},
		{`CREATE TABLE t IGNORE AS SELECT * FROM s`, []keywords.SQLDialect{my, ma}},
		{`CREATE TABLE t REPLACE AS SELECT * FROM s`, []keywords.SQLDialect{my, ma}},
		{`CREATE INDEX i ON t ((CAST(j->'$.a' AS UNSIGNED ARRAY)))`, []keywords.SQLDialect{my, pg, keywords.DialectRedshift}},
		{`SELECT * FROM { OJ a LEFT OUTER JOIN b ON a.id = b.id }`, []keywords.SQLDialect{my, ma, keywords.DialectSQLServer}},
		{`CREATE TABLE t (a INT) PARTITION BY RANGE (a) SUBPARTITION BY HASH (a) (PARTITION p0 VALUES LESS THAN (10) (SUBPARTITION s0 ENGINE = InnoDB))`, []keywords.SQLDialect{my, ma}},
		{`SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'oops'`, []keywords.SQLDialect{my, ma}},
		{`GET DIAGNOSTICS @n = NUMBER`, []keywords.SQLDialect{my, ma, keywords.DialectSnowflake}},
		{`IMPORT TABLE FROM 't.sdi'`, []keywords.SQLDialect{my}},
		{`ALTER INSTANCE ROTATE INNODB MASTER KEY`, []keywords.SQLDialect{my}},
		{`CLONE LOCAL DATA DIRECTORY = '/data/clone'`, []keywords.SQLDialect{my}},
		{`SELECT GROUP_CONCAT(a ORDER BY b LIMIT 2) FROM t`, []keywords.SQLDialect{ma, keywords.DialectBigQuery}},
		{`SELECT JSON_ARRAYAGG(a ORDER BY b LIMIT 2) FROM t`, []keywords.SQLDialect{ma, keywords.DialectBigQuery}},
		{`CREATE TABLE t (v VECTOR(3) NOT NULL, VECTOR INDEX (v) M=8 DISTANCE=cosine)`, []keywords.SQLDialect{ma}},
		{`SELECT GROUP_CONCAT(a LIMIT 2 OFFSET 1) FROM t`, []keywords.SQLDialect{ma}},
		{`SELECT JSON_ARRAYAGG(a ORDER BY b LIMIT 1, 2) FROM t`, []keywords.SQLDialect{ma}},
		{`SELECT a NOT NULL FROM t`, []keywords.SQLDialect{sl}},
		{`INSERT INTO t(a) VALUES(1) ON CONFLICT(a) DO NOTHING ON CONFLICT DO NOTHING`, []keywords.SQLDialect{sl}},
		{`DELETE FROM t INDEXED BY i`, []keywords.SQLDialect{sl}},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			for _, d := range gateDialects {
				tree, err := ParseWithDialect(tc.sql, d)
				if err != nil {
					if slices.Contains(tc.dialects, d) {
						t.Errorf("%s rejected: %v", d, err)
					}
					continue
				}
				if !slices.Contains(tc.dialects, d) {
					t.Errorf("%s unexpectedly parsed %s", d, tree.SQL())
				}
				out := tree.SQL()
				ast.ReleaseAST(tree)
				again, err := ParseWithDialect(out, d)
				if err != nil {
					t.Errorf("%s AST SQL %q: %v", d, out, err)
					continue
				}
				if again.SQL() != out {
					t.Errorf("%s unstable AST SQL %q -> %q", d, out, again.SQL())
				}
				ast.ReleaseAST(again)
			}
		})
	}
}

func openSourceNode[T ast.Node](t *testing.T, d keywords.SQLDialect, sql string) T {
	t.Helper()
	tree, err := ParseWithDialect(sql, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ast.ReleaseAST(tree) })
	var found T
	ok := false
	ast.Inspect(tree, func(n ast.Node) bool {
		if v, match := n.(T); match && !ok {
			found = v
			ok = true
		}
		return !ok
	})
	if !ok {
		t.Fatalf("%q: missing %T", sql, found)
	}
	return found
}

func TestOpenSourceTrees(t *testing.T) {
	const pg = keywords.DialectPostgreSQL
	const my = keywords.DialectMySQL
	const ma = keywords.DialectMariaDB
	const sl = keywords.DialectSQLite
	table := openSourceNode[*ast.CreateTableStatement](t, pg, "CREATE TABLE t (a text COMPRESSION pglz UNIQUE NULLS NOT DISTINCT, b int, FOREIGN KEY (a,b) REFERENCES u ON DELETE SET NULL (b), UNIQUE NULLS DISTINCT (b))")
	if table.Columns[0].Constraints[0].Value != "pglz" || table.Columns[0].Constraints[1].Keyword != "NULLS NOT DISTINCT" || table.Constraints[1].Keyword != "NULLS DISTINCT" || !slices.Equal(table.Constraints[0].References.DeleteColumns, []string{"b"}) {
		t.Errorf("constraint fields: %s", table.SQL())
	}
	typed := openSourceNode[*ast.CreateTableStatement](t, pg, "CREATE TABLE t OF ty (a WITH OPTIONS PRIMARY KEY)")
	if typed.OfType != "ty" || !typed.Columns[0].WithOptions || typed.Columns[0].Type != "" {
		t.Errorf("typed table: %s", typed.SQL())
	}
	call := openSourceNode[*ast.FunctionCall](t, pg, "SELECT JSON_OBJECT('a' VALUE x NULL ON NULL WITH UNIQUE KEYS RETURNING jsonb) FROM t")
	if call.Extras == nil || len(call.Extras.Tail) != 3 || len(call.Children()) != 4 {
		t.Fatalf("JSON clauses: %s", call.SQL())
	}
	last, ok := call.Extras.Tail[2].(*ast.KeywordArgument)
	if !ok || last.Keyword != "RETURNING" || last.TypeName != "jsonb" {
		t.Errorf("JSON returning: %#v", last)
	}
	arg := openSourceNode[*ast.KeywordArgument](t, pg, "SELECT f(1, VARIADIC arr)")
	if arg.Keyword != "VARIADIC" || len(arg.Children()) != 1 || !arg.Comma {
		t.Errorf("argument: %#v", arg)
	}
	ins := openSourceNode[*ast.InsertStatement](t, pg, "INSERT INTO t (arr[1], comp.f) VALUES (2,1) RETURNING WITH (NEW AS n, OLD AS o) n.f")
	arr, ok := ins.Columns[0].(*ast.ArraySubscriptExpression)
	if !ok || len(arr.Indices) != 1 {
		t.Fatalf("target: %T", ins.Columns[0])
	}
	field, ok := ins.Columns[1].(*ast.Identifier)
	if !ok || field.Table != "comp" || field.Name != "f" {
		t.Errorf("field: %#v", field)
	}
	if ins.Extras == nil || len(ins.Extras.ReturningAliases) != 2 || !ins.Extras.ReturningAliases[1].Old || ins.Extras.ReturningAliases[0].Name != "n" {
		t.Errorf("aliases: %#v", ins.Extras)
	}
	join := openSourceNode[*ast.JoinClause](t, pg, "SELECT j.x FROM a JOIN b AS r USING (x) AS j")
	if join.Right.Alias != "r" || join.Right.ColumnAliases == nil || join.Right.ColumnAliases.UsingAlias != "j" {
		t.Errorf("join: %#v", join)
	}
	ctas := openSourceNode[*ast.CreateTableStatement](t, my, "CREATE TABLE t IGNORE SELECT * FROM src")
	if ctas.AsConflict != "IGNORE" || !ctas.OmitQueryAS || ctas.AsQuery == nil {
		t.Errorf("CREATE TABLE SELECT: %s", ctas.SQL())
	}
	cast := openSourceNode[*ast.CastExpression](t, my, "CREATE INDEX i ON t ((CAST(j->'$.a' AS UNSIGNED ARRAY)))")
	if !cast.Array || !strings.EqualFold(cast.Type, "UNSIGNED") {
		t.Errorf("array cast: %#v", cast)
	}
	group := openSourceNode[*ast.JoinGroup](t, my, "SELECT * FROM { OJ a LEFT OUTER JOIN b ON a.id=b.id }")
	if !group.ODBC || len(group.Joins) != 1 || group.Joins[0].Condition == nil {
		t.Errorf("join group: %#v", group)
	}
	signal := openSourceNode[*ast.SignalStatement](t, my, "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='oops', MYSQL_ERRNO=1001")
	if signal.SQLState != "45000" || len(signal.Children()) != 2 || signal.Items[0].Name != "MESSAGE_TEXT" {
		t.Errorf("signal: %#v", signal)
	}
	diag := openSourceNode[*ast.GetDiagnosticsStatement](t, my, "GET DIAGNOSTICS CONDITION 1 @n = MYSQL_ERRNO")
	if diag.Condition == nil || len(diag.Children()) != 2 || diag.Items[0].Name != "MYSQL_ERRNO" {
		t.Errorf("diagnostics: %#v", diag)
	}
	files := openSourceNode[*ast.ImportTableStatement](t, my, "IMPORT TABLE FROM 'a.sdi','b.sdi'")
	if len(files.Children()) != 2 {
		t.Errorf("import: %#v", files)
	}
	vec := openSourceNode[*ast.TableConstraint](t, ma, "CREATE TABLE t (v VECTOR(3) NOT NULL, VECTOR INDEX (v) M=8 DISTANCE=cosine)")
	if vec.Type != "VECTOR" || vec.Tail == nil || len(vec.Tail.Options) != 2 || vec.Tail.Options[1].Value != "cosine" {
		t.Errorf("vector: %#v", vec)
	}
	agg := openSourceNode[*ast.FunctionCall](t, ma, "SELECT GROUP_CONCAT(a ORDER BY b LIMIT 2) FROM t")
	if agg.Extras == nil || agg.Extras.Limit == nil || len(agg.Children()) != 3 {
		t.Errorf("aggregate: %#v", agg)
	}
	limited := openSourceNode[*ast.FunctionCall](t, ma, "SELECT JSON_ARRAYAGG(a LIMIT 1, 2) FROM t")
	if limited.Extras == nil || !limited.Extras.LimitComma || limited.Extras.Offset == nil || limited.Extras.Limit == nil || limited.SQL() != "JSON_ARRAYAGG(a LIMIT 1, 2)" || len(limited.Children()) != 3 {
		t.Errorf("offset: %s", limited.SQL())
	}
	upsert := openSourceNode[*ast.InsertStatement](t, sl, "INSERT INTO t VALUES (1) ON CONFLICT(a) DO NOTHING ON CONFLICT DO UPDATE SET a = excluded.a")
	if upsert.Extras == nil || len(upsert.Extras.MoreConflicts) != 1 || len(upsert.Extras.MoreConflicts[0].Action.DoUpdate) != 1 {
		t.Fatalf("conflicts: %#v", upsert.Extras)
	}
	count := 0
	ast.Inspect(upsert, func(n ast.Node) bool {
		if _, ok := n.(*ast.OnConflict); ok {
			count++
		}
		return true
	})
	if count != 2 {
		t.Errorf("visited %d conflicts", count)
	}
	def := openSourceNode[*ast.ColumnDef](t, sl, "CREATE TABLE t(a INT DEFAULT 0 NOT NULL)")
	if len(def.Constraints) != 2 || def.Constraints[1].Type != "NOT NULL" {
		t.Errorf("default consumed column constraint: %#v", def)
	}
}

func TestOpenSourceMalformed(t *testing.T) {
	for _, tc := range []struct {
		d   keywords.SQLDialect
		sql string
	}{
		{"postgresql", "UPDATE t SET a=1 RETURNING WITH (OLD AS o, OLD AS p) o.a"},
		{"postgresql", "SELECT JSON_ARRAY(1 WITH UNIQUE KEYS)"},
		{"postgresql", "SELECT f(VARIADIC a,b)"},
		{"postgresql", "CREATE TABLE t(a int REFERENCES u ON UPDATE SET NULL (a))"},
		{"mysql", "SELECT CAST(j AS UNSIGNED ARRAY) FROM t"},
		{"mysql", "SIGNAL SQLSTATE '00000'"},
		{"mysql", "GET DIAGNOSTICS @n = MESSAGE_TEXT"},
		{"mysql", "CLONE LOCAL DATA DIRECTORY = 3"},
		{"mysql", "SELECT * FROM { OJ t }"},
		{"mariadb", "SELECT sum(a ORDER BY b LIMIT 2) FROM t"},
		{"mariadb", "CREATE TABLE t (v VECTOR(3), VECTOR INDEX(v) M=8 M=9)"},
		{"sqlite", "INSERT INTO t VALUES (1) ON CONFLICT DO NOTHING ON CONFLICT DO NOTHING"},
	} {
		if tree, err := ParseWithDialect(tc.sql, tc.d); err == nil {
			ast.ReleaseAST(tree)
			t.Errorf("%s accepted %s", tc.d, tc.sql)
		}
	}
}
