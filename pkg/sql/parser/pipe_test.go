// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func parsePipeSQL(t *testing.T, sql, dialect string) (*ast.AST, error) {
	t.Helper()
	tkz, err := tokenizer.NewWithDialect(keywords.SQLDialect(dialect))
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		return nil, err
	}
	return NewParser(WithDialect(dialect)).ParseFromModelTokens(tokens)
}

func pipeQuery(t *testing.T, sql string) *ast.PipeQuery {
	t.Helper()
	tree, err := parsePipeSQL(t, sql, "bigquery")
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	if len(tree.Statements) != 1 {
		t.Fatalf("%s: %d statements, want 1", sql, len(tree.Statements))
	}
	q, ok := tree.Statements[0].(*ast.PipeQuery)
	if !ok {
		t.Fatalf("%s: got %T, want *ast.PipeQuery", sql, tree.Statements[0])
	}
	return q
}

func TestPipeQuery_Operators(t *testing.T) {
	q := pipeQuery(t, `FROM t |> SELECT a |> EXTEND a + 1 AS b |> SET a = 2 |> DROP b |> RENAME a AS c |> AS u
		|> WHERE c > 1 |> AGGREGATE COUNT(*) AS n DESC GROUP BY c |> DISTINCT |> JOIN v USING (c)
		|> CALL f(1) |> ORDER BY n |> LIMIT 5 OFFSET 2 |> UNION ALL (SELECT 1), (SELECT 2)
		|> TABLESAMPLE SYSTEM (1 PERCENT) |> WITH w AS (SELECT 1 AS x)
		|> PIVOT (SUM(x) FOR y IN ('a')) |> UNPIVOT (x FOR y IN (a, b))`)
	var kinds []string
	for i := range q.Operators {
		kinds = append(kinds, q.Operators[i].Kind.String())
		if q.Operators[i].Pos.Line == 0 {
			t.Errorf("operator %d has no position", i)
		}
	}
	want := []string{"SELECT", "EXTEND", "SET", "DROP", "RENAME", "AS", "WHERE", "AGGREGATE", "DISTINCT", "JOIN",
		"CALL", "ORDER BY", "LIMIT", "UNION", "TABLESAMPLE", "WITH", "PIVOT", "UNPIVOT"}
	if !slices.Equal(kinds, want) {
		t.Errorf("operators = %v\nwant        %v", kinds, want)
	}
	if n := len(q.Operators[13].Queries); n != 2 {
		t.Errorf("UNION has %d queries, want 2", n)
	}
	if o := q.Operators[7].Aggregates[0].Order; o != ast.PipeItemDescending {
		t.Errorf("AGGREGATE order = %v, want descending", o)
	}
}

func TestPipeQuery_Start(t *testing.T) {
	if q := pipeQuery(t, "SELECT 1 AS a UNION ALL SELECT 2 |> WHERE a > 1"); q.Query == nil || q.From != nil {
		t.Error("the pipe does not apply to the whole set operation")
	} else if _, ok := q.Query.(*ast.SetOperation); !ok {
		t.Errorf("query = %T, want *ast.SetOperation", q.Query)
	}
	if q := pipeQuery(t, "WITH c AS (SELECT 1) FROM c"); q.With == nil || len(q.From) != 1 || len(q.Operators) != 0 {
		t.Errorf("WITH ... FROM c = %+v", q)
	}
	if q := pipeQuery(t, "(SELECT 1 AS a) AS s |> SELECT s.a"); !q.FromOmitted || q.From[0].Alias != "s" {
		t.Errorf("(SELECT ...) AS s = %+v", q)
	}
}

// A pipe query is a query anywhere BigQuery takes one.
func TestPipeQuery_InsideStatements(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM (FROM t |> LIMIT 1) AS s",
		"SELECT * FROM a JOIN (FROM t |> LIMIT 1) AS s ON a.x = s.x",
		"SELECT * FROM t WHERE x IN (FROM u |> SELECT x) OR EXISTS (FROM u)",
		"SELECT (FROM u |> AGGREGATE MAX(x)), ARRAY(FROM u |> SELECT x)",
		"WITH c AS (FROM t |> SELECT x) SELECT * FROM c",
		"INSERT INTO t (x) FROM u |> SELECT x",
		"CREATE TABLE d.t AS FROM u |> SELECT x",
		"CREATE OR REPLACE VIEW d.v AS FROM u |> SELECT x",
		"MERGE t USING (FROM u |> SELECT x) AS s ON t.x = s.x WHEN MATCHED THEN DELETE",
		"(FROM t |> LIMIT 1) UNION ALL (FROM u |> LIMIT 1)",
	} {
		tree, err := parsePipeSQL(t, sql, "bigquery")
		if err != nil {
			t.Errorf("%s: %v", sql, err)
			continue
		}
		found := false
		ast.Inspect(tree, func(n ast.Node) bool {
			_, ok := n.(*ast.PipeQuery)
			found = found || ok
			return true
		})
		if !found {
			t.Errorf("%s: no PipeQuery in the tree", sql)
		}
		ast.ReleaseAST(tree)
	}
}

func TestPipeQuery_Errors(t *testing.T) {
	for sql, want := range map[string]string{
		"FROM t |>":                       "expected pipe operator after |>",
		"FROM t |> NOPE a":                "expected pipe operator after |>",
		"FROM t |> WHERE":                 "",
		"FROM t |> LIMIT":                 "",
		"FROM t |> UNION ALL SELECT 1":    "",
		"FROM t |> AGGREGATE":             "",
		"FROM t WHERE a > 1":              "",
		"FROM t |> SELECT a FROM u":       "expected |> or the end of the query",
		"FROM t |> LIMIT 1 LIMIT 2":       "expected |> or the end of the query",
		"SELECT 1 |> WITH c (SELECT 1)":   "",
		"DELETE FROM t WHERE a = 1 |> AS": "",
	} {
		if _, err := parsePipeSQL(t, sql, "bigquery"); err == nil {
			t.Errorf("%s: accepted", sql)
		} else if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %q does not say %q", sql, err, want)
		}
	}
	for _, dialect := range []string{"postgresql", "mysql", "snowflake", "redshift", "oracle", "sqlserver", "clickhouse"} {
		if _, err := parsePipeSQL(t, "FROM t |> WHERE a > 1", dialect); err == nil {
			t.Errorf("%s accepts pipe syntax", dialect)
		}
	}
}

func TestSetOperation_ColumnMatch(t *testing.T) {
	for _, tc := range []struct{ dialect, sql, prefix string }{
		{"bigquery", "SELECT 1 AS a UNION ALL BY NAME SELECT 2 AS a", ""},
		{"snowflake", "SELECT 1 AS a UNION BY NAME SELECT 2 AS a", ""},
		{"bigquery", "SELECT 1 AS a FULL OUTER UNION ALL BY NAME SELECT 2 AS b", "FULL OUTER"},
		{"bigquery", "SELECT a FROM t LEFT UNION ALL BY NAME SELECT 2 AS a", "LEFT"},
		{"bigquery", "SELECT 1 AS a INNER UNION ALL BY NAME ON (a) SELECT 2 AS a", "INNER"},
		{"bigquery", "SELECT 1 AS a INTERSECT DISTINCT CORRESPONDING SELECT 2 AS a", ""},
	} {
		tree, err := parsePipeSQL(t, tc.sql, tc.dialect)
		if err != nil {
			t.Errorf("%s: %v", tc.sql, err)
			continue
		}
		op, ok := tree.Statements[0].(*ast.SetOperation)
		if !ok || op.ColumnMatch == nil {
			t.Errorf("%s: no column match (%T)", tc.sql, tree.Statements[0])
			continue
		}
		if got := op.ColumnMatch.Prefix(); got != tc.prefix {
			t.Errorf("%s: prefix %q, want %q", tc.sql, got, tc.prefix)
		}
	}
	if _, err := parsePipeSQL(t, "SELECT 1 AS a UNION ALL BY NAME SELECT 2 AS a", "postgresql"); err == nil {
		t.Error("PostgreSQL accepts BY NAME")
	}
	// A join named like a set operation prefix stays a join.
	if tree, err := parsePipeSQL(t, "SELECT * FROM a LEFT JOIN b ON a.x = b.x", "bigquery"); err != nil {
		t.Error(err)
	} else if s, ok := tree.Statements[0].(*ast.SelectStatement); !ok || len(s.Joins) != 1 {
		t.Errorf("LEFT JOIN = %T", tree.Statements[0])
	}
}

func TestSelect_FromFirstAndTrailingComma(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		accepts []string
		rejects []string
	}{
		{"FROM t SELECT a", []string{"clickhouse"}, []string{"bigquery", "postgresql", "snowflake"}},
		{"FROM t, u SELECT (SELECT 1 FROM v) AS a WHERE a > 1 UNION ALL SELECT 1 FROM w", []string{"clickhouse"}, nil},
		{"FROM t SELECT a FROM u", nil, []string{"clickhouse"}},
		{"SELECT a, FROM t", []string{"bigquery", "snowflake", "clickhouse"}, []string{"postgresql", "mysql", "redshift"}},
		{"SELECT 1 AS a,", []string{"bigquery"}, []string{"snowflake", "clickhouse"}},
	} {
		for _, d := range tc.accepts {
			if _, err := parsePipeSQL(t, tc.sql, d); err != nil {
				t.Errorf("%s: %s: %v", d, tc.sql, err)
			}
		}
		for _, d := range tc.rejects {
			if _, err := parsePipeSQL(t, tc.sql, d); err == nil {
				t.Errorf("%s accepts %s", d, tc.sql)
			}
		}
	}
	tree, err := parsePipeSQL(t, "FROM t SELECT a, (SELECT 1 FROM v) AS b", "clickhouse")
	if err != nil {
		t.Fatal(err)
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok || !s.FromFirst || len(s.From) != 1 || s.From[0].Name != "t" {
		t.Errorf("FROM t SELECT = %+v", tree.Statements[0])
	}
}

func TestBigQuery_StructFieldAccess(t *testing.T) {
	tree, err := parsePipeSQL(t, "SELECT STRUCT(1 AS a).a, f(x)[OFFSET(0)].b.c", "bigquery")
	if err != nil {
		t.Fatal(err)
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		t.Fatalf("got %T", tree.Statements[0])
	}
	field, ok := s.Columns[0].(*ast.FieldAccessExpression)
	if !ok || field.Field != "a" || !field.Bare {
		t.Errorf("STRUCT(1 AS a).a = %#v", s.Columns[0])
	}
	if _, err := parsePipeSQL(t, "SELECT f(x).a", "mysql"); err == nil {
		t.Error("MySQL accepts f(x).a")
	}
}

func TestRedshift_AutoRefresh(t *testing.T) {
	tree, err := parsePipeSQL(t, "CREATE MATERIALIZED VIEW v BACKUP NO AUTO REFRESH YES AS SELECT 1 AS a", "redshift")
	if err != nil {
		t.Fatal(err)
	}
	s, ok := tree.Statements[0].(*ast.CreateMaterializedViewStatement)
	if !ok || len(s.Options) != 2 || s.Options[1].Name != "AUTO REFRESH" || s.Options[1].Value != "YES" {
		t.Errorf("got %+v", tree.Statements[0])
	}
	for sql, dialect := range map[string]string{
		"CREATE MATERIALIZED VIEW v AUTO REFRESH maybe AS SELECT 1 AS a": "redshift",
		"CREATE MATERIALIZED VIEW v AUTO REFRESH AS SELECT 1 AS a":       "redshift",
		"CREATE MATERIALIZED VIEW v AUTO REFRESH YES AS SELECT 1 AS b":   "postgresql",
	} {
		if _, err := parsePipeSQL(t, sql, dialect); err == nil {
			t.Errorf("%s accepts %s", dialect, sql)
		}
	}
}
