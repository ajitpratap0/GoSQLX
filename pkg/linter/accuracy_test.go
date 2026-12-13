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

package linter_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// finding is "RULE line:col" for one violation.
func findings(t *testing.T, sql string, dialect keywords.SQLDialect, rules ...string) []string {
	t.Helper()
	res, err := gosqlx.LintWithDialect(sql, dialect)
	if err != nil {
		t.Fatalf("lint %q: %v", sql, err)
	}
	want := map[string]bool{}
	for _, r := range rules {
		want[r] = true
	}
	out := []string{}
	for _, v := range res.Violations {
		if len(want) > 0 && !want[v.Rule] {
			continue
		}
		out = append(out, fmt.Sprintf("%s %d:%d", v.Rule, v.Location.Line, v.Location.Column))
	}
	return out
}

// TestASTRuleLocations pins that every AST rule reports the position of the
// construct it flags, never 0:0 and never a default 1:1 for a later statement.
func TestASTRuleLocations(t *testing.T) {
	const pg = keywords.DialectPostgreSQL
	tests := []struct {
		name    string
		sql     string
		dialect keywords.SQLDialect
		rules   []string
		want    []string
	}{
		{"L011 delete", "SELECT 1;\nDELETE FROM t;", pg, []string{"L011"}, []string{"L011 2:1"}},
		{"L013 drop table", "SELECT 1;\n  DROP TABLE t;", pg, []string{"L013"}, []string{"L013 2:3"}},
		{"L013 drop view/index", "DROP VIEW v;\nDROP INDEX i;", pg, []string{"L013"}, []string{"L013 1:1", "L013 2:1"}},
		{"L013 schema sequence domain function", "DROP SCHEMA s;\nDROP SEQUENCE q;\nDROP DOMAIN d;\nDROP FUNCTION f(int);",
			pg, []string{"L013"}, []string{"L013 1:1", "L013 2:1", "L013 3:1", "L013 4:1"}},
		{"L013 if exists is fine", "DROP SCHEMA IF EXISTS s;\nDROP SEQUENCE IF EXISTS q;\nDROP DOMAIN IF EXISTS d;\nDROP FUNCTION IF EXISTS f(int);",
			pg, []string{"L013"}, []string{}},
		{"L011 delete after WITH", "WITH c AS (SELECT 1)\n  DELETE FROM t;", pg, []string{"L011"}, []string{"L011 2:3"}},
		{"L012 update after WITH", "\nWITH t AS (SELECT * FROM a) UPDATE b JOIN t ON b.id = t.id SET b.v = t.v",
			keywords.DialectMySQL, []string{"L012"}, []string{"L012 2:29"}},
		{"L014 truncate", "SELECT 1;\nTRUNCATE t;", pg, []string{"L014"}, []string{"L014 2:1"}},
		{"L015 outfile", "SELECT 1;\nSELECT a INTO OUTFILE '/tmp/x' FROM t WHERE a = 1;", keywords.DialectMySQL, []string{"L015"}, []string{"L015 2:10"}},
		{"L016 star", "SELECT 1;\nSELECT  * FROM t WHERE a = 1;", pg, []string{"L016"}, []string{"L016 2:9"}},
		{"L016 star in subquery", "SELECT a FROM (SELECT * FROM t WHERE a = 1) x WHERE a = 1", pg, []string{"L016"}, []string{"L016 1:23"}},
		{"L017 outermost only", "WITH c AS (SELECT a FROM x) SELECT a FROM c UNION SELECT b FROM y;", pg, []string{"L017"}, []string{}},
		{"L017 in subquery", "SELECT a FROM t WHERE a IN (SELECT b FROM u) AND b = 1;", pg, []string{"L017"}, []string{}},
		{"L017 derived table is still judged", "SELECT a FROM (SELECT b FROM u) x WHERE a = 1;", pg, []string{"L017"}, []string{"L017 1:16"}},
		{"L017 exists and scalar subqueries", "SELECT (SELECT max(b) FROM u) AS m FROM t WHERE EXISTS (SELECT 1 FROM v) AND a = 1", pg, []string{"L017"}, []string{}},
		{"L017 top level", "SELECT 1;\nSELECT a FROM t;\nWITH c AS (SELECT 1) SELECT a FROM c;", pg, []string{"L017"}, []string{"L017 2:1", "L017 3:22"}},
		{"L017 insert select", "INSERT INTO t SELECT a FROM u;", pg, []string{"L017"}, []string{"L017 1:15"}},
		{"L019 not in", "SELECT a FROM t\nWHERE a NOT IN (SELECT b FROM u) AND a = 1", pg, []string{"L019"}, []string{"L019 2:13"}},
		{"L024 alias required", "SELECT a FROM t, u WHERE t.a = u.a", pg, []string{"L024"}, []string{"L024 1:1", "L024 1:1"}},
		{"L025 reserved name", "SELECT 1;\nSELECT a FROM \"x\" AS t, user WHERE a = 1", pg, []string{"L025"}, []string{"L025 2:25"}},
		{"L027 union", "SELECT 1 FROM a\nUNION\nSELECT 2 FROM b", pg, []string{"L027"}, []string{"L027 2:1"}},
		{"L029 exists", "SELECT a FROM t\nWHERE EXISTS (SELECT 1 FROM u WHERE u.a = t.a)", pg, []string{"L029"}, []string{"L029 2:7"}},
		{"L029 in", "SELECT a FROM t\nWHERE a IN (SELECT b FROM u)", pg, []string{"L029"}, []string{"L029 2:9"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := findings(t, tt.sql, tt.dialect, tt.rules...)
			if strings.Join(got, ";") != strings.Join(tt.want, ";") {
				t.Fatalf("findings = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestNoZeroLocations checks every rule's violations over a set of statements
// that exercise nesting, set operations and derived tables.
func TestNoZeroLocations(t *testing.T) {
	stmts := []string{
		"SELECT * FROM t",
		"SELECT * FROM a, b",
		"WITH c AS (SELECT * FROM x) SELECT * FROM c UNION SELECT * FROM y",
		"SELECT a FROM t WHERE a IN (SELECT * FROM u)",
		"SELECT (SELECT max(x) FROM u) FROM t",
		"SELECT a FROM (SELECT * FROM u) d",
		"INSERT INTO t VALUES (1)",
		"UPDATE t SET a = 1",
		"DELETE FROM t",
		"SELECT a FROM t WHERE b LIKE '%x' OR b = 1 OR b = 2",
		"SELECT lower(a) FROM t WHERE lower(a) = 'x'",
		"SELECT DISTINCT a, b, c, d FROM t",
		"SELECT a FROM t ORDER BY a LIMIT 1",
		"SELECT a FROM t LIMIT 1",
	}
	for _, sql := range stmts {
		res, err := gosqlx.LintWithDialect(sql, keywords.DialectPostgreSQL)
		if err != nil {
			t.Fatalf("%q: %v", sql, err)
		}
		for _, v := range res.Violations {
			if v.Location.Line < 1 || v.Location.Column < 1 {
				t.Errorf("%q: %s reports %d:%d", sql, v.Rule, v.Location.Line, v.Location.Column)
			}
		}
	}
}

func TestL009TableFunctionsAreNotUnaliasedTables(t *testing.T) {
	tests := []struct {
		name    string
		sql     string
		dialect keywords.SQLDialect
		want    []string
	}{
		{"unnest without alias", "SELECT a FROM t AS x CROSS JOIN UNNEST(x.arr)", keywords.DialectBigQuery, []string{}},
		{"unnest comma", "SELECT a FROM t AS x, UNNEST(x.arr)", keywords.DialectBigQuery, []string{}},
		{"mixed tables still flagged", "SELECT a FROM t AS x JOIN u ON x.a = u.a", keywords.DialectPostgreSQL, []string{"L009 1:1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := findings(t, tt.sql, tt.dialect, "L009")
			if strings.Join(got, ";") != strings.Join(tt.want, ";") {
				t.Fatalf("findings = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestL006IgnoresVerbatimAndProceduralSelects(t *testing.T) {
	tests := []struct {
		name    string
		sql     string
		dialect keywords.SQLDialect
		want    []string
	}{
		{
			"oracle function body",
			"CREATE OR REPLACE FUNCTION f(p NUMBER) RETURN NUMBER IS\n  v NUMBER;\nBEGIN\n  SELECT 1 INTO v FROM dual;\n  RETURN v;\nEND f;",
			keywords.DialectOracle, []string{},
		},
		{
			"redshift procedure body",
			"CREATE PROCEDURE p() AS $$\nBEGIN\n  SELECT a,\n b,\n    c FROM t;\nEND;\n$$ LANGUAGE plpgsql;",
			keywords.DialectRedshift, []string{},
		},
		{
			"misaligned list is still reported",
			"SELECT\n    a,\n    b,\n  c,\n    d\nFROM t",
			keywords.DialectPostgreSQL, []string{"L006 4:3"},
		},
		{
			"parenthesised top-level select is checked",
			"(SELECT a,\n      b,\n    c\nFROM t)",
			keywords.DialectPostgreSQL, []string{"L006 3:5"},
		},
		{
			"statements after a single-line select are not columns",
			"SELECT a FROM t;\nINSERT INTO x (a,\n  b) VALUES (1,\n 2);",
			keywords.DialectPostgreSQL, []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := findings(t, tt.sql, tt.dialect, "L006")
			if strings.Join(got, ";") != strings.Join(tt.want, ";") {
				t.Fatalf("findings = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestL013VerbatimDropNames(t *testing.T) {
	sql := `DROP SCHEMA "my schema" CASCADE; DROP SCHEMA x, y`
	res, err := gosqlx.LintWithDialect(sql, keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	var msgs []string
	for _, v := range res.Violations {
		if v.Rule == "L013" {
			msgs = append(msgs, v.Message)
		}
	}
	want := []string{`DROP SCHEMA "my schema" is missing IF EXISTS`, "DROP SCHEMA x, y is missing IF EXISTS"}
	if strings.Join(msgs, "|") != strings.Join(want, "|") {
		t.Fatalf("messages = %q, want %q", msgs, want)
	}
}
