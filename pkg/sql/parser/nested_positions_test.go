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
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// keywordPositions returns, in source order, the 1-based line:column of every
// whole-word, case-insensitive occurrence of one of words in sql. The inputs
// of the tests below hold no string literals, comments or quoted names, so a
// plain word scan finds exactly the keyword tokens. It is computed from the
// source text alone, independently of the tokenizer and the parser.
func keywordPositions(sql string, words ...string) []string {
	re := regexp.MustCompile(`(?i)\b(?:` + strings.Join(words, "|") + `)\b`)
	var out []string
	for _, m := range re.FindAllStringIndex(sql, -1) {
		before := sql[:m[0]]
		line := strings.Count(before, "\n") + 1
		col := m[0] - strings.LastIndex(before, "\n")
		out = append(out, fmt.Sprintf("%d:%d", line, col))
	}
	return out
}

// nodePositions collects the Pos of every node of the audited kinds that the
// AST walk reaches, keyed by kind, sorted in source order.
type nodePositions map[string][]string

func (n nodePositions) Visit(node ast.Node) (ast.Visitor, error) {
	if node == nil {
		return nil, nil
	}
	add := func(kind string, pos models.Location) {
		n[kind] = append(n[kind], fmt.Sprintf("%d:%d", pos.Line, pos.Column))
	}
	switch s := node.(type) {
	case *ast.SelectStatement:
		add("SELECT", s.Pos)
	case *ast.SetOperation:
		add("SETOP", s.Pos)
	case *ast.ExistsExpression:
		add("EXISTS", s.Pos)
	case *ast.InsertStatement:
		add("INSERT", s.Pos)
	case *ast.UpdateStatement:
		add("UPDATE", s.Pos)
	case *ast.DeleteStatement:
		add("DELETE", s.Pos)
	case *ast.DropStatement:
		add("DROP", s.Pos)
	case *ast.TruncateStatement:
		add("TRUNCATE", s.Pos)
	}
	return n, nil
}

func sortPositions(ps []string) []string {
	out := append([]string(nil), ps...)
	sort.Slice(out, func(i, j int) bool {
		var li, ci, lj, cj int
		_, _ = fmt.Sscanf(out[i], "%d:%d", &li, &ci)
		_, _ = fmt.Sscanf(out[j], "%d:%d", &lj, &cj)
		if li != lj {
			return li < lj
		}
		return ci < cj
	})
	return out
}

// TestNestedNodePositions pins that every SELECT, set operation, EXISTS, DML,
// DROP and TRUNCATE node carries the position of its own keyword, at any
// nesting depth: CTE bodies, the statement after WITH, set-operation
// branches, derived tables, IN/EXISTS/scalar subqueries and INSERT ... SELECT.
// The expected positions are every occurrence of the keyword in the source,
// so two nodes sharing one position, a node left at 0:0, or a node pointing
// at an outer keyword all fail.
func TestNestedNodePositions(t *testing.T) {
	kinds := map[string][]string{
		"SELECT":   {"SELECT"},
		"SETOP":    {"UNION", "EXCEPT", "INTERSECT", "MINUS"},
		"EXISTS":   {"EXISTS"},
		"INSERT":   {"INSERT"},
		"UPDATE":   {"UPDATE"},
		"DELETE":   {"DELETE"},
		"DROP":     {"DROP"},
		"TRUNCATE": {"TRUNCATE"},
	}
	pg := keywords.DialectPostgreSQL
	tests := []struct {
		name    string
		sql     string
		dialect keywords.SQLDialect
	}{
		{"cte bodies and main select", "WITH a AS (SELECT 1 AS x),\n  b AS (SELECT x FROM a)\nSELECT x FROM b", pg},
		{"derived tables nested", "SELECT * FROM (\n  SELECT * FROM (SELECT 1 AS x) d1\n) d2", pg},
		{"set operation chain", "SELECT 1\nUNION ALL\nSELECT 2\nEXCEPT\n  SELECT 3\nINTERSECT SELECT 4", pg},
		{"parenthesized set operands", "(SELECT 1) UNION (SELECT 2 UNION SELECT 3)", pg},
		{"in, exists and scalar subqueries", "SELECT (SELECT max(b) FROM u) AS m FROM t\nWHERE a IN (SELECT b FROM v)\n  AND EXISTS (SELECT 1 FROM w)\n  AND NOT EXISTS (SELECT 1 FROM z)", pg},
		{"insert select", "INSERT INTO t (a)\nSELECT a FROM u UNION SELECT b FROM v", pg},
		{"with insert", "WITH c AS (SELECT 1 AS a)\nINSERT INTO t (a) SELECT a FROM c", pg},
		{"with update", "WITH c AS (SELECT 1 AS id)\n  UPDATE t SET a = 1 WHERE id IN (SELECT id FROM c)", pg},
		{"with delete", "WITH c AS (SELECT 1 AS id)\nDELETE FROM t WHERE id IN (SELECT id FROM c)", pg},
		{"dml cte bodies", "WITH d AS (DELETE FROM q RETURNING id),\n u AS (UPDATE r SET a = 1 RETURNING id)\nINSERT INTO arch (id) SELECT id FROM d", pg},
		{"mysql with update join", "\nWITH t AS (SELECT * FROM a) UPDATE b JOIN t ON b.id = t.id SET b.v = t.v", keywords.DialectMySQL},
		{"drop and truncate", "DROP TABLE t;\n  TRUNCATE TABLE u;\nDROP VIEW IF EXISTS v", pg},
		{"oracle minus", "SELECT a FROM t\nMINUS\nSELECT a FROM u", keywords.DialectOracle},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, err := gosqlx.ParseWithDialect(tt.sql, tt.dialect)
			if err != nil {
				t.Fatalf("parse %q: %v", tt.sql, err)
			}
			got := nodePositions{}
			for _, stmt := range tree.Statements {
				if err := ast.Walk(got, stmt); err != nil {
					t.Fatalf("walk: %v", err)
				}
			}
			ast.ReleaseAST(tree)
			for kind, words := range kinds {
				want := keywordPositions(tt.sql, words...)
				// "IF EXISTS" is a DROP option, not an EXISTS expression.
				if kind == "EXISTS" {
					want = keywordPositions(regexp.MustCompile(`(?i)IF EXISTS`).ReplaceAllString(tt.sql, "IF XXXXXX"), words...)
				}
				have := sortPositions(got[kind])
				if strings.Join(have, " ") != strings.Join(want, " ") {
					t.Errorf("%s positions = %v, want %v (one per keyword in the source)", kind, have, want)
				}
			}
		})
	}
}
