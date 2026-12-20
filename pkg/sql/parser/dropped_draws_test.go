// Copyright 2026 GoSQLX Contributors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/internal/astrelease"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// recordDropped replaces astrelease.ReleaseDropped for the test with a hook
// that records each node instead of releasing it, so that a node released by
// mistake stays intact for the assertions. Not for parallel tests.
func recordDropped(t *testing.T) *[]any {
	t.Helper()
	var dropped []any
	saved := astrelease.ReleaseDropped
	astrelease.ReleaseDropped = func(node any) { dropped = append(dropped, node) }
	t.Cleanup(func() { astrelease.ReleaseDropped = saved })
	return &dropped
}

// parseKeepingParser parses sql with a parser it returns, so the test can
// inspect the parser's state after the parse.
func parseKeepingParser(t *testing.T, sql string, dialect keywords.SQLDialect) (*Parser, *ast.AST, error) {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	tkz.SetDialect(dialect)
	tokens, err := tkz.Tokenize([]byte(sql))
	tokenizer.PutTokenizer(tkz)
	if err != nil {
		t.Fatalf("tokenize %q: %v", sql, err)
	}
	p := NewParser(WithDialect(string(dialect)))
	tree, err := p.ParseFromModelTokens(tokens)
	return p, tree, err
}

// TestParseExpressionReleasesDroppedDraws: an expression that fails after
// drawing pooled nodes returns each of them to its pool, once, and leaves
// the draw log empty.
func TestParseExpressionReleasesDroppedDraws(t *testing.T) {
	tests := []struct {
		sql     string
		dialect keywords.SQLDialect
		want    map[string]int
	}{
		{"SELECT (7, 8) +", keywords.DialectGeneric, map[string]int{"*ast.TupleExpression": 1}},
		{"SELECT (7, )", keywords.DialectGeneric, map[string]int{"*ast.TupleExpression": 1}},
		{"SELECT ((1, 2), (3, 4)) +", keywords.DialectGeneric, map[string]int{"*ast.TupleExpression": 3}},
		{"SELECT 1 FROM t WHERE (a, b) IN ((1, 2), (3, ", keywords.DialectGeneric, map[string]int{"*ast.TupleExpression": 3}},
		{"SELECT ARRAY[1, 2] +", keywords.DialectPostgreSQL, map[string]int{"*ast.ArrayConstructorExpression": 1}},
		{"SELECT a[1] +", keywords.DialectPostgreSQL, map[string]int{"*ast.ArraySubscriptExpression": 1}},
		{"SELECT a[1:2] +", keywords.DialectPostgreSQL, map[string]int{"*ast.ArraySliceExpression": 1}},
		{"SELECT ARRAY[(1, 2)][1] +", keywords.DialectPostgreSQL, map[string]int{
			"*ast.ArrayConstructorExpression": 1, "*ast.TupleExpression": 1, "*ast.ArraySubscriptExpression": 1,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			dropped := recordDropped(t)
			p, tree, err := parseKeepingParser(t, tt.sql, tt.dialect)
			defer p.Release()
			if err == nil {
				ast.ReleaseAST(tree)
				t.Fatalf("parse succeeded, want an error")
			}
			got := map[string]int{}
			seen := map[any]bool{}
			for _, node := range *dropped {
				if seen[node] {
					t.Errorf("%T %p released twice", node, node)
				}
				seen[node] = true
				got[fmt.Sprintf("%T", node)]++
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("released %v, want %v", got, tt.want)
			}
			if n := p.exprDrawMark(); n != 0 {
				t.Errorf("draw log holds %d expressions after the failed parse", n)
			}
		})
	}
}

// TestParseExpressionKeepsDrawsOfParsedTrees: a successful parse releases
// nothing, and the log is emptied for the next parse.
func TestParseExpressionKeepsDrawsOfParsedTrees(t *testing.T) {
	dropped := recordDropped(t)
	p, tree, err := parseKeepingParser(t, "SELECT (1, 2), ARRAY[3][1], a[1:2] FROM t WHERE (a, b) IN ((1, 2))", keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ast.ReleaseAST(tree)
	if len(*dropped) != 0 {
		t.Errorf("released %d expressions of a parsed tree", len(*dropped))
	}
	tree, err = p.ParseFromModelTokens(nil)
	if err == nil {
		ast.ReleaseAST(tree)
	}
	if n := p.exprDrawMark(); n != 0 {
		t.Errorf("draw log holds %d expressions after a new parse began", n)
	}
	p.Release()
}

// pointersIn returns the pointers reachable from tree.
func pointersIn(tree *ast.AST) map[uintptr]bool {
	seen := map[uintptr]bool{}
	var walk func(v reflect.Value, depth int)
	walk = func(v reflect.Value, depth int) {
		if depth > 2000 {
			return
		}
		switch v.Kind() {
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem(), depth+1)
			}
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			walk(v.Elem(), depth+1)
		case reflect.Struct:
			for _, field := range v.Fields() {
				walk(field, depth+1)
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i), depth+1)
			}
		case reflect.Map:
			it := v.MapRange()
			for it.Next() {
				walk(it.Value(), depth+1)
			}
		}
	}
	walk(reflect.ValueOf(tree), 0)
	return seen
}

// TestDroppedDrawsNeverReachParsedTrees: across the real-world corpus and
// prefixes of it (which fail mid-expression, and from which several
// dialects recover through fallbacks), no expression released as dropped is
// part of a tree a parse returned.
func TestDroppedDrawsNeverReachParsedTrees(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus sweep")
	}
	root := filepath.Join("..", "..", "..", "testdata", "realworld")
	dirs, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	dialects := map[string]keywords.SQLDialect{
		"postgresql": keywords.DialectPostgreSQL, "mysql": keywords.DialectMySQL,
		"mariadb": keywords.DialectMariaDB, "sqlserver": keywords.DialectSQLServer,
		"oracle": keywords.DialectOracle, "sqlite": keywords.DialectSQLite,
		"snowflake": keywords.DialectSnowflake, "clickhouse": keywords.DialectClickHouse,
	}
	dropped := recordDropped(t)
	parses, releases := 0, 0
	for _, dir := range dirs {
		dialect, ok := dialects[dir.Name()]
		if !ok {
			continue
		}
		files, err := filepath.Glob(filepath.Join(root, dir.Name(), "*.sql"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, stmt := range strings.Split(string(data), ";") {
				for _, sql := range droppedDrawInputs(stmt) {
					*dropped = (*dropped)[:0]
					tree, err := ParseWithDialect(sql, dialect)
					parses++
					releases += len(*dropped)
					if err != nil || len(*dropped) == 0 {
						if err == nil {
							ast.ReleaseAST(tree)
						}
						continue
					}
					reachable := pointersIn(tree)
					for _, node := range *dropped {
						if reachable[reflect.ValueOf(node).Pointer()] {
							t.Errorf("%s: %T released as dropped is in the parsed tree of %q", dir.Name(), node, sql)
						}
					}
					ast.ReleaseAST(tree)
				}
			}
		}
	}
	if releases == 0 {
		t.Fatalf("%d parses released no dropped expression: the sweep is vacuous", parses)
	}
	t.Logf("%d parses, %d dropped expressions released", parses, releases)
}

// droppedDrawInputs returns stmt and its prefixes that end just after a
// tuple, array or subscript opens or closes, the points where a dropped
// draw can occur.
func droppedDrawInputs(stmt string) []string {
	stmt = strings.TrimSpace(stmt)
	if stmt == "" {
		return nil
	}
	inputs := []string{stmt}
	for i := 0; i < len(stmt); i++ {
		switch stmt[i] {
		case '(', ')', '[', ']', ',':
			inputs = append(inputs, stmt[:i+1], stmt[:i+1]+" +")
		}
	}
	return inputs
}
