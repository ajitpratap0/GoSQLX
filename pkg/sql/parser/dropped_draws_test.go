// Copyright 2026 GoSQLX Contributors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"io/fs"
	"os"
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

// sweepDroppedDrawInputs calls visit for each statement of the real-world
// corpus and its prefixes (see droppedDrawInputs).
func sweepDroppedDrawInputs(t *testing.T, visit func(dialect keywords.SQLDialect, sql string)) {
	t.Helper()
	corpus := os.DirFS("../../../testdata/realworld")
	for _, dialect := range []keywords.SQLDialect{
		keywords.DialectPostgreSQL, keywords.DialectMySQL, keywords.DialectMariaDB, keywords.DialectSQLServer,
		keywords.DialectOracle, keywords.DialectSQLite, keywords.DialectSnowflake, keywords.DialectClickHouse,
	} {
		files, err := fs.Glob(corpus, string(dialect)+"/*.sql")
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %d corpus files, %v", dialect, len(files), err)
		}
		for _, file := range files {
			data, err := fs.ReadFile(corpus, file)
			if err != nil {
				t.Fatal(err)
			}
			for _, stmt := range strings.Split(string(data), ";") {
				for _, sql := range droppedDrawInputs(stmt) {
					visit(dialect, sql)
				}
			}
		}
	}
}

// TestDroppedDrawsNeverReachParsedTrees: across the real-world corpus and
// prefixes of it (which fail mid-expression, and from which several
// dialects recover through fallbacks), no expression released as dropped is
// part of a tree a parse returned.
func TestDroppedDrawsNeverReachParsedTrees(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus sweep")
	}
	dropped := recordDropped(t)
	parses, releases := 0, 0
	sweepDroppedDrawInputs(t, func(dialect keywords.SQLDialect, sql string) {
		*dropped = (*dropped)[:0]
		tree, err := ParseWithDialect(sql, dialect)
		parses++
		releases += len(*dropped)
		if err != nil {
			return
		}
		if len(*dropped) != 0 {
			reachable := pointersIn(tree)
			for _, node := range *dropped {
				if reachable[reflect.ValueOf(node).Pointer()] {
					t.Errorf("%s: %T released as dropped is in the parsed tree of %q", dialect, node, sql)
				}
			}
		}
		ast.ReleaseAST(tree)
	})
	if releases == 0 {
		t.Fatalf("%d parses released no dropped expression: the sweep is vacuous", parses)
	}
	t.Logf("%d parses, %d dropped expressions released", parses, releases)
}

// drawnTwice draws from the four expression pools and reports a node that
// comes out twice: it was put back twice. The nodes are not put back, so
// each call starts from what was released since the last one.
func drawnTwice() any {
	seen := map[any]bool{}
	for range 32 {
		for _, node := range []any{
			ast.GetTupleExpression(), ast.GetArrayConstructor(),
			ast.GetArraySubscriptExpression(), ast.GetArraySliceExpression(),
		} {
			if seen[node] {
				return node
			}
			seen[node] = true
		}
	}
	return nil
}

// TestDroppedDrawsAreReleasedOnce: with the real release hook, no parse puts
// a node into its pool twice, including where a parser releases a parsed
// statement itself and an enclosing statement then fails.
func TestDroppedDrawsAreReleasedOnce(t *testing.T) {
	check := func(dialect keywords.SQLDialect, sql string) {
		if tree, err := ParseWithDialect(sql, dialect); err == nil {
			ast.ReleaseAST(tree)
		}
		if node := drawnTwice(); node != nil {
			t.Errorf("%s: %T was put into its pool twice by %q", dialect, node, sql)
		}
	}
	drawnTwice()
	for _, sql := range []string{
		"BEGIN SELECT (1, 2); SELECT (3, 4) FROM",
		"BEGIN SELECT (1, 2); BEGIN SELECT (3, 4); END",
		"BEGIN TRY SELECT (1, 2); END TRY BEGIN CATCH SELECT (3, 4);",
		"BEGIN IF @x = 1 SELECT (1, 2); SELECT (3, 4) +; ",
		"BEGIN IF @x = 1 SELECT (1, 2) ELSE SELECT (3, ; END; SELECT (5, 6) +",
		"CREATE TRIGGER tr ON t AFTER INSERT AS SELECT (1, 2); SELECT (3, 4) +",
	} {
		check(keywords.DialectSQLServer, sql)
	}
	check(keywords.DialectMySQL, "ALTER TABLE t ADD PARTITION (PARTITION p VALUES IN ((1, 2), (3, 4))), ADD")
	check(keywords.DialectSQLite, "CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT (1, 2); SELECT (3, 4) +; END")
	if !testing.Short() {
		sweepDroppedDrawInputs(t, check)
	}
}

// TestStatementReleasesDroppedDraws: a statement that fails releases what it
// drew wherever it fails: in an operand that a statement parser reads through
// a lower-level entry point than parseExpression, in a later argument, or
// after an operand that parsed.
func TestStatementReleasesDroppedDraws(t *testing.T) {
	tests := []struct {
		name, sql string
		dialect   keywords.SQLDialect
		want      int
	}{
		{"delete limit", "DELETE FROM t LIMIT (1, ", keywords.DialectMySQL, 1},
		{"update limit", "UPDATE t SET a = 1 LIMIT (1, 2", keywords.DialectMySQL, 1},
		{"returning into", "DELETE FROM t RETURNING a INTO (1, ", keywords.DialectOracle, 1},
		{"table function argument", "SELECT * FROM f((1, 2), (3, ", keywords.DialectPostgreSQL, 2},
		{"system time", "SELECT * FROM t FOR SYSTEM_TIME AS OF (1, 2", keywords.DialectMariaDB, 1},
		{"after a select list", "SELECT (1, 2), (3, 4) FROM", keywords.DialectGeneric, 2},
		{"after insert values", "INSERT INTO t VALUES ((1, 2)), (", keywords.DialectGeneric, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dropped := recordDropped(t)
			p, tree, err := parseKeepingParser(t, tt.sql, tt.dialect)
			defer p.Release()
			if err == nil {
				ast.ReleaseAST(tree)
				t.Fatal("parse succeeded, want an error")
			}
			seen := map[any]bool{}
			for _, node := range *dropped {
				seen[node] = true
			}
			if len(*dropped) != tt.want || len(seen) != tt.want {
				t.Errorf("released %d expressions (%d distinct), want %d", len(*dropped), len(seen), tt.want)
			}
			if p.pooledDraws != int32(tt.want) {
				t.Errorf("the parse drew %d expressions, want %d", p.pooledDraws, tt.want)
			}
		})
	}
}

// TestDrawLogCapacityIsBounded: a parser that met a huge query, parsed or
// failed, keeps no oversized draw log for reuse, and keeps an ordinary one.
func TestDrawLogCapacityIsBounded(t *testing.T) {
	list := func(n int) string { return "SELECT " + strings.TrimSuffix(strings.Repeat("(1, 2), ", n), ", ") }
	for _, tt := range []struct {
		name, sql string
		kept      bool
	}{
		{"large", list(4 * maxPooledScratch), false},
		{"large failed", list(4*maxPooledScratch) + " +", false},
		{"ordinary", list(8), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, tree, err := parseKeepingParser(t, tt.sql, keywords.DialectGeneric)
			if err == nil {
				ast.ReleaseAST(tree)
			}
			p.Reset()
			if p.exprDraws == nil {
				t.Fatal("the parse logged no draw")
			}
			log := *p.exprDraws
			if len(log) != 0 || cap(log) > maxPooledScratch || (cap(log) > 0) != tt.kept {
				t.Errorf("draw log after Reset: len %d, cap %d; want kept = %v within %d", len(log), cap(log), tt.kept, maxPooledScratch)
			}
			for _, e := range log[:cap(log)] {
				if e != nil {
					t.Fatal("the kept draw log still references a node")
				}
			}
			// The parser is still usable.
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tokens, err := tkz.Tokenize([]byte("SELECT (1, 2)"))
			if err != nil {
				t.Fatal(err)
			}
			tree, err = p.ParseFromModelTokens(tokens)
			if err != nil {
				t.Fatalf("reuse: %v", err)
			}
			ast.ReleaseAST(tree)
		})
	}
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
