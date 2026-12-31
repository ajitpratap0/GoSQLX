// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// cancelFrom is a context whose Err returns context.Canceled from its
// (left+1)-th call on and records whether it ever did.
type cancelFrom struct {
	context.Context
	left     int
	canceled bool
}

func (c *cancelFrom) Err() error {
	if c.left == 0 {
		c.canceled = true
		return context.Canceled
	}
	c.left--
	return nil
}

// A cancellation observed while a typed statement is decoded is returned,
// never swallowed by the fallback to the verbatim form: for every point at
// which the context can be cancelled, the parse either returns
// context.Canceled or never saw the cancellation.
func TestTypedVerbatimObservesCancellation(t *testing.T) {
	tests := []struct {
		dialect keywords.SQLDialect
		sql     string
	}{
		{snow, "CREATE TASK t WAREHOUSE = w AS SELECT a FROM b WHERE c = 1 AND d = 2"},
		{snow, "CREATE TASK t WAREHOUSE = w WHEN x = 1 AS INSERT INTO a SELECT b FROM c WHERE d = 1"},
		{snow, "COPY INTO t FROM (SELECT $1, $2 FROM @s WHERE $3 = 1) FILE_FORMAT = (TYPE = CSV)"},
		{pgD, "CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW WHEN (OLD.a IS DISTINCT FROM NEW.a) EXECUTE FUNCTION f()"},
		{myD, "CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW SET NEW.a = NEW.b + 1"},
		{slD, "CREATE TRIGGER g AFTER INSERT ON t BEGIN UPDATE u SET a = 1 WHERE b = NEW.c; DELETE FROM v WHERE w = 2; END"},
	}
	for _, tc := range tests {
		tkz := tokenizer.GetTokenizer()
		tkz.SetDialect(tc.dialect)
		toks, err := tkz.Tokenize([]byte(tc.sql))
		tokenizer.PutTokenizer(tkz)
		if err != nil {
			t.Fatalf("%s: tokenize: %v", tc.sql, err)
		}
		sawCancel := false
		for left := 1; left < 200; left++ {
			ctx := &cancelFrom{Context: context.Background(), left: left}
			p := NewParser(WithDialect(string(tc.dialect)))
			tree, err := p.ParseContextFromModelTokens(ctx, toks)
			p.Release()
			if tree != nil {
				ast.ReleaseAST(tree)
			}
			if ctx.canceled {
				sawCancel = true
				if !errors.Is(err, context.Canceled) {
					t.Errorf("%s: cancelled after %d checks: got %v, want context.Canceled", tc.sql, left, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: %v", tc.sql, err)
			}
			break
		}
		if !sawCancel {
			t.Errorf("%s: no cancellation point inside the statement", tc.sql)
		}
	}
}

// Nested option lists deeper than the parser's recursion limit are not
// decoded (the decoder would recurse once per level); the statement keeps
// its verbatim form, which parsed before, instead of failing.
func TestTypedVerbatimOptionDepthLimit(t *testing.T) {
	nested := func(depth int) string {
		return "COPY INTO t FROM @s FILE_FORMAT = " +
			strings.Repeat("(A = ", depth) + "1" + strings.Repeat(")", depth)
	}
	for _, tc := range []struct {
		depth int
		typed bool
	}{
		{5, true},
		{MaxRecursionDepth - 5, true},
		{MaxRecursionDepth + 1, false},
		{10 * MaxRecursionDepth, false},
	} {
		sql := nested(tc.depth)
		tree, err := ParseWithDialect(sql, snow)
		if err != nil {
			t.Fatalf("depth %d: %v", tc.depth, err)
		}
		_, verbatim := tree.Statements[0].(*ast.UtilityStatement)
		if verbatim == tc.typed {
			t.Errorf("depth %d: got %T, want typed=%v", tc.depth, tree.Statements[0], tc.typed)
		}
		ast.ReleaseAST(tree)
	}
	// The depth counter is balanced after a decode that hit the limit.
	p := NewParser(WithDialect(string(snow)))
	defer p.Release()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.SetDialect(snow)
	toks, err := tkz.Tokenize([]byte(nested(MaxRecursionDepth+1) + "; " + nested(3)))
	if err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	tree, err := p.ParseFromModelTokens(toks)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	if _, ok := tree.Statements[1].(*ast.CopyIntoStatement); !ok {
		t.Errorf("statement after the deep one: got %T, want *ast.CopyIntoStatement", tree.Statements[1])
	}
	if p.depth != 0 {
		t.Errorf("depth after parse = %d, want 0", p.depth)
	}
}

// A CREATE TASK body kept as a verbatim leaf is unchecked code and is
// reported, as a trigger's is, with the body's own kind and position; a
// parsed body is not. A CREATE TASK that stays verbatim as a whole is
// procedural code and is reported as CREATE TASK.
func TestTypedCreateTaskUncheckedBody(t *testing.T) {
	tests := []struct {
		sql  string
		want []ast.UncheckedStatement
	}{
		{"CREATE TASK t WAREHOUSE = w AS SELECT a FROM b", nil},
		{"CREATE TASK t WAREHOUSE = w AS CALL p()", []ast.UncheckedStatement{{Kind: "CALL", Pos: loc(1, 32), Procedural: true}}},
		{"CREATE TASK t WAREHOUSE = w AS BEGIN SELECT 1; END", []ast.UncheckedStatement{{Kind: "BEGIN", Pos: loc(1, 32), Procedural: true}}},
		{"SELECT 1; CREATE TASK t AS CREATE TASK u AS EXECUTE IMMEDIATE 'SELECT 1'", []ast.UncheckedStatement{{Index: 1, Kind: "EXECUTE", Pos: loc(1, 45), Procedural: true}}},
	}
	for _, tc := range tests {
		tree, err := ParseWithDialect(tc.sql, snow)
		if err != nil {
			t.Fatalf("%s: %v", tc.sql, err)
		}
		got := tree.UncheckedStatements()
		ast.ReleaseAST(tree)
		if len(got) != len(tc.want) {
			t.Errorf("%s: unchecked = %+v, want %+v", tc.sql, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: unchecked[%d] = %+v, want %+v", tc.sql, i, got[i], tc.want[i])
			}
		}
	}
	// The verbatim form (here under a dialect without typed tasks).
	tree, err := ParseWithDialect("CREATE TASK t AS SELECT 1", keywords.DialectGeneric)
	if err != nil {
		t.Skipf("generic CREATE TASK: %v", err)
	}
	defer ast.ReleaseAST(tree)
	if u, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || u.Kind != "CREATE TASK" {
		t.Fatalf("generic: got %T", tree.Statements[0])
	}
	if got := tree.UncheckedStatements(); len(got) != 1 || got[0].Kind != "CREATE TASK" {
		t.Errorf("verbatim CREATE TASK: unchecked = %+v", got)
	}
}

func loc(line, col int) models.Location { return models.Location{Line: line, Column: col} }
