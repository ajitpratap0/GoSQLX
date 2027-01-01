// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/dropcheck"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func TestTSQLBodyBoundaries(t *testing.T) {
	for _, sql := range []string{
		"BEGIN SELECT t.end, t.begin FROM t END",
		"BEGIN SELECT CASE WHEN 1 = 1 THEN CASE WHEN 2 = 2 THEN 3 END ELSE 4 END END",
		"BEGIN BEGIN SELECT 1; END; SELECT 2; END",
		"BEGIN PRINT CASE WHEN 1 = 1 THEN 'x' ELSE 'y' END SELECT 2 END",
	} {
		t.Run(sql, func(t *testing.T) {
			tree := parseS2(t, sql)
			defer ast.ReleaseAST(tree)
			block := requireS2Block(t, tree.Statements[0])
			if len(block.Body) == 0 {
				t.Fatal("empty body")
			}
			if block.Pos != tree.StatementStarts[0] {
				t.Fatal("block start differs from statement start")
			}
			if lost := dropcheck.DroppedWords(sql, tree.SQL(), "sqlserver"); len(lost) != 0 {
				t.Fatalf("body rendering dropped words: %v", lost)
			}
			round := parseS2(t, tree.SQL())
			defer ast.ReleaseAST(round)
			if round.SQL() != tree.SQL() || s2StatementShape(round) != s2StatementShape(tree) {
				t.Fatal("round trip changed body")
			}
		})
	}
}

func TestTSQLBodyConditionalSemicolonElse(t *testing.T) {
	for _, branch := range []string{
		"IF @x = 1 PRINT 1; ELSE PRINT 2",
		"IF @x = 1 BEGIN SELECT 1; END; ELSE BEGIN SELECT 2; END",
		"WHILE @x = 1 IF @y = 2 PRINT 1; ELSE PRINT 2",
	} {
		t.Run(branch, func(t *testing.T) {
			tree := parseS2(t, "BEGIN "+branch+"; SELECT 3; END")
			defer ast.ReleaseAST(tree)
			body := requireS2Block(t, tree.Statements[0]).Body
			if len(body) != 2 {
				t.Fatalf("got %d children, want conditional and SELECT", len(body))
			}
			var text string
			switch stmt := body[0].(type) {
			case *ast.IfStatement:
				text = stmt.Text
			case *ast.WhileStatement:
				text = stmt.Text
			default:
				t.Fatalf("conditional got %T", stmt)
			}
			if text != branch {
				t.Fatalf("conditional text = %q, want %q", text, branch)
			}
			if _, ok := body[1].(*ast.SelectStatement); !ok {
				t.Fatalf("sibling got %T", body[1])
			}
			round := parseS2(t, tree.SQL())
			defer ast.ReleaseAST(round)
			if tree.SQL() != round.SQL() {
				t.Fatal("conditional SQL is not a fixpoint")
			}
		})
	}
}

func TestTSQLBodyCallerTokensUnchanged(t *testing.T) {
	// ParseWithPositions retains caller-owned normalized tokens. Exercise its
	// separate bounded-view path and parser reuse after both fallback tiers.
	for _, sql := range []string{
		"BEGIN SELECT 1; BEGIN SELECT 2 END; END",
		"BEGIN SELECT FROM; SELECT 2 END",
		"BEGIN TRY SELECT 1 END TRY",
		"IF @x = 1 SELECT 1 ELSE SELECT 2",
		"WHILE @x = 1 SELECT 1",
	} {
		t.Run(sql, func(t *testing.T) {
			tokens := preprocessTokens(tokenizeBuf(t, sql))
			before := append([]models.TokenWithSpan(nil), tokens...)
			p := GetParser()
			defer PutParser(p)
			p.ApplyOptions(WithDialect(string(keywords.DialectSQLServer)))
			for range 2 {
				tree, err := p.ParseWithPositions(&ConversionResult{Tokens: tokens})
				if err != nil {
					t.Fatal(err)
				}
				ast.ReleaseAST(tree)
				if !reflect.DeepEqual(tokens, before) {
					t.Fatal("parser changed caller tokens")
				}
			}
		})
	}
}

// A block's statements must parse in time linear in the block's length: the
// END that closes the body is found once, not once per statement. With a scan
// per statement this input takes minutes; linearly it takes milliseconds.
func TestTSQLBodyLargeBlockIsLinear(t *testing.T) {
	const n = 20000
	var b strings.Builder
	b.WriteString("BEGIN\n")
	for range n {
		b.WriteString("UPDATE t SET a = a + 1 WHERE id = 1\n")
	}
	b.WriteString("END\n")
	sql := b.String()

	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("got %d statements, want 1", len(tree.Statements))
	}
	block, ok := tree.Statements[0].(*ast.BlockStatement)
	if !ok {
		t.Fatalf("got %T, want *ast.BlockStatement", tree.Statements[0])
	}
	if len(block.Body) != n {
		t.Fatalf("block has %d statements, want %d", len(block.Body), n)
	}

	// The caller-owned token path (ParseWithPositions) must stay linear too.
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	toks, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	before := append([]models.TokenWithSpan(nil), toks...)
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	tree2, err := p.ParseWithPositions(&ConversionResult{Tokens: toks})
	if err != nil {
		t.Fatalf("ParseWithPositions: %v", err)
	}
	defer ast.ReleaseAST(tree2)
	if len(tree2.Statements) != 1 {
		t.Fatalf("ParseWithPositions: got %d statements, want 1", len(tree2.Statements))
	}
	for i := range toks {
		if toks[i] != before[i] {
			t.Fatalf("caller token %d was modified", i)
		}
	}
}

// Inputs main accepted as one verbatim block must still parse to one
// statement. A GO followed on its line by the block's END is not a batch
// separator, and a malformed CASE ... END inside a block is a soft error that
// falls back, not a hard error for the script.
func TestTSQLBodyKeepsMainAcceptance(t *testing.T) {
	for _, sql := range []string{
		"BEGIN SELECT 1\n GO END",
		"BEGIN\n GO END",
		"BEGIN SELECT 1\n GO 5 END",
		"BEGIN TRY SELECT 1\n GO END TRY BEGIN CATCH SELECT 2 END CATCH",
		"IF 1=1 BEGIN SELECT 1\n GO END",
		"BEGIN SELECT CASE WHEN 1=1 THEN 2 ELSE 3 4 END; END",
		"BEGIN SELECT CASE WHEN 1=1 THEN 2 3 END; END",
		"BEGIN TRY SELECT CASE WHEN 1 THEN 2 foo END END TRY BEGIN CATCH END CATCH",
	} {
		t.Run(sql, func(t *testing.T) {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("got %d statements, want 1", len(tree.Statements))
			}
		})
	}
	// Unbalanced blocks stay hard errors.
	for _, sql := range []string{"BEGIN SELECT 1", "BEGIN TRY SELECT 1", "BEGIN BEGIN SELECT 1 END"} {
		if _, err := ParseWithDialect(sql, keywords.DialectSQLServer); err == nil {
			t.Errorf("%q: parsed, want an error", sql)
		}
	}
	// A GO alone on its line inside a block still ends the batch.
	if _, err := ParseWithDialect("BEGIN SELECT 1\nGO\nEND", keywords.DialectSQLServer); err == nil {
		t.Error("GO alone on its line inside a block: parsed, want an error")
	}
}

// Cancellation is observed between the statements of a block, and block
// fallback never swallows it.
func TestTSQLBodyObservesCancellation(t *testing.T) {
	var b strings.Builder
	b.WriteString("BEGIN\n")
	for range 1000 {
		b.WriteString("SELECT 1\n")
	}
	b.WriteString("END\n")
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	toks, err := tkz.Tokenize([]byte(b.String()))
	if err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	// Err reports cancellation only after a few checks, so it happens while
	// the block's statements are being parsed, not before the block starts.
	ctx := &cancelAfter{Context: context.Background(), left: 5}
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	tree, err := p.ParseContextFromModelTokens(ctx, toks)
	if tree != nil {
		ast.ReleaseAST(tree)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

// cancelAfter is a context whose Err returns context.Canceled from its
// (left+1)-th call on.
type cancelAfter struct {
	context.Context
	left int
}

func (c *cancelAfter) Err() error {
	if c.left == 0 {
		return context.Canceled
	}
	c.left--
	return nil
}

// BEGIN; opens a block, since a T-SQL transaction needs TRAN. Without an END
// it is kept as a statement of its own, as it was before blocks were typed.
func TestTSQLBodySemicolonBegin(t *testing.T) {
	tree, err := ParseWithDialect("BEGIN; SELECT 1;", keywords.DialectSQLServer)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 2 {
		t.Fatalf("got %d statements, want 2", len(tree.Statements))
	}
	if leaf, ok := tree.Statements[0].(*ast.UtilityStatement); !ok || leaf.Kind != "BEGIN" || leaf.Text != "BEGIN" {
		t.Fatalf("got %#v, want the BEGIN utility statement", tree.Statements[0])
	}
	for _, tc := range []struct {
		sql  string
		want int // statements
	}{
		{"BEGIN; SELECT 1; END", 1},
		{"BEGIN;; SELECT 1 END; SELECT 2", 2},
		{"BEGIN BEGIN; SELECT 1; END END", 1},
		{"CREATE PROC p AS BEGIN; SELECT 1; END;", 1},
		{"WHILE 1=1 BEGIN; BREAK; END;", 1},
		{"IF 1=1 BEGIN; SELECT 1; END ELSE BEGIN; SELECT 2; END", 1},
		{"CREATE TRIGGER tr ON t AFTER INSERT AS BEGIN ;WITH c AS (SELECT 1 AS a) SELECT a FROM c END", 1},
	} {
		tree, err := ParseWithDialect(tc.sql, keywords.DialectSQLServer)
		if err != nil {
			t.Errorf("%q: %v", tc.sql, err)
			continue
		}
		if len(tree.Statements) != tc.want {
			t.Errorf("%q: got %d statements, want %d", tc.sql, len(tree.Statements), tc.want)
		}
		if tree.HasOpaqueTSQL() {
			t.Errorf("%q keeps a verbatim statement", tc.sql)
		}
		ast.ReleaseAST(tree)
	}
}
