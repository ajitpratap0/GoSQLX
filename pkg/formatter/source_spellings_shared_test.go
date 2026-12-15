// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// TestRetargetRenderKeepsCallerSpellings pins that rendering a tree for
// another dialect writes the standard forms without changing the caller's
// tree: the adjacent string literals stay split in a later same-dialect
// render.
func TestRetargetRenderKeepsCallerSpellings(t *testing.T) {
	const sql = "SELECT 'a' 'b' FROM t"
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	toks, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	p := parser.NewParser(parser.WithDialect("mysql"))
	defer p.Release()
	tree, err := p.ParseFromModelTokens(toks)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	defer ast.ReleaseAST(tree)

	same := ast.CompactStyle()
	same.Dialect, same.SourceDialect = "mysql", "mysql"
	before, err := formatter.FormatASTChecked(tree, same)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	other := ast.CompactStyle()
	other.Dialect = "postgresql"
	if got, err := formatter.FormatASTChecked(tree, other); err != nil || got != "SELECT 'ab' FROM t" {
		t.Fatalf("retarget render = %q, %v; want %q", got, err, "SELECT 'ab' FROM t")
	}
	after, err := formatter.FormatASTChecked(tree, same)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	if after != before {
		t.Fatalf("caller tree changed by a retarget render: %q, then %q", before, after)
	}
}
