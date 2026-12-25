// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/scaletest"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// nestedStaticSQL nests depth static member calls t::F( ... ) around one
// argument list of width arguments. Every argument is -1, which the type
// grammar does not take, so each level is read as a static member call.
func nestedStaticSQL(depth, width int) string {
	args := strings.TrimSuffix(strings.Repeat("-1, ", width), ", ")
	return "SELECT " + strings.Repeat("t::F(", depth) + args + strings.Repeat(")", depth)
}

func parseSQLServerOnce(sql string) error {
	tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
	if err == nil {
		ast.ReleaseAST(tree)
	}
	return err
}

func sqlServerTokens(t *testing.T, sql string) []models.TokenWithSpan {
	t.Helper()
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	toks, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		t.Fatalf("tokenize: %v", err)
	}
	return append([]models.TokenWithSpan(nil), toks...)
}

// TestSQLServerNestedStaticMemberLinear guards against each nested static
// member call rescanning the argument list of every call inside it before
// parsing it: nesting the same arguments 90 calls deep must cost about what
// one call does, not 90 scans of them.
func TestSQLServerNestedStaticMemberLinear(t *testing.T) {
	const width, depth = 4000, 90
	flat, nested := nestedStaticSQL(1, width), nestedStaticSQL(depth, width)
	for _, sql := range []string{flat, nested} {
		if err := parseSQLServerOnce(sql); err != nil {
			t.Fatalf("parse: %v", err)
		}
	}
	allocs := func(sql string) float64 {
		return testing.AllocsPerRun(5, func() { _ = parseSQLServerOnce(sql) })
	}
	if a1, a2 := allocs(flat), allocs(nested); a2/a1 > 1.5 {
		t.Errorf("allocations grew %.2fx for %d nested calls over the same arguments (%v -> %v)", a2/a1, depth, a1, a2)
	}
	if testing.Short() {
		return
	}
	// Time it on a statement whose innermost first argument is a syntax error:
	// a parse that does not scan ahead stops there, whatever follows, so its
	// time does not depend on the number of arguments, while one scan per
	// nested call grows with it. Both sizes nest equally deep and the tokens
	// are prepared outside the timing, so a runner on which deep recursion or
	// allocation is slow slows both alike. The ratio is about 1, and over 100
	// with one scan per nested call.
	broken := func(width int) func() {
		sql := strings.Replace(nestedStaticSQL(depth, width), "F(-1,", "F(-1 1,", 1)
		toks := preprocessTokens(sqlServerTokens(t, sql))
		return func() {
			p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
			tree, err := p.parseTokens(toks)
			p.Release()
			if err == nil {
				ast.ReleaseAST(tree)
				t.Fatal("the broken statement parsed")
			}
		}
	}
	const few, many = 100, 40000
	scaletest.AssertLinearGrowth(t, fmt.Sprintf("%d -> %d unread arguments inside %d nested static calls", few, many, depth), 10,
		broken(few), broken(many))
}

// TestSQLServerNestedStaticMemberCancellation checks that cancellation stops
// a nested static member call promptly, inside its argument list.
func TestSQLServerNestedStaticMemberCancellation(t *testing.T) {
	toks := sqlServerTokens(t, nestedStaticSQL(90, 4000))
	ctx := scaletest.NewTrippingContext(200) // past the 90 levels, inside the arguments
	p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
	defer p.Release()
	if _, err := p.ParseContextFromModelTokens(ctx, toks); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if n := ctx.PollsAfterTrip(); n != 1 {
		t.Errorf("%d context checks after cancellation, want 1 (parser must unwind)", n)
	}
}

// TestSQLServerPropertyChainDepth checks that a chain of SQL Server CLR
// properties counts toward MaxRecursionDepth like (expr).field does in
// PostgreSQL, so a long chain is refused instead of building an AST too deep
// to walk or render safely.
func TestSQLServerPropertyChainDepth(t *testing.T) {
	heads := map[string]string{
		"parenthesized": "(x)",
		"static member": "t::F(1)",
		"variable":      "@g",
		"call":          "f(1).M()",
	}
	for name, head := range heads {
		t.Run(name, func(t *testing.T) {
			if err := parseSQLServerOnce("SELECT " + head + strings.Repeat(".p", 50)); err != nil {
				t.Fatalf("50 properties: %v", err)
			}
			err := parseSQLServerOnce("SELECT " + head + strings.Repeat(".p", 5000))
			if err == nil || !strings.Contains(err.Error(), "E2007") {
				t.Fatalf("5000 properties: err = %v, want an E2007 recursion depth error", err)
			}
		})
	}
}
