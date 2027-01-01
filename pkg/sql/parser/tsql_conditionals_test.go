// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func TestTSQLTypedS3Shapes(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		branches  int
		opaque    bool
	}{
		{"IF @x = 1 SELECT 1 ELSE SELECT 2", "IF", 1, false},
		{"IF @x = 1 PRINT 1; ELSE IF @x = 2 SELECT 2 ELSE PRINT 3", "IF", 2, false},
		{"IF @x = 1 IF @y = 2 SELECT 1 ELSE SELECT 2", "IF", 1, false},
		{"WHILE @x < 10 SET @x = @x + 1", "WHILE", 0, false},
		{"WHILE @x = 1 BEGIN done: OPEN c; CONTINUE; END", "WHILE", 0, true},
		{"WHILE @x = 1 IF @y = 2 PRINT 1; ELSE PRINT 2", "WHILE", 0, false},
		{"IF EXISTS (SELECT 1 FROM t WHERE x = 1) SELECT 1", "IF", 1, false},
		{"IF @x IN (SELECT x FROM t) SELECT 1", "IF", 1, false},
		{"IF COLUMNS_UPDATED() = 1 PRINT 1", "IF", 1, false},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseS2(t, tc.sql)
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("statement count = %d", len(tree.Statements))
			}
			switch s := tree.Statements[0].(type) {
			case *ast.IfStatement:
				if tc.kind != "IF" || len(s.Branches) != tc.branches {
					t.Fatalf("IF branches = %d", len(s.Branches))
				}
				if len(s.Branches) == 0 || s.Branches[0].Condition == nil || s.Branches[0].Then == nil {
					t.Fatal("incomplete branch")
				}
			case *ast.WhileStatement:
				if tc.kind != "WHILE" || s.Condition == nil || s.Body == nil {
					t.Fatal("incomplete WHILE")
				}
			default:
				t.Fatalf("got %T, want typed %s", s, tc.kind)
			}
			if tree.HasOpaqueTSQL() != tc.opaque {
				t.Fatalf("opaque = %v", tree.HasOpaqueTSQL())
			}
			round := parseS2(t, tree.SQL())
			defer ast.ReleaseAST(round)
			if s2StatementShape(tree) != s2StatementShape(round) || tree.SQL() != round.SQL() {
				t.Fatalf("round trip changed shape: %s -> %s", tree.SQL(), round.SQL())
			}
		})
	}
}

func TestTSQLTypedS3Containers(t *testing.T) {
	for _, sql := range []string{
		"BEGIN IF @x = 1 SELECT 1; WHILE @x = 1 PRINT 2; END",
		"BEGIN TRY IF @x = 1 SELECT 1 END TRY BEGIN CATCH WHILE @x = 1 PRINT 2 END CATCH",
	} {
		t.Run(sql, func(t *testing.T) {
			tree := parseS2(t, sql)
			defer ast.ReleaseAST(tree)
			shape := s2StatementShape(tree)
			if !strings.Contains(shape, "*ast.IfStatement(") || !strings.Contains(shape, "*ast.WhileStatement(") {
				t.Fatalf("shape = %s", shape)
			}
			round := parseS2(t, tree.SQL())
			defer ast.ReleaseAST(round)
			if shape != s2StatementShape(round) {
				t.Fatalf("round trip = %s", s2StatementShape(round))
			}
		})
	}
}

func TestTSQLConditionalLargeInputsAreLinear(t *testing.T) {
	chain := "IF @x=1 SELECT 1" + strings.Repeat(" ELSE IF @x=1 SELECT 1", 19999)
	for name, sql := range map[string]string{
		"chain20000":  chain,
		"if99":        strings.Repeat("IF @x=1 ", 99) + "SELECT 1",
		"whileInIf99": strings.Repeat("IF @x=1 WHILE @x=1 ", 49) + "IF @x=1 SELECT 1",
		"ifBegin99":   strings.Repeat("IF @x=1 BEGIN ", 49) + "IF @x=1 SELECT 1 " + strings.Repeat("END ", 49),
	} {
		t.Run(name, func(t *testing.T) {
			tree := parseS2(t, sql)
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("count = %d", len(tree.Statements))
			}
			if name == "chain20000" {
				s, ok := tree.Statements[0].(*ast.IfStatement)
				if !ok || len(s.Branches) != 20000 {
					t.Fatalf("chain got %T", tree.Statements[0])
				}
			}
		})
	}
}

// Count the parser's cancellation observations instead of asserting a wall
// clock budget under race instrumentation, atomic coverage and shared runners.
// Body parses and statement scans observe cancellation, so revisiting the
// chain's statements makes this work count grow faster than its input.
func TestTSQLConditionalChainWorkIsLinear(t *testing.T) {
	checks := func(branches int) int {
		sql := "IF @x=1 SELECT 1" + strings.Repeat(" ELSE IF @x=1 SELECT 1", branches-1)
		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)
		tokens, err := tkz.TokenizeString(sql)
		if err != nil {
			t.Fatal(err)
		}
		p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
		defer p.Release()
		ctx := &tsqlS3CancelAfter{cancelAfter: cancelAfter{Context: context.Background(), left: 100000000}}
		tree, err := p.ParseContextFromModelTokens(ctx, tokens)
		if err != nil {
			t.Fatal(err)
		}
		defer ast.ReleaseAST(tree)
		if len(tree.Statements) != 1 {
			t.Fatalf("got %d statements, want 1", len(tree.Statements))
		}
		conditional, ok := tree.Statements[0].(*ast.IfStatement)
		if !ok || len(conditional.Branches) != branches {
			t.Fatalf("got %T, want IF with %d branches", tree.Statements[0], branches)
		}
		return ctx.checks
	}
	small, large := checks(10000), checks(20000)
	t.Logf("cancellation observations for 10000/20000 branches: %d/%d", small, large)
	if small == 0 || large <= small || large > 2*small+10 {
		t.Fatalf("parser work grew from %d to %d for 2x branches, want linear", small, large)
	}
}

func BenchmarkTSQLConditionalChain(b *testing.B) {
	for _, branches := range []int{1000, 10000, 20000} {
		b.Run(fmt.Sprintf("branches%d", branches), func(b *testing.B) {
			sql := "IF @x=1 SELECT 1" + strings.Repeat(" ELSE IF @x=1 SELECT 1", branches-1)
			b.ReportAllocs()
			b.SetBytes(int64(len(sql)))
			for b.Loop() {
				tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
				if err != nil {
					b.Fatal(err)
				}
				ast.ReleaseAST(tree)
			}
		})
	}
}

func TestTSQLConditionalDepthAcceptance(t *testing.T) {
	for _, depth := range []int{99, 100, 101, 150, 1000} {
		for _, kind := range []string{"IF", "WHILE"} {
			t.Run(fmt.Sprintf("%s/%d", kind, depth), func(t *testing.T) {
				sql := strings.Repeat(kind+" @x=1 ", depth) + "SELECT 1"
				tree := parseS2(t, sql)
				defer ast.ReleaseAST(tree)
				if len(tree.Statements) != 1 {
					t.Fatalf("count = %d", len(tree.Statements))
				}
			})
		}
	}
}

func TestTSQLConditionalFallbackConditions(t *testing.T) {
	for _, sql := range []string{
		"IF UPDATE(col) PRINT 1",
		"IF NOT UPDATE(x) PRINT 1",
		"IF @x + SELECT 1",
		"IF (1, 2) + SELECT 1",
		"IF (1, ) SELECT 1",
		"IF @x = 1 SELECT 1 ELSE IF @y + PRINT 2",
		"WHILE " + strings.Repeat("(", 300) + "1" + strings.Repeat(")", 300) + " SELECT 1",
	} {
		t.Run(sql, func(t *testing.T) {
			tree := parseS2(t, sql)
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("count = %d", len(tree.Statements))
			}
			if _, ok := tree.Statements[0].(*ast.UtilityStatement); !ok {
				t.Fatalf("fallback = %T", tree.Statements[0])
			}
		})
	}
}

// A top-level IF whose branch body is a BEGIN ... END block followed by ELSE
// types the block and the ELSE, as it does inside a block. The block scanner
// alone would carry the block on through the ELSE.
func TestTSQLTopLevelBlockBodyBeforeElse(t *testing.T) {
	for _, tc := range []struct {
		sql      string
		branches int
		thenKind string // %T of the first branch's body
		elseKind string // %T of Else, "" for none
	}{
		{"IF @x = 1 BEGIN SELECT 1 END ELSE SELECT 2", 1, "*ast.BlockStatement", "*ast.SelectStatement"},
		{"IF @x = 1 BEGIN SELECT 1; END ELSE BEGIN SELECT 2; END", 1, "*ast.BlockStatement", "*ast.BlockStatement"},
		{"IF @x = 1 BEGIN SELECT 1 END ELSE IF @y = 2 BEGIN SELECT 2 END ELSE PRINT 3", 2, "*ast.BlockStatement", "*ast.PrintStatement"},
		{"IF @x = 1 BEGIN TRY SELECT 1 END TRY BEGIN CATCH PRINT 2 END CATCH ELSE SELECT 3", 1, "*ast.TryCatchStatement", "*ast.SelectStatement"},
		{"IF @x = 1 BEGIN IF @y = 2 BEGIN SELECT 1 END ELSE SELECT 2 END ELSE SELECT 3", 1, "*ast.BlockStatement", "*ast.SelectStatement"},
		{"IF @x = 1 -- c\nBEGIN /* ELSE */ SELECT 1 END\nELSE SELECT 2", 1, "*ast.BlockStatement", "*ast.SelectStatement"},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseS2(t, tc.sql)
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 {
				t.Fatalf("statement count = %d", len(tree.Statements))
			}
			s, ok := tree.Statements[0].(*ast.IfStatement)
			if !ok {
				t.Fatalf("got %T", tree.Statements[0])
			}
			if len(s.Branches) != tc.branches {
				t.Fatalf("branches = %d, want %d", len(s.Branches), tc.branches)
			}
			if got := fmt.Sprintf("%T", s.Branches[0].Then); got != tc.thenKind {
				t.Errorf("then = %s, want %s", got, tc.thenKind)
			}
			got := ""
			if s.Else != nil {
				got = fmt.Sprintf("%T", s.Else)
			}
			if got != tc.elseKind {
				t.Errorf("else = %q, want %q", got, tc.elseKind)
			}
			for i, b := range s.Branches {
				if u, ok := b.Then.(*ast.UtilityStatement); ok && u.Kind == "BEGIN" {
					t.Errorf("branch %d body is a verbatim BEGIN: %q", i, u.Text)
				}
			}
			round := parseS2(t, tree.SQL())
			defer ast.ReleaseAST(round)
			if s2StatementShape(tree) != s2StatementShape(round) || tree.SQL() != round.SQL() {
				t.Fatalf("round trip changed shape: %s -> %s", tree.SQL(), round.SQL())
			}
		})
	}
}

func TestTSQLTopLevelBlockChainIsLinear(t *testing.T) {
	// The block bodies before ELSE take the re-typing pass. Its work is
	// counted in allocations, not timed: every statement the pass revisits
	// allocates again, so a pass that revisited the chain would grow them
	// faster than the input.
	chain := func(branches int) string {
		return "IF @x=1 BEGIN SELECT 1 END" + strings.Repeat(" ELSE IF @x=1 BEGIN SELECT 1; PRINT 1 END", branches-1) + " ELSE SELECT 2"
	}
	tree := parseS2(t, chain(20000))
	s, ok := tree.Statements[0].(*ast.IfStatement)
	if !ok || len(tree.Statements) != 1 || len(s.Branches) != 20000 || s.Else == nil {
		t.Fatalf("got %d statements, %T", len(tree.Statements), tree.Statements[0])
	}
	for i, b := range s.Branches {
		if _, ok := b.Then.(*ast.BlockStatement); !ok {
			t.Fatalf("branch %d body is %T", i, b.Then)
		}
	}
	ast.ReleaseAST(tree)
	allocs := func(branches int) float64 {
		sql := chain(branches)
		return testing.AllocsPerRun(1, func() {
			tree, err := ParseWithDialect(sql, keywords.DialectSQLServer)
			if err != nil {
				t.Fatal(err)
			}
			ast.ReleaseAST(tree)
		})
	}
	small, large := allocs(10000), allocs(20000)
	t.Logf("allocations for 10000/20000 branches: %.0f/%.0f", small, large)
	if small == 0 || large > 2.1*small {
		t.Fatalf("allocations grew from %.0f to %.0f for 2x branches, want linear", small, large)
	}
}

// A parse cancelled at any point of a conditional, including while a condition
// is typed or an outermost block body is typed again, returns the context's
// error and stops soon after; it does not fall back to the verbatim form.
func TestTSQLConditionalCancellation(t *testing.T) {
	for _, sql := range []string{
		"PRINT (7, 8) +", "RETURN @x", "WAITFOR TIME @x", "THROW",
		"RAISERROR(N'bad', 16, 1) WITH NOWAIT", "DECLARE @x int = (1, 2)",
		"BEGIN SET @x = (1,2) END", "IF @ok = 1 EXEC dbo.p @n = (1, 2)",
		"IF @x = 1 SELECT 1",
		"IF (SELECT COUNT(*) FROM t WHERE a = (1 + 2)) > 0 SELECT 1 ELSE SELECT 2",
		"IF @x = 1 BEGIN SELECT 1 END ELSE IF @y = 2 BEGIN SELECT 2 END ELSE SELECT 3",
		"WHILE EXISTS (SELECT 1 FROM t WHERE a = 1) BEGIN SELECT 1; IF @y = 2 SELECT 2 END",
		"BEGIN IF @x = 1 SELECT 1 ELSE SELECT 2; END",
		"IF UPDATE(col) SELECT 1",
		"IF @x = 1 SELECT 1" + strings.Repeat(" ELSE IF @x = 1 SELECT 1", 50),
	} {
		t.Run(sql[:min(len(sql), 60)], func(t *testing.T) {
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tokens, err := tkz.TokenizeString(sql)
			if err != nil {
				t.Fatal(err)
			}
			parse := func(budget int) (int, error) {
				ctx := &tsqlS3CancelAfter{cancelAfter: cancelAfter{Context: context.Background(), left: budget}}
				p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
				defer p.Release()
				tree, err := p.ParseContextFromModelTokens(ctx, tokens)
				ast.ReleaseAST(tree)
				return ctx.checks, err
			}
			total, err := parse(1 << 30)
			if err != nil {
				t.Fatal(err)
			}
			for budget := range total {
				checks, err := parse(budget)
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled at check %d of %d: err = %v, want context.Canceled", budget+1, total, err)
				}
				if after := checks - budget; after > 8 {
					t.Errorf("cancelled at check %d of %d: %d more checks, want the parse to stop", budget+1, total, after)
				}
			}
		})
	}
}

// The parser marks the bodies the source left without ';' and SQL() writes
// exactly the source's terminators; without the mark a body gets its ';'.
func TestTSQLConditionalUnterminatedBodies(t *testing.T) {
	for _, tt := range []struct {
		sql      string
		marks    []bool // per branch, then ELSE when there is one
		want     string // SQL() as parsed
		unmarked string // SQL() with the marks cleared
	}{
		{"IF @x = 1 SELECT 1", []bool{true}, "IF @x = 1 SELECT 1", "IF @x = 1 SELECT 1;"},
		{"IF @x = 1 SELECT 1;", []bool{true}, "IF @x = 1 SELECT 1", "IF @x = 1 SELECT 1;"},
		{"IF @x = 1 SELECT 1 ELSE SELECT 2", []bool{true, true}, "IF @x = 1 SELECT 1 ELSE SELECT 2", "IF @x = 1 SELECT 1; ELSE SELECT 2;"},
		{"IF @x = 1 SELECT 1; ELSE SELECT 2;", []bool{false, true}, "IF @x = 1 SELECT 1; ELSE SELECT 2", "IF @x = 1 SELECT 1; ELSE SELECT 2;"},
		{"IF @x = 1 SELECT 1; ELSE IF @x = 2 SELECT 2 ELSE SELECT 3", []bool{false, true, true},
			"IF @x = 1 SELECT 1; ELSE IF @x = 2 SELECT 2 ELSE SELECT 3", "IF @x = 1 SELECT 1; ELSE IF @x = 2 SELECT 2; ELSE SELECT 3;"},
		{"WHILE @x = 1 SELECT 1", []bool{true}, "WHILE @x = 1 SELECT 1", "WHILE @x = 1 SELECT 1;"},
		{"WHILE @x = 1 SELECT 1;", []bool{true}, "WHILE @x = 1 SELECT 1", "WHILE @x = 1 SELECT 1;"},
	} {
		t.Run(tt.sql, func(t *testing.T) {
			tree := parseS2(t, tt.sql)
			defer ast.ReleaseAST(tree)
			var marks []bool
			var render func() string
			var unmark func()
			switch s := tree.Statements[0].(type) {
			case *ast.IfStatement:
				for i := range tt.marks {
					marks = append(marks, s.Unterminated.Has(i))
				}
				render, unmark = s.SQL, func() { s.Unterminated = ast.StatementMarks{} }
			case *ast.WhileStatement:
				marks = append(marks, s.BodyUnterminated)
				render, unmark = s.SQL, func() { s.BodyUnterminated = false }
			default:
				t.Fatalf("got %T", s)
			}
			if !slices.Equal(marks, tt.marks) {
				t.Errorf("marks = %v, want %v", marks, tt.marks)
			}
			if got := render(); got != tt.want {
				t.Errorf("SQL() = %q, want %q", got, tt.want)
			}
			unmark()
			if got := render(); got != tt.unmarked {
				t.Errorf("SQL() without marks = %q, want %q", got, tt.unmarked)
			}
		})
	}
}

// Token views write into lent tokens instead of copying them, and put every
// hidden token back; any other caller's slice is never written.
func TestTSQLTokenViewsRestoreTokens(t *testing.T) {
	for _, sql := range []string{
		"IF @x = 1 SELECT 1 ELSE SELECT 2; SELECT 3",
		"IF @x = 1 BEGIN SELECT 1 END ELSE IF (7, 8) + SELECT 2; SELECT 3",
		"WHILE @x = 1 BEGIN IF @y = 2 SELECT 2 END; SELECT 3",
		"BEGIN TRY IF @x = 1 SELECT 1 END TRY BEGIN CATCH SELECT 2 END CATCH",
		"IF @x = 1 BEGIN SELECT 1",
	} {
		t.Run(sql, func(t *testing.T) {
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			original, err := tkz.TokenizeString(sql)
			if err != nil {
				t.Fatal(err)
			}
			result := func(tree *ast.AST, err error) string {
				defer ast.ReleaseAST(tree)
				if err != nil {
					return err.Error()
				}
				return tree.SQL()
			}
			tokens := slices.Clone(original)
			p := NewParser(WithDialect(string(keywords.DialectSQLServer)))
			defer p.Release()
			want := result(p.ParseFromModelTokens(tokens))
			if !slices.Equal(tokens, original) {
				t.Error("ParseFromModelTokens changed the caller's tokens")
			}

			lent := NewParser(WithDialect(string(keywords.DialectSQLServer)))
			defer lent.Release()
			if got := result(lent.parseLent(tokens)); got != want {
				t.Errorf("lent tokens: %q, want %q", got, want)
			}
			if ready := preprocessTokensInto(nil, original); !slices.Equal(tokens, ready) {
				t.Error("a view left a token of the lent slice changed")
			}
			if cap(lent.tokenBuf) != 0 || lent.lent {
				t.Errorf("lent tokens were copied (cap %d) or stay marked as lent (%v)", cap(lent.tokenBuf), lent.lent)
			}
		})
	}
}
