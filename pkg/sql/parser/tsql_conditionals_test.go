// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestTSQLTypedS3Shapes(t *testing.T) {
	for _, tc := range []struct {
		sql, kind string
		branches  int
		opaque    bool
	}{
		{"IF @x = 1 SELECT 1 ELSE SELECT 2", "IF", 1, false},
		{"IF @x = 1 PRINT 1; ELSE IF @x = 2 SELECT 2 ELSE PRINT 3", "IF", 2, true},
		{"IF @x = 1 IF @y = 2 SELECT 1 ELSE SELECT 2", "IF", 1, false},
		{"WHILE @x < 10 SET @x = @x + 1", "WHILE", 0, false},
		{"WHILE @x = 1 BEGIN done: BREAK; CONTINUE; END", "WHILE", 0, true},
		{"WHILE @x = 1 IF @y = 2 PRINT 1; ELSE PRINT 2", "WHILE", 0, true},
		{"IF EXISTS (SELECT 1 FROM t WHERE x = 1) SELECT 1", "IF", 1, false},
		{"IF @x IN (SELECT x FROM t) SELECT 1", "IF", 1, false},
		{"IF COLUMNS_UPDATED() = 1 PRINT 1", "IF", 1, true},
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
			start := time.Now()
			tree := parseS2(t, sql)
			elapsed := time.Since(start)
			defer ast.ReleaseAST(tree)
			if elapsed >= time.Second {
				t.Fatalf("parse took %s (want under 1s)", elapsed)
			}
			t.Logf("parse took %s", elapsed)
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
		{"IF @x = 1 BEGIN SELECT 1 END ELSE IF @y = 2 BEGIN SELECT 2 END ELSE PRINT 3", 2, "*ast.BlockStatement", "*ast.UtilityStatement"},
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
	sql := "IF @x=1 BEGIN SELECT 1 END" + strings.Repeat(" ELSE IF @x=1 BEGIN SELECT 1 END", 19999) + " ELSE SELECT 2"
	start := time.Now()
	tree := parseS2(t, sql)
	elapsed := time.Since(start)
	defer ast.ReleaseAST(tree)
	if elapsed >= time.Second {
		t.Fatalf("parse took %s (want under 1s)", elapsed)
	}
	t.Logf("parse took %s", elapsed)
	s, ok := tree.Statements[0].(*ast.IfStatement)
	if !ok || len(tree.Statements) != 1 || len(s.Branches) != 20000 || s.Else == nil {
		t.Fatalf("got %d statements, %T", len(tree.Statements), tree.Statements[0])
	}
	for i, b := range s.Branches {
		if _, ok := b.Then.(*ast.BlockStatement); !ok {
			t.Fatalf("branch %d body is %T", i, b.Then)
		}
	}
}
