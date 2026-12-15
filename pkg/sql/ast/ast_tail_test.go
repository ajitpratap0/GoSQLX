// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/internal/astrelease"
)

// TestNodeSizeClasses pins the parser's per-statement nodes to the
// allocation size classes they had before source spellings were recorded:
// the spelling flags sit in existing padding and the rarely-set AST data
// behind AST.tail, so parsing allocates no more bytes. Sizes are for 64-bit
// platforms.
func TestNodeSizeClasses(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("sizes are pinned for 64-bit platforms")
	}
	for _, tc := range []struct {
		name     string
		got, max uintptr
	}{
		{"AST", reflect.TypeFor[AST]().Size(), 160},
		{"AliasedExpression", reflect.TypeFor[AliasedExpression]().Size(), 48},
		{"JoinClause", reflect.TypeFor[JoinClause]().Size(), 416},
		{"SelectExtras", reflect.TypeFor[SelectExtras]().Size(), 176},
		{"SetOperation", reflect.TypeFor[SetOperation]().Size(), 96},
		{"TableReference", reflect.TypeFor[TableReference]().Size(), 144},
		{"TableModifiers", reflect.TypeFor[TableModifiers]().Size(), 224},
		{"TableConstraint", reflect.TypeFor[TableConstraint]().Size(), 352},
		{"PartitionDefinition", reflect.TypeFor[PartitionDefinition]().Size(), 176},
		{"ReplaceStatement", reflect.TypeFor[ReplaceStatement]().Size(), 112},
		{"SequenceOptions", reflect.TypeFor[SequenceOptions]().Size(), 88},
		{"StatementMarks", reflect.TypeFor[StatementMarks]().Size(), 16},
	} {
		if tc.got > tc.max {
			t.Errorf("size of %s = %d, want <= %d", tc.name, tc.got, tc.max)
		}
	}
}

// TestAST_TailKeepsMarksAndFlag checks that marks, the lost delimiter and
// the parser-built flag coexist in any order, that the shared parser-built
// tail is never written, and that ReleaseAST clears all of them.
func TestAST_TailKeepsMarksAndFlag(t *testing.T) {
	for _, markFirst := range []bool{true, false} {
		tree := NewAST()
		tree.Statements = append(tree.Statements, &SelectStatement{}, &SelectStatement{}, &SelectStatement{})
		if !markFirst {
			astrelease.MarkParserBuilt(tree, 0)
		}
		tree.MarkUnterminated(1)
		tree.NoteLostNameDelimiter(models.Location{Line: 3, Column: 7})
		if markFirst {
			astrelease.MarkParserBuilt(tree, 0)
		}
		if !tree.noPooledDraws() || !tree.IsUnterminated(1) || tree.IsUnterminated(0) || !tree.HasUnterminated() {
			t.Fatalf("markFirst=%v: flag %v, marks %v/%v", markFirst, tree.noPooledDraws(), tree.IsUnterminated(0), tree.IsUnterminated(1))
		}
		if loc, ok := tree.LostNameDelimiter(); !ok || loc.Line != 3 || loc.Column != 7 {
			t.Fatalf("LostNameDelimiter() = %v, %v", loc, ok)
		}
		if *parserBuiltTail != (astTail{noPooledDraws: true}) {
			t.Fatal("the shared parser-built tail was written")
		}
		ReleaseAST(tree)
		if tree.noPooledDraws() || tree.HasUnterminated() {
			t.Fatal("ReleaseAST must clear the tail")
		}
		if _, ok := tree.LostNameDelimiter(); ok {
			t.Fatal("ReleaseAST must clear the lost delimiter")
		}
	}
}

// TestAST_ParserBuiltFlagAllocatesNothing checks that marking a tree as
// parser-built and releasing it allocate nothing.
func TestAST_ParserBuiltFlagAllocatesNothing(t *testing.T) {
	tree := &AST{}
	if allocs := testing.AllocsPerRun(100, func() {
		astrelease.MarkParserBuilt(tree, 0)
		tree.resetTail()
	}); allocs != 0 {
		t.Errorf("parser-built flag allocates %v times", allocs)
	}
}

// TestAST_ClearUnterminatedLeavesCopies checks that clearing the marks of
// a shallow copy (as the formatter's render copy is) keeps the original's.
func TestAST_ClearUnterminatedLeavesCopies(t *testing.T) {
	tree := &AST{Statements: []Statement{&SelectStatement{}, &SelectStatement{}}}
	tree.MarkUnterminated(0)
	astrelease.MarkParserBuilt(tree, 0)
	cp := *tree
	cp.ClearUnterminated()
	if cp.HasUnterminated() || !cp.noPooledDraws() {
		t.Fatalf("copy: marks %v, flag %v", cp.HasUnterminated(), cp.noPooledDraws())
	}
	if !tree.IsUnterminated(0) {
		t.Fatal("clearing a copy removed the original's marks")
	}
}
