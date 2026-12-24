// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestTSQLConditionReleasesDroppedDraws: a leaf or condition that fails,
// or parses but stops short of the body, returns the pooled expressions it
// drew exactly once, and none of them is part of the tree the parse returns.
func TestTSQLConditionReleasesDroppedDraws(t *testing.T) {
	tests := []struct {
		sql  string
		want int // pooled expressions released as dropped
	}{
		{"PRINT (7, 8) +", 1},
		{"BEGIN RETURN (1, 2) junk; END", 1},
		{"SET @x = ((1, 2), (3, 4)) junk", 3},
		{"DECLARE @x int = (7, 8), @y int = (1, 2) junk", 2},
		{"THROW (1, 2), (3, 4)", 2},
		{"RAISERROR((1, 2), 16, 1) WITH invalid", 1},
		{"EXEC p (1, 2) junk", 1},
		{"WAITFOR TIME (1, 2)", 0},
		{"IF (7, 8) + SELECT 1", 1},
		{"IF (7, ) SELECT 1", 1},
		{"IF (1, 2) (3, 4) SELECT 1", 1}, // the condition stops before (3, 4)
		{"WHILE (7, 8) + SELECT 1", 1},
		{"WHILE (1, 2) (3, 4) SELECT 1", 1},
		{"IF (1, 2) = (3, 4) SELECT (5, 6) ELSE IF (7, 8) + SELECT (9, 10)", 1},
		{"IF (1, 2) = (3, 4) SELECT (5, 6) ELSE IF (7, ) SELECT (9, 10)", 1},
		{"IF @x = 1 BEGIN IF ((1, 2), (3, 4)) + SELECT 1 END", 3},
		{"IF (1, 2) = (3, 4) SELECT (5, 6)", 0},
	}
	for _, tt := range tests {
		t.Run(tt.sql, func(t *testing.T) {
			dropped := recordDropped(t)
			p, tree, err := parseKeepingParser(t, tt.sql, keywords.DialectSQLServer)
			defer p.Release()
			defer ast.ReleaseAST(tree)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			seen := map[any]bool{}
			for _, node := range *dropped {
				if seen[node] {
					t.Errorf("%T %p released twice", node, node)
				}
				seen[node] = true
			}
			if len(*dropped) != tt.want {
				t.Errorf("released %d dropped expressions (%s), want %d", len(*dropped), droppedTypes(*dropped), tt.want)
			}
			reachable := pointersIn(tree)
			for _, node := range *dropped {
				if reachable[reflect.ValueOf(node).Pointer()] {
					t.Errorf("%T released as dropped is in the parsed tree", node)
				}
			}
		})
	}
}

func droppedTypes(nodes []any) string {
	s := ""
	for _, n := range nodes {
		s += fmt.Sprintf("%T ", n)
	}
	return s
}
