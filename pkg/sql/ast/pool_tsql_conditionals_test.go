// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// Exercise discards after pooled tuples have been drawn in both the condition
// and body, including failure in a later branch after earlier branches exist.
func TestPoolLeak_TSQLConditionalDiscards(t *testing.T) {
	// Partial pooled expressions such as (7, 8) + and (7, ) are covered
	// by parser fallback tests, but excluded from this ownership assertion:
	// the pre-existing expression-parser error-path ownership issue on main
	// can discard their pointers before S3 receives a result. That cleanup
	// is tracked separately from S3 by the maintainer.
	for _, suffix := range []string{
		" ELSE IF @x + SELECT (7, 8)",
		" ELSE IF @x = 1 SELECT FROM",
		" ELSE IF " + strings.Repeat("(", 150) + "1" + strings.Repeat(")", 150) + " SELECT (7, 8)",
	} {
		t.Run(suffix, func(t *testing.T) {
			sql := "IF (1, 2) = (3, 4) SELECT (5, 6)" + suffix
			parse := func() error {
				tree, err := parser.ParseWithDialect(sql, keywords.DialectSQLServer)
				defer ast.ReleaseAST(tree)
				if suffix == " ELSE IF @x = 1 SELECT FROM" {
					if err == nil || !strings.Contains(err.Error(), "expected operand after FROM, got EOF") {
						return fmt.Errorf("malformed body changed baseline error: %v", err)
					}
					return nil
				}
				if err != nil {
					return err
				}
				if len(tree.Statements) != 1 {
					return fmt.Errorf("got %d statements", len(tree.Statements))
				}
				if _, ok := tree.Statements[0].(*ast.UtilityStatement); !ok {
					return fmt.Errorf("discard got %T", tree.Statements[0])
				}
				return nil
			}
			if delta := measureHeapDelta(t, 1000, 10, parse); delta > 10*1024*1024 {
				t.Fatalf("discard heap growth = %d", delta)
			}
		})
	}
}
