// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"os"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
)

// TestTSQLBlockLayoutKeepsTerminators: the multi-line layout of a T-SQL block
// writes exactly the terminators SQL() writes, never one more. In SQL Server
// "ROLLBACK TRANSACTION THROW" without ';' rolls back the transaction named
// THROW, so a ';' the source did not have would change what the batch does.
// The TRY/CATCH batch is the one of the real-world corpus file written
// without semicolons.
func TestTSQLBlockLayoutKeepsTerminators(t *testing.T) {
	src, err := os.ReadFile("../../testdata/realworld/sqlserver/11_batches_no_semicolons.sql")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	from, to := strings.Index(text, "BEGIN TRY"), strings.Index(text, "END CATCH")
	if from < 0 || to < from || !strings.Contains(text[from:to], "ROLLBACK TRANSACTION\n    THROW\n") {
		t.Fatal("corpus file no longer holds the TRY/CATCH batch with ROLLBACK TRANSACTION before THROW")
	}
	batch := text[from : to+len("END CATCH")]
	tree, err := parser.ParseWithDialect(batch, keywords.DialectSQLServer)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	if len(tree.Statements) != 1 {
		t.Fatalf("%d statements, want 1", len(tree.Statements))
	}
	readable := ast.ReadableStyle()
	readable.Dialect = "sqlserver"
	got := renderTSQLBlock(tree.Statements[0], readable)
	want := stmtSQL(tree.Statements[0])
	if strings.Join(strings.Fields(got), " ") != strings.Join(strings.Fields(want), " ") {
		t.Errorf("layout differs from SQL() other than in whitespace\nlayout: %s\nSQL():  %s", got, want)
	}
	if !strings.Contains(got, "\n") {
		t.Errorf("readable output is not laid out:\n%s", got)
	}
}

// TestTSQLLayoutOrCompact: a layout whose text differs from SQL() other than
// in whitespace (a terminator added or dropped) is not used; the one-line
// SQL() is written instead.
func TestTSQLLayoutOrCompact(t *testing.T) {
	const compact = "BEGIN CATCH ROLLBACK TRANSACTION THROW END CATCH"
	for _, tc := range []struct{ layout, want string }{
		{"BEGIN CATCH\n  ROLLBACK TRANSACTION THROW\nEND CATCH", "BEGIN CATCH\n  ROLLBACK TRANSACTION THROW\nEND CATCH"},
		{"BEGIN CATCH\n  ROLLBACK TRANSACTION;\n  THROW;\nEND CATCH", compact},
		{"BEGIN CATCH\n  ROLLBACK TRANSACTION\nEND CATCH", compact},
	} {
		if got := layoutOrCompact(tc.layout, compact); got != tc.want {
			t.Errorf("layoutOrCompact(%q) = %q, want %q", tc.layout, got, tc.want)
		}
	}
}
