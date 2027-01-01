// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx

import (
	"slices"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The $n of a flow step is the result of an earlier step, not a table.
func TestExtractTables_SnowflakeFlow(t *testing.T) {
	tree, err := ParseWithDialect("SELECT a FROM t1 ->> SELECT a FROM $1 JOIN t2 USING (a)", keywords.DialectSnowflake)
	if err != nil {
		t.Fatal(err)
	}
	defer ast.ReleaseAST(tree)
	got := ExtractTables(tree)
	slices.Sort(got)
	if want := []string{"t1", "t2"}; !slices.Equal(got, want) {
		t.Errorf("ExtractTables = %v, want %v", got, want)
	}
}
