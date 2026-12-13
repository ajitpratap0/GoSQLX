// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package gosqlx_test

import (
	"encoding/json"
	"testing"

	"github.com/ajitpratap0/GoSQLX/internal/goldens"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestGoldenMetadata pins every Metadata field for each corpus statement in
// its own dialect and through the default parser. Metadata slices are sorted
// by the extraction API; JSON preserves their order and every qualified-name
// field. Regenerate with -goldens.update; inspect with task goldens:diff.
func TestGoldenMetadata(t *testing.T) {
	stmts := goldens.Corpus(t)
	g := goldens.New("metadata", "ExtractMetadata per corpus statement in its own dialect and with the default parser", "metadata", "default")
	goldens.Parallel(len(stmts), func(i int) {
		st := stmts[i]
		for _, column := range []string{"metadata", "default"} {
			g.Add(st.File, column, st.Index, st.SQL, goldens.Safe(func() string {
				var tree *ast.AST
				var err error
				if column == "default" {
					tree, err = gosqlx.Parse(st.SQL)
				} else {
					tree, err = gosqlx.ParseWithDialect(st.SQL, keywords.SQLDialect(st.Dialect))
				}
				if err != nil {
					return "parse: " + goldens.Error(err)
				}
				defer ast.ReleaseAST(tree)
				out, err := json.MarshalIndent(gosqlx.ExtractMetadata(tree), "", "  ")
				if err != nil {
					return goldens.Error(err)
				}
				return string(out)
			}))
		}
	})
	g.Check(t)
}
