// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func guideSQL(sql, dialect string) (string, error) {
	tkz, err := tokenizer.NewWithDialect(keywords.SQLDialect(dialect))
	if err != nil {
		return "", err
	}
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		return "", err
	}
	tree, err := parser.NewParser(parser.WithDialect(dialect)).ParseFromModelTokens(tokens)
	if err != nil {
		return "", err
	}
	defer ast.ReleaseAST(tree)
	return tree.SQL(), nil
}

// TestVendorGuides_SQLRoundTrip renders each statement of the vendor guides
// with SQL(). The text must parse again in the same dialect and give the same
// text, also after the released nodes of the first tree were used again.
func TestVendorGuides_SQLRoundTrip(t *testing.T) {
	files, err := filepath.Glob("../../formatter/testdata/vendor_guides/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no guide files (%v)", err)
	}
	for _, file := range files {
		dialect := strings.TrimSuffix(filepath.Base(file), ".sql")
		t.Run(dialect, func(t *testing.T) {
			t.Parallel()
			text, err := os.ReadFile(file) // #nosec G304 -- a testdata path from the glob above
			if err != nil {
				t.Fatal(err)
			}
			for sql := range strings.Lines(string(text)) {
				sql = strings.TrimSpace(sql)
				if sql == "" || strings.HasPrefix(sql, "-- ") {
					continue
				}
				first, err := guideSQL(sql, dialect)
				if err != nil {
					t.Errorf("%s\n%v", sql, err)
					continue
				}
				if second, err := guideSQL(first, dialect); err != nil || second != first {
					t.Errorf("%s\nfirst:  %s\nsecond: %s (%v)", sql, first, second, err)
				}
			}
		})
	}
}
