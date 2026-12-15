// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter_test

import (
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// TestFormat_QueryParensKept checks that parentheses around a whole query
// (SelectExtras / SetOperation Parens and OuterParens) and a WITH clause
// written before them are formatted where the source had them, with the
// semicolon after the outermost parenthesis.
func TestFormat_QueryParensKept(t *testing.T) {
	for _, sql := range []string{
		"WITH c AS (SELECT 1) (SELECT 1 UNION SELECT 2) ORDER BY 1",
		"((SELECT 1 UNION SELECT 2) ORDER BY 1)",
		"((SELECT a FROM t) ORDER BY 1)",
		"WITH c AS (SELECT 1) (SELECT * FROM c) ORDER BY 1",
	} {
		for _, semi := range []bool{false, true} {
			want := sql
			if semi {
				want += ";"
			}
			got, err := gosqlx.FormatWithDialect(sql, gosqlx.FormatOptions{AddSemicolon: semi}, keywords.DialectPostgreSQL)
			if err != nil {
				t.Fatalf("%s: %v", sql, err)
			}
			if got != want {
				t.Errorf("FormatWithDialect(%q, semicolon=%v) = %q, want %q", sql, semi, got, want)
			}
		}
	}
}
