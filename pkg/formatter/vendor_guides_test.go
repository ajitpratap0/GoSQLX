// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/parser"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// guideOptionalWords are the words a formatter may leave out or spell another
// way without changing the statement.
var guideOptionalWords = map[string]bool{
	"AS": true, "OUTER": true, "INNER": true,
	"::": true, // CAST(a AS t)
	"<<": true, // SQL Server LEFT_SHIFT(a, b)
}

// TestVendorGuides_ParseFormatRoundTrip parses the statements in
// testdata/vendor_guides, written after the examples in each vendor's SQL
// guide, one per line. The formatted text must parse again, format to itself
// and still hold every word of the statement. Administrative entries must
// also match a checked form before and after formatting.
func TestVendorGuides_ParseFormatRoundTrip(t *testing.T) {
	files, err := filepath.Glob("testdata/vendor_guides/*.sql")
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
			strict := false
			for line := range strings.Lines(string(text)) {
				line = strings.TrimSpace(line)
				if line == "-- Administrative statements" {
					strict = true
				}
				if line == "" || strings.HasPrefix(line, "-- ") {
					continue
				}
				checkGuideStatement(t, line, dialect, strict)
			}
		})
	}
}

// TestDamagedVendorGuides_FormatIsStable leaves one token out of each guide
// statement. What still parses must format to text that parses again and
// formats to itself.
func TestDamagedVendorGuides_FormatIsStable(t *testing.T) {
	files, err := filepath.Glob("testdata/vendor_guides/*.sql")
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
			tkz, err := tokenizer.NewWithDialect(keywords.SQLDialect(dialect))
			if err != nil {
				t.Fatal(err)
			}
			style := ast.CompactStyle()
			style.Dialect = dialect
			for line := range strings.Lines(string(text)) {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "-- ") {
					continue
				}
				tokens, err := tkz.Tokenize([]byte(line))
				if err != nil {
					t.Fatalf("%s\n%v", line, err)
				}
				for i := range tokens {
					start, end := tokens[i].Start.Column-1, tokens[i].End.Column-1
					if start < 0 || end > len(line) || start >= end {
						continue
					}
					sql := line[:start] + line[end:]
					first, _, err := formatGuide(sql, style, false)
					if err != nil || first == "" { // an unchecked statement is its source text
						continue
					}
					if second, _, err := formatGuide(first, style, false); err != nil || second != first {
						t.Errorf("%s\nfirst:  %s\nsecond: %s (%v)", sql, first, second, err)
					}
				}
			}
		})
	}
}

func checkGuideStatement(t *testing.T, sql, dialect string, strict bool) {
	t.Helper()
	for _, style := range []ast.FormatOptions{ast.CompactStyle(), ast.ReadableStyle()} {
		style.Dialect = dialect
		first, words, err := formatGuide(sql, style, strict)
		if err != nil {
			t.Errorf("%s\n%v", sql, err)
			return
		}
		second, kept, err := formatGuide(first, style, strict)
		if err != nil {
			t.Errorf("%s\nformatted: %s\n%v", sql, first, err)
			return
		}
		if first != second {
			t.Errorf("%s\nfirst:  %s\nsecond: %s", sql, first, second)
		}
		for _, w := range words {
			if i := slices.Index(kept, w); i >= 0 {
				kept = slices.Delete(kept, i, i+1)
			} else if !guideOptionalWords[w] {
				t.Errorf("%s\nformatted: %s\nlost %s", sql, first, w)
			}
		}
	}
}

// formatGuide returns sql formatted in style and the words, names, literals
// and symbols of sql.
func formatGuide(sql string, style ast.FormatOptions, strict bool) (out string, words []string, err error) {
	tkz, err := tokenizer.NewWithDialect(keywords.SQLDialect(style.Dialect))
	if err != nil {
		return "", nil, err
	}
	tokens, err := tkz.Tokenize([]byte(sql))
	if err != nil {
		return "", nil, err
	}
	for i := range tokens {
		switch tokens[i].Token.Type {
		case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeComma, models.TokenTypeLParen,
			models.TokenTypeRParen, models.TokenTypeEq:
		default:
			words = append(words, strings.Fields(strings.ToUpper(tokens[i].Token.Value))...)
		}
	}
	tree, err := parser.NewParser(parser.WithDialect(style.Dialect)).ParseFromModelTokens(tokens)
	if err != nil {
		return "", nil, err
	}
	defer ast.ReleaseAST(tree)
	if strict {
		if unchecked := tree.UncheckedStatements(); len(unchecked) != 0 {
			return "", nil, fmt.Errorf("statements not fully checked: %v", unchecked)
		}
	}
	return FormatAST(tree, style), words, nil
}
