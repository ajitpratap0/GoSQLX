// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer

import (
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

func TestCoveragePostgreSQLSymbolRuns(t *testing.T) {
	tkz, err := NewWithDialect(keywords.DialectPostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"a<+-b a+-@-b a?||b a*<>b", []string{"a", "<", "+", "-", "b", "a", "+-@-", "b", "a", "?||", "b", "a", "*<>", "b"}},
		{"a+-/*comment*/b a@@--comment\nb a`+b", []string{"a", "+", "-", "b", "a", "@@", "b", "a", "`+", "b"}},
		{"a" + strings.Repeat("+", 64) + "b", append(append([]string{"a"}, slices.Repeat([]string{"+"}, 64)...), "b")},
	} {
		tokens, err := tkz.TokenizeString(tc.input)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, token := range tokens {
			if token.Token.Type != models.TokenTypeEOF {
				got = append(got, token.Token.Value)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%q tokens = %q, want %q", tc.input, got, tc.want)
		}
	}
}
