// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestClickHouseAliasWords(t *testing.T) {
	for word := range strings.FieldsSeq("any all asof semi anti global local paste sample format parallel similar settings window") {
		if !ast.ClickHouseAliasNeedsAS(word) || !ast.ClickHouseAliasNeedsAS(strings.ToUpper(word)) {
			t.Errorf("missing AS for %q", word)
		}
		// Source AS is cleared even for a word that needs AS in ClickHouse.
		s := &ast.SelectStatement{From: []ast.TableReference{{Name: "t", Alias: word, AliasAS: true}}}
		ast.ClearSourceSpellings(s)
		if s.From[0].AliasAS {
			t.Errorf("retained source AS for %q", word)
		}
	}
	for _, word := range []string{"a", "samples", "anything", "format_id"} {
		if ast.ClickHouseAliasNeedsAS(word) {
			t.Errorf("unexpected AS for %q", word)
		}
	}
}
