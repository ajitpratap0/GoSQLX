// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package linter_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/linter/rules/whitespace"
)

// TestFixAccepted refuses corrections that touch the text "keep": the other
// findings of the same rule and the other rules are still corrected.
func TestFixAccepted(t *testing.T) {
	l := linter.New(whitespace.NewTrailingWhitespaceRule(), keywords.NewKeywordCaseRule(keywords.CaseUpper))
	const sql = "select a  \nfrom keep  \nwhere b = 1  \n"
	out, err := l.FixAccepted(sql, func(s string) bool { return strings.Contains(s, "from keep  \n") })
	if want := "SELECT a\nfrom keep  \nWHERE b = 1\n"; err != nil || out != want {
		t.Errorf("got %q, %v\nwant %q", out, err, want)
	}
	if out, err = l.FixAccepted(sql, func(string) bool { return false }); err != nil || out != sql {
		t.Errorf("everything refused: got %q, %v", out, err)
	}
	if out, err = l.Fix(sql); err != nil || out != "SELECT a\nFROM keep\nWHERE b = 1\n" {
		t.Errorf("Fix: got %q, %v", out, err)
	}
}
