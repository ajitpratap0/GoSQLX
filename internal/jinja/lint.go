// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package jinja

import (
	"sort"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/linter"
)

// lint runs both the rules and the parser on the same masked input. Keep
// findings in masked coordinates until all fixes (if any) have run.
func lint(l *linter.Linter, src, path string) (*Template, linter.FileResult) {
	t, err := Parse(src)
	if err != nil {
		return nil, linter.FileResult{Filename: path, ParseError: err}
	}
	var result linter.FileResult
	// The result carries its syntax error.
	_ = t.Resolve(func(s string) error {
		result = l.LintString(s, path)
		return result.SyntaxError()
	})
	if len(t.parts) == 0 {
		return t, result
	}
	lines := []int{0}
	for i := range t.sql {
		if t.sql[i] == '\n' {
			lines = append(lines, i+1)
		}
	}
	filtered := result.Violations[:0]
	for _, v := range result.Violations {
		loc := v.Location
		if loc.Line > 0 && loc.Line <= len(lines) {
			pos := lines[loc.Line-1] + loc.Column - 1
			i := sort.Search(len(t.masks), func(i int) bool { return t.masks[i].end > pos })
			if i < len(t.masks) && t.masks[i].start <= pos && t.parts[i].role != name {
				continue
			}
		}
		filtered = append(filtered, v)
	}
	result.Violations = filtered
	return t, result
}

func Lint(l *linter.Linter, src, path string) linter.FileResult {
	t, result := lint(l, src, path)
	if t == nil || len(t.parts) == 0 {
		return result
	}
	lines := strings.Split(src, "\n")
	for i := range result.Violations {
		v := &result.Violations[i]
		v.Message = t.RestoreValues(v.Message)
		v.Suggestion = t.RestoreValues(v.Suggestion)
		if n := v.Location.Line; n > 0 && n <= len(lines) {
			v.Line = lines[n-1]
		}
	}
	return result
}

// Fix returns src with the SQL that fix returns for it. accept tells fix whether
// the constructs still have their place in a text. Fix parses the current file
// first, since it may have changed since the report.
func Fix(l *linter.Linter, src string, fix func(sql string, accept func(string) bool) string) (string, error) {
	t, result := lint(l, src, "<input>")
	if result.Error != nil {
		return "", result.Error
	}
	if err := result.SyntaxError(); err != nil {
		return "", err
	}
	return t.Restore(fix(t.sql, func(fixed string) bool {
		_, err := t.Restore(fixed)
		return err == nil
	}))
}
