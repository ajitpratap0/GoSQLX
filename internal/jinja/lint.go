// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package jinja

import (
	"slices"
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
		return err == nil && t.sameExpressions(fixed)
	}))
}

// sameExpressions reports whether the expression next to each construct is
// unchanged in fixed. A construct can stand for an operator: with "AND b" for
// x, "a = 1 OR a = 2 {{ x }}" is not "a IN (1, 2) {{ x }}".
func (t *Template) sameExpressions(fixed string) bool {
	after, err := t.locate(fixed)
	if err != nil {
		return false
	}
	from := slices.Collect(sqlTokens(t.sql, !t.plain, false))
	to := slices.Collect(sqlTokens(fixed, !t.plain, false))
	same := func(a, b token) bool { return sameToken(a.text, b.text) }
	for i, p := range t.parts {
		if p.role == text || strings.HasPrefix(t.src[p.start:], "{#") {
			continue
		}
		leftA, rightA := expressions(from, t.masks[i].span)
		leftB, rightB := expressions(to, after[i])
		if p.role == name {
			// As a value, it does not stand for an operator. As an alias it can.
			if len(leftA) == 0 || !operand(leftA[0].text) {
				continue
			}
			rightA, rightB = nil, nil
		}
		if !slices.EqualFunc(leftA, leftB, same) || !slices.EqualFunc(rightA, rightB, same) {
			return false
		}
	}
	return true
}

// expressions returns the tokens of the expression that ends before s and of
// the one that starts after it, up to a comma, a clause or a parenthesis
// around them. What is in parentheses of its own is left out: a construct
// outside them cannot change how it is read.
func expressions(tokens []token, s span) (left, right []token) {
	depth := 0
	for i := sort.Search(len(tokens), func(i int) bool { return tokens[i].end > s.start }) - 1; i >= 0; i-- {
		if ends(tokens[i].text, ")", "(", &depth) {
			break
		}
		if depth == 0 {
			left = append(left, tokens[i])
		}
	}
	depth = 0
	for i := sort.Search(len(tokens), func(i int) bool { return tokens[i].start >= s.end }); i < len(tokens); i++ {
		if ends(tokens[i].text, "(", ")", &depth) {
			break
		}
		if depth == 0 {
			right = append(right, tokens[i])
		}
	}
	return left, right
}

// operand reports whether a token can end a value, so that a construct right
// after it is not a value of its own.
func operand(text string) bool {
	switch strings.ToUpper(text) {
	case "AND", "OR", "NOT", "IN", "LIKE", "ILIKE", "RLIKE", "REGEXP", "IS", "BETWEEN", "ESCAPE",
		"CASE", "WHEN", "THEN", "ELSE", "DISTINCT", "ALL", "ANY", "SOME", "BY", "INTERVAL", "DIV", "MOD", "XOR":
		return false
	}
	return text == ")" || text == "]" || quotable(text[0])
}

// ends reports whether an expression stops at a token. opening and closing are
// the parentheses in reading direction.
func ends(text, opening, closing string, depth *int) bool {
	switch text {
	case opening:
		*depth++
		return false
	case closing:
		*depth--
		return *depth < 0
	}
	if *depth > 0 {
		return false
	}
	if text == "," {
		return true
	}
	if len(text) > len("INTERSECT") {
		return false
	}
	switch strings.ToUpper(text) {
	case "SELECT", "FROM", "WHERE", "GROUP", "ORDER", "HAVING", "QUALIFY", "WINDOW", "LIMIT",
		"UNION", "INTERSECT", "EXCEPT", "JOIN", "ON", "SET", "VALUES", "WITH", "RETURNING":
		return true
	}
	return false
}
