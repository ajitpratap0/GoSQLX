// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package linter

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// ignoreDirective starts a comment that silences findings:
//
//	SELECT * FROM t -- gosqlx:ignore L016
//	-- gosqlx:ignore-file L005, L007
const ignoreDirective = "gosqlx:ignore"

// ignoreRange silences rules on the lines first to last. No rules means all.
type ignoreRange struct {
	first, last int
	rules       []string
}

func (r *ignoreRange) covers(rule string, line int) bool {
	return r.first <= line && line <= r.last &&
		(len(r.rules) == 0 || slices.ContainsFunc(r.rules, func(id string) bool { return strings.EqualFold(id, rule) }))
}

// ignores holds the ignore comments of one text.
type ignores []ignoreRange

// covers reports whether a comment silences rule on the 1-based line.
func (ig ignores) covers(rule string, line int) bool {
	for i := range ig {
		if ig[i].covers(rule, line) {
			return true
		}
	}
	return false
}

// findIgnores reads the ignore comments among comments, the comments of sql in
// source order.
//
// A comment after SQL covers the lines it is on. A comment with nothing else
// on its lines covers the next line of SQL, skipping blank lines and other
// such comments, so several can be stacked. An ignore-file comment covers every
// line, wherever it is.
func findIgnores(sql string, lines []string, comments []models.Comment) ignores {
	if !strings.Contains(sql, ignoreDirective) {
		return nil // the usual case costs one search and no allocation
	}
	var found ignores
	for i := range comments {
		c := &comments[i]
		rules, file, ok := parseIgnore(c)
		if !ok {
			continue
		}
		r := ignoreRange{first: c.Start.Line, last: lastLine(c), rules: rules}
		switch {
		case file:
			r.first, r.last = 1, len(lines)
		case ownLines(c, lines):
			r.last = nextSQLLine(lines, comments[i:])
		}
		found = append(found, r)
	}
	return found
}

// parseIgnore reads an ignore comment. rules is empty when the comment names
// none, which silences them all. Text after "--" is the reason and is skipped.
func parseIgnore(c *models.Comment) (rules []string, file, ok bool) {
	text := c.Text
	if c.Style == models.BlockComment {
		text = strings.TrimSuffix(strings.TrimPrefix(text, "/*"), "*/")
	} else {
		text = strings.TrimLeft(text, "-#")
	}
	text, ok = strings.CutPrefix(strings.TrimSpace(text), ignoreDirective)
	if !ok {
		return nil, false, false
	}
	text, file = strings.CutPrefix(text, "-file")
	if text != "" && !strings.ContainsAny(text[:1], " \t\r\n") {
		return nil, false, false // another word, such as gosqlx:ignored
	}
	text, _, _ = strings.Cut(text, "--")
	// Any word counts as a rule ID, so a comment whose text is not a list of
	// rules silences nothing instead of everything.
	return strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) }), file, true
}

// lastLine returns the line of the comment's last character. A line comment's
// End is past its newline.
func lastLine(c *models.Comment) int {
	if c.Style == models.LineComment {
		return c.Start.Line
	}
	return c.End.Line
}

// ownLines reports whether nothing but the comment is on its lines.
func ownLines(c *models.Comment, lines []string) bool {
	if c.Inline {
		return false
	}
	if c.Style == models.LineComment {
		return true
	}
	if c.End.Line < 1 || c.End.Line > len(lines) {
		return false
	}
	end := lines[c.End.Line-1]
	return strings.TrimSpace(end[min(max(c.End.Column-1, 0), len(end)):]) == ""
}

// nextSQLLine returns the first line after comments[0] that is neither blank
// nor taken up by one of the comments that follow it, or the last line.
func nextSQLLine(lines []string, comments []models.Comment) int {
	line := lastLine(&comments[0]) + 1
	rest := comments[1:]
	for line <= len(lines) {
		if len(rest) > 0 && rest[0].Start.Line == line && ownLines(&rest[0], lines) {
			line, rest = lastLine(&rest[0])+1, rest[1:]
			continue
		}
		if strings.TrimSpace(lines[line-1]) != "" {
			return line
		}
		line++
	}
	return len(lines)
}
