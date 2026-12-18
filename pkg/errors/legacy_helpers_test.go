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

package errors

import "strings"

// String-returning forms of the context-rendering helpers. Production code now
// writes straight into a strings.Builder (see writeCaretPad, appendLines and
// renderContextOpt), so these exist for the tests that assert on whole strings.

// lineRange returns the '\n'-separated lines first..last (1-based, inclusive) of
// sql, or nil when first is past the last line.
func lineRange(sql string, first, last int) []string {
	capHint := last - first + 1
	if capHint > 8 || capHint < 1 { // callers may pass a huge last; do not trust it for sizing
		capHint = 8
	}
	return appendLines(make([]string, 0, capHint), sql, first, last)
}

// caretPad returns the whitespace between the gutter and the caret line (see
// writeCaretPad for the rules).
func caretPad(line string, col, off int, display string, start, prefixLen int, verbatim bool) string {
	var sb strings.Builder
	writeCaretPad(&sb, line, col, off, len(display), start, prefixLen, verbatim)
	return sb.String()
}

// mirrorWhitespace returns a string as long as s with each tab kept and every
// other byte replaced by a space.
func mirrorWhitespace(s string) string {
	if strings.IndexByte(s, '\t') < 0 {
		return strings.Repeat(" ", len(s))
	}
	b := []byte(s)
	for i, c := range b {
		if c != '\t' {
			b[i] = ' '
		}
	}
	return string(b)
}

// formatContext formats the SQL context with position indicator: up to three
// lines, with the trailing line not newline-terminated when lines after the
// error line are shown. It is the string form of what Error() renders.
func (e *Error) formatContext() string {
	if e.Context == nil || e.Context.SQL == "" {
		return ""
	}

	var sb strings.Builder
	after, ok := renderContext(&sb, e.Context.SQL, e.Location, e.Context.HighlightLen, 1, 1)
	if !ok {
		return ""
	}
	s := sb.String()
	if after > 0 {
		s = strings.TrimSuffix(s, "\n")
	}
	return s
}
