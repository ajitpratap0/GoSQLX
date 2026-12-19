// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// renderTSQLBlock renders a typed T-SQL BEGIN ... END block or BEGIN TRY ...
// END TRY BEGIN CATCH ... END CATCH pair. Readable output (clause newlines)
// puts every body statement on its own line, indented one level deeper than
// the BEGIN, nested blocks included:
//
//	BEGIN
//	  UPDATE t SET a = 1;
//	  BEGIN
//	    SELECT 2;
//	  END;
//	END
//
// The tokens are exactly those of the block's SQL(), which compact output
// keeps on one line; only the whitespace between them differs. A layout that
// would write other tokens is not used (see layoutOrCompact).
func renderTSQLBlock(s ast.Statement, opts ast.FormatOptions) string {
	if !opts.NewlinePerClause {
		return stmtSQL(s)
	}
	// One rendering gives both the compact form, which is SQL() itself,
	// and the lines of the layout, which are pieces of it.
	compact, lines, ok := ast.TSQLBlockLayout(s)
	if !ok {
		return compact
	}
	unit := byte(' ')
	if opts.IndentStyle == ast.IndentTabs {
		unit = '\t'
	}
	width := opts.IndentWidth
	if width <= 0 {
		width = 2
	}
	var sb strings.Builder
	sb.Grow(len(compact) + 16*len(lines))
	for i, line := range lines {
		if i > 0 {
			sb.WriteByte('\n')
			for range width * line.Depth {
				sb.WriteByte(unit)
			}
		}
		sb.WriteString(line.Text)
		sb.WriteString(line.Term)
	}
	return layoutOrCompact(sb.String(), compact)
}

// layoutOrCompact returns layout when its text is compact's apart from the
// whitespace between tokens, and compact otherwise. The layout writes each
// body statement's terminator itself; it must never write a ';' SQL() does
// not, or drop one: in SQL Server "ROLLBACK TRANSACTION THROW" without ';'
// rolls back the transaction named THROW, and with it re-raises the error.
func layoutOrCompact(layout, compact string) string {
	if fieldsEqual(layout, compact) {
		return layout
	}
	return compact
}

// fieldsEqual reports whether a and b have the same fields, the runs of
// non-space characters strings.Fields splits them into: it is
// slices.Equal(strings.Fields(a), strings.Fields(b)) without allocating.
func fieldsEqual(a, b string) bool {
	i, j := 0, 0
	for {
		as, ae := nextField(a, i)
		bs, be := nextField(b, j)
		if as == ae || bs == be {
			return as == ae && bs == be // both out of fields
		}
		if a[as:ae] != b[bs:be] {
			return false
		}
		i, j = ae, be
	}
}

// nextField returns the bounds of the first field of s at or after i, with
// strings.Fields' definition of space: the ASCII white space characters and,
// beyond ASCII, unicode.IsSpace on the decoded rune (an invalid byte is a
// one-byte non-space rune). start == end when there is no field left.
func nextField(s string, i int) (start, end int) {
	for i < len(s) {
		w, space := spaceAt(s, i)
		if !space {
			break
		}
		i += w
	}
	start = i
	for i < len(s) {
		w, space := spaceAt(s, i)
		if space {
			break
		}
		i += w
	}
	return start, i
}

// spaceAt returns the width of the character at s[i] and whether it is a
// space for strings.Fields.
func spaceAt(s string, i int) (width int, space bool) {
	if c := s[i]; c < utf8.RuneSelf {
		return 1, asciiSpace[c]
	}
	r, w := utf8.DecodeRuneInString(s[i:])
	return w, unicode.IsSpace(r)
}

// asciiSpace marks the ASCII characters strings.Fields splits on.
var asciiSpace = [utf8.RuneSelf]bool{'\t': true, '\n': true, '\v': true, '\f': true, '\r': true, ' ': true}
