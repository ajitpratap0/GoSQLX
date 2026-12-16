// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"slices"
	"strings"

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
	compact := stmtSQL(s)
	if !opts.NewlinePerClause {
		return compact
	}
	var sb strings.Builder
	writeTSQLBlock(&sb, s, opts, 0)
	return layoutOrCompact(sb.String(), compact)
}

// layoutOrCompact returns layout when its text is compact's apart from the
// whitespace between tokens, and compact otherwise. The layout writes each
// body statement's terminator itself; it must never write a ';' SQL() does
// not, or drop one: in SQL Server "ROLLBACK TRANSACTION THROW" without ';'
// rolls back the transaction named THROW, and with it re-raises the error.
func layoutOrCompact(layout, compact string) string {
	if slices.Equal(strings.Fields(layout), strings.Fields(compact)) {
		return layout
	}
	return compact
}

// writeTSQLBlock writes block s at nesting depth (its BEGIN is already
// indented by the caller).
func writeTSQLBlock(sb *strings.Builder, s ast.Statement, opts ast.FormatOptions, depth int) {
	switch b := s.(type) {
	case *ast.BlockStatement:
		sb.WriteString("BEGIN")
		writeTSQLBlockBody(sb, b.Body, &b.Unterminated, opts, depth+1)
		writeTSQLBlockLine(sb, opts, depth, "END")
	case *ast.TryCatchStatement:
		sb.WriteString("BEGIN TRY")
		writeTSQLBlockBody(sb, b.Try, &b.TryUnterminated, opts, depth+1)
		writeTSQLBlockLine(sb, opts, depth, "END TRY")
		writeTSQLBlockLine(sb, opts, depth, "BEGIN CATCH")
		writeTSQLBlockBody(sb, b.Catch, &b.CatchUnterminated, opts, depth+1)
		writeTSQLBlockLine(sb, opts, depth, "END CATCH")
	}
}

// writeTSQLBlockBody writes the statements of a block body, one per line at
// depth, each followed by the terminator SQL() writes after it. open marks
// the statements the source did not end with ';': SQL() leaves their ';'
// out, and so does the layout.
func writeTSQLBlockBody(sb *strings.Builder, body []ast.Statement, open *ast.StatementMarks, opts ast.FormatOptions, depth int) {
	for i, stmt := range body {
		isOpen := open.Has(i)
		if isTSQLBlock(stmt) {
			writeTSQLBlockLine(sb, opts, depth, "")
			writeTSQLBlock(sb, stmt, opts, depth)
			if !isOpen {
				sb.WriteByte(';')
			}
			continue
		}
		text, term := ast.TSQLNested(stmt)
		if text == "" {
			continue
		}
		writeTSQLBlockLine(sb, opts, depth, text)
		if !isOpen {
			sb.WriteString(term)
		}
	}
}

// writeTSQLBlockLine starts a new line indented to depth and writes text.
func writeTSQLBlockLine(sb *strings.Builder, opts ast.FormatOptions, depth int, text string) {
	sb.WriteByte('\n')
	unit := " "
	if opts.IndentStyle == ast.IndentTabs {
		unit = "\t"
	}
	width := opts.IndentWidth
	if width <= 0 {
		width = 2
	}
	sb.WriteString(strings.Repeat(unit, width*depth))
	sb.WriteString(text)
}

// isTSQLBlock reports whether stmt is a typed T-SQL block that
// renderTSQLBlock lays out.
func isTSQLBlock(stmt ast.Statement) bool {
	switch b := stmt.(type) {
	case *ast.BlockStatement:
		return b != nil
	case *ast.TryCatchStatement:
		return b != nil
	}
	return false
}
