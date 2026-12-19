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

// Parity guards for the allocation-light error builders and Error() rendering.
//
// The code below is a frozen copy of the builders, (*Error).Error and the
// context renderer as they were before the single-allocation rewrite. It is the
// oracle: every builder must return the same fields, and Error() the same text,
// as these copies for every input in the corpora below.

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// ---- frozen pre-rewrite rendering ------------------------------------------

func oracleCaretPad(line string, col, off int, display string, start, prefixLen int, verbatim bool) string {
	if col < 0 {
		col = 0
	}
	if verbatim {
		if col > contextMaxLine {
			col = contextMaxLine
		}
		n := col
		if n > len(line) {
			n = len(line)
		}
		return mirrorWhitespace(line[:n]) + strings.Repeat(" ", col-n)
	}
	if off < start {
		off = start
	}
	if off > len(line) {
		off = len(line)
	}
	pad := strings.Repeat(" ", prefixLen) + mirrorWhitespace(line[start:off])
	if len(pad) > len(display) {
		pad = pad[:len(display)]
	}
	return pad
}

func oracleRenderContext(sb *strings.Builder, sql string, loc models.Location, highlightLen, linesBefore, linesAfter int) (afterPrinted int, ok bool) {
	if sql == "" || loc.Line <= 0 || loc.Line > len(sql)+1 {
		return 0, false
	}
	if linesBefore < 0 {
		linesBefore = 0
	}
	if linesAfter < 0 {
		linesAfter = 0
	}
	if linesAfter > len(sql)+1 {
		linesAfter = len(sql) + 1
	}

	first := max(loc.Line-linesBefore, 1)
	lines := lineRange(sql, first, loc.Line+linesAfter)
	errIdx := loc.Line - first
	if errIdx >= len(lines) {
		return 0, false
	}

	endLine := first + len(lines) - 1
	width := max(len(strconv.Itoa(endLine)), 2)
	off := loc.Column - 1

	sb.WriteString("\n")
	for i, line := range lines {
		num := first + i
		b := columnToByte(line, off)
		display, start, prefixLen := clipLine(line, b)
		fmt.Fprintf(sb, "  %*d | %s\n", width, num, display)

		if i == errIdx && loc.Column > 0 {
			gutter := len("  ") + width + len(" | ")
			pad := oracleCaretPad(line, off, b, display, start, prefixLen, len(line) <= contextMaxLine)
			sb.WriteString(strings.Repeat(" ", gutter))
			sb.WriteString(pad)
			sb.WriteString(strings.Repeat("^", clampHighlight(highlightLen)))
			sb.WriteString("\n")
		}
	}
	return len(lines) - errIdx - 1, true
}

func oracleFormatContext(e *Error) string {
	if e.Context == nil || e.Context.SQL == "" {
		return ""
	}
	var sb strings.Builder
	after, ok := oracleRenderContext(&sb, e.Context.SQL, e.Location, e.Context.HighlightLen, 1, 1)
	if !ok {
		return ""
	}
	s := sb.String()
	if after > 0 {
		s = strings.TrimSuffix(s, "\n")
	}
	return s
}

// oracleErrorText is the pre-rewrite (*Error).Error.
func oracleErrorText(e *Error) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Error %s at line %d, column %d: %s",
		e.Code, e.Location.Line, e.Location.Column, e.Message))
	if e.Context != nil {
		sb.WriteString("\n")
		sb.WriteString(oracleFormatContext(e))
	}
	if e.Hint != "" {
		sb.WriteString("\n\nHint: ")
		sb.WriteString(e.Hint)
	}
	if e.HelpURL != "" {
		sb.WriteString("\nHelp: ")
		sb.WriteString(e.HelpURL)
	}
	return sb.String()
}

// OracleErrorText exposes the frozen renderer to the external parity test.
var OracleErrorText = oracleErrorText

// ---- frozen pre-rewrite builders -------------------------------------------

func oracleNewError(code ErrorCode, message string, location models.Location) *Error {
	return &Error{
		Code:     code,
		Message:  message,
		Location: location,
		HelpURL:  fmt.Sprintf("https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#%s", code),
	}
}

func oracleCtx(e *Error, sql string, highlightLen int) *Error {
	cp := *e
	cp.Context = &ErrorContext{SQL: sql, StartLine: e.Location.Line, EndLine: e.Location.Line, HighlightCol: e.Location.Column, HighlightLen: highlightLen}
	return &cp
}

func oracleHint(e *Error, hint string) *Error {
	cp := *e
	cp.Hint = hint
	return &cp
}

func oracleCause(e *Error, cause error) *Error {
	cp := *e
	cp.Cause = cause
	return &cp
}

func oracleUnexpectedChar(char rune, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnexpectedChar, fmt.Sprintf("unexpected character '%c'", char), location), sql, 1),
		fmt.Sprintf("Remove or escape the character '%c'", char))
}

func oracleUnterminatedString(location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnterminatedString, "unterminated string literal", location), sql, 1),
		GenerateHint(ErrCodeUnterminatedString, "", ""))
}

func oracleUnterminatedBacktick(location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnterminatedString, "unterminated backtick-quoted identifier (missing closing `)", location), sql, 1),
		"Close the identifier with a matching backtick (`)")
}

func oracleUnterminatedBlockComment(location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnterminatedBlockComment, "unterminated block comment (missing */)", location), sql, 2),
		"Close the comment with */ or check for unmatched /*")
}

func oracleInvalidNumber(value string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeInvalidNumber, fmt.Sprintf("invalid numeric literal: '%s'", value), location), sql, len(value)),
		"Check the numeric format (e.g., 123, 123.45, 1.23e10)")
}

func oracleUnexpectedToken(tokenType, tokenValue string, location models.Location, sql string) *Error {
	message := fmt.Sprintf("unexpected token: %s", tokenType)
	if tokenValue != "" {
		message = fmt.Sprintf("unexpected token: %s ('%s')", tokenType, tokenValue)
	}
	err := oracleCtx(oracleNewError(ErrCodeUnexpectedToken, message, location), sql, len(tokenValue))
	if hint := GenerateHint(ErrCodeUnexpectedToken, "", tokenValue); hint != "" {
		err = oracleHint(err, hint)
	}
	return err
}

func oracleExpectedToken(expected, got string, location models.Location, sql string) *Error {
	message := fmt.Sprintf("expected %s, got %s", expected, got)
	err := oracleCtx(oracleNewError(ErrCodeExpectedToken, message, location), sql, len(got))
	if hint := GenerateHint(ErrCodeExpectedToken, expected, got); hint != "" {
		err = oracleHint(err, hint)
	}
	return err
}

func oracleMissingClause(clause string, location models.Location, sql string) *Error {
	err := oracleCtx(oracleNewError(ErrCodeMissingClause, fmt.Sprintf("missing required %s clause", clause), location), sql, 1)
	if hint := GenerateHint(ErrCodeMissingClause, clause, ""); hint != "" {
		err = oracleHint(err, hint)
	} else if commonHint := GetCommonHint("missing_" + clause); commonHint != "" {
		err = oracleHint(err, commonHint)
	}
	return err
}

func oracleInvalidSyntax(description string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeInvalidSyntax, fmt.Sprintf("invalid syntax: %s", description), location), sql, 1),
		GenerateHint(ErrCodeInvalidSyntax, "", ""))
}

func oracleUnsupportedFeature(feature string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnsupportedFeature, fmt.Sprintf("unsupported feature: %s", feature), location), sql, len(feature)),
		GenerateHint(ErrCodeUnsupportedFeature, "", ""))
}

func oracleIncompleteStatement(location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeIncompleteStatement, "incomplete SQL statement", location), sql, 1),
		"Complete the SQL statement or check for missing clauses")
}

func oracleWrap(code ErrorCode, message string, location models.Location, sql string, cause error) *Error {
	return oracleCause(oracleCtx(oracleNewError(code, message, location), sql, 1), cause)
}

func oracleTokenLimit(count, maxTokens int, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeTokenLimitReached, fmt.Sprintf("token count %d exceeds limit of %d tokens", count, maxTokens), location), sql, 1),
		fmt.Sprintf("Split the input into smaller statements; the limit is fixed at %d tokens per input", maxTokens))
}

func oracleRecursionDepth(depth, maxDepth int, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeRecursionDepthLimit, fmt.Sprintf("recursion depth %d exceeds limit of %d", depth, maxDepth), location), sql, 1),
		fmt.Sprintf("Simplify nested expressions or subqueries (current limit: %d levels)", maxDepth))
}

func oracleUnsupportedDataType(dataType string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnsupportedDataType, fmt.Sprintf("data type '%s' is not yet supported", dataType), location), sql, len(dataType)),
		"Use a supported data type (e.g., INTEGER, VARCHAR, TEXT, TIMESTAMP)")
}

func oracleUnsupportedConstraint(constraint string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnsupportedConstraint, fmt.Sprintf("constraint '%s' is not yet supported", constraint), location), sql, len(constraint)),
		"Supported constraints: PRIMARY KEY, FOREIGN KEY, UNIQUE, NOT NULL, CHECK")
}

func oracleUnsupportedJoin(joinType string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUnsupportedJoin, fmt.Sprintf("JOIN type '%s' is not yet supported", joinType), location), sql, len(joinType)),
		"Supported JOINs: INNER JOIN, LEFT JOIN, RIGHT JOIN, FULL JOIN, CROSS JOIN, NATURAL JOIN")
}

func oracleInvalidCTE(description string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeInvalidCTE, fmt.Sprintf("invalid CTE syntax: %s", description), location), sql, 1),
		"Check WITH clause syntax: WITH cte_name AS (SELECT ...) SELECT * FROM cte_name")
}

func oracleInvalidSetOperation(operation, description string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeInvalidSetOperation, fmt.Sprintf("invalid %s operation: %s", operation, description), location), sql, len(operation)),
		"Ensure both queries have the same number and compatible types of columns")
}

func oracleUndefinedTable(tableName string, location models.Location, sql string) *Error {
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUndefinedTable, fmt.Sprintf("table '%s' does not exist", tableName), location), sql, len(tableName)),
		fmt.Sprintf("Check the table name '%s' for typos or ensure it exists in the schema", tableName))
}

func oracleUndefinedColumn(columnName, tableName string, location models.Location, sql string) *Error {
	message := fmt.Sprintf("column '%s' does not exist", columnName)
	hint := fmt.Sprintf("Check the column name '%s' for typos or ensure it exists in the table", columnName)
	if tableName != "" {
		message = fmt.Sprintf("column '%s' does not exist in table '%s'", columnName, tableName)
		hint = fmt.Sprintf("Check that column '%s' exists in table '%s'", columnName, tableName)
	}
	return oracleHint(oracleCtx(oracleNewError(ErrCodeUndefinedColumn, message, location), sql, len(columnName)), hint)
}

func oracleTypeMismatch(leftType, rightType, context string, location models.Location, sql string) *Error {
	message := fmt.Sprintf("type mismatch: cannot compare %s with %s", leftType, rightType)
	if context != "" {
		message = fmt.Sprintf("type mismatch in %s: cannot compare %s with %s", context, leftType, rightType)
	}
	return oracleHint(oracleCtx(oracleNewError(ErrCodeTypeMismatch, message, location), sql, 1),
		fmt.Sprintf("Ensure compatible types or use explicit CAST to convert %s to %s", leftType, rightType))
}

func oracleAmbiguousColumn(columnName string, tables []string, location models.Location, sql string) *Error {
	tableList := "multiple tables"
	if len(tables) > 0 {
		tableList = fmt.Sprintf("tables: %s", strings.Join(tables, ", "))
	}
	return oracleHint(oracleCtx(oracleNewError(ErrCodeAmbiguousColumn, fmt.Sprintf("column '%s' is ambiguous (appears in %s)", columnName, tableList), location), sql, len(columnName)),
		fmt.Sprintf("Qualify the column with a table name or alias, e.g., 'table_name.%s'", columnName))
}
