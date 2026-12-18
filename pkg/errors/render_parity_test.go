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
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strconv"
	"strings"
	"testing"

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

// ---- comparison helpers ----------------------------------------------------

// sameError reports every field difference between got and want. Context
// pointers are compared by value; a nil Context must stay nil.
func sameError(t *testing.T, label string, got, want *Error) {
	t.Helper()
	if got.Code != want.Code {
		t.Errorf("%s: Code %q, want %q", label, got.Code, want.Code)
	}
	if got.Message != want.Message {
		t.Errorf("%s: Message %q, want %q", label, got.Message, want.Message)
	}
	if got.Location != want.Location {
		t.Errorf("%s: Location %+v, want %+v", label, got.Location, want.Location)
	}
	if (got.Context == nil) != (want.Context == nil) {
		t.Errorf("%s: Context nil=%v, want nil=%v", label, got.Context == nil, want.Context == nil)
	} else if got.Context != nil && *got.Context != *want.Context {
		t.Errorf("%s: Context %+v, want %+v", label, *got.Context, *want.Context)
	}
	if got.Hint != want.Hint {
		t.Errorf("%s: Hint %q, want %q", label, got.Hint, want.Hint)
	}
	if got.HelpURL != want.HelpURL {
		t.Errorf("%s: HelpURL %q, want %q", label, got.HelpURL, want.HelpURL)
	}
	if !reflect.DeepEqual(got.Cause, want.Cause) {
		t.Errorf("%s: Cause %v, want %v", label, got.Cause, want.Cause)
	}
	if g, w := got.Error(), oracleErrorText(want); g != w {
		t.Errorf("%s: Error() text differs:\n got: %q\nwant: %q", label, g, w)
	}
}

// ---- corpora ---------------------------------------------------------------

var paritySQLs = []string{
	"",
	"SELECT",
	"SELECT a, , b FROM users WHERE id = 1 ORDER BY a",
	"SELECT a, b FROM users WHERE id = 1 AND",
	"SELECT a\nFROM users\nWHERE id = 1 AND",
	"SELECT a\nFROM users WHERE name = 'unterminated\nORDER BY a\nLIMIT 1",
	"SELECT\ta,\tb\nFROM\tt\nWHERE\tx = $$",
	"line1\n\n\nline4\r\nline5",
	"SELECT 'héllo wörld', 日本語 FROM テーブル WHERE x = §",
	"SELECT " + strings.Repeat("column_name, ", 40) + "last FROM t WHERE bad(",
	strings.Repeat("x", 500),
	strings.Repeat("a\n", 12) + "SELECT FROM",
	"/* open comment\nSELECT 1",
	"SELECT `unterminated FROM t",
	"SELECT 1e FROM t WHERE x = 0x",
}

func parityLocations(sql string) []models.Location {
	locs := []models.Location{
		{Line: 0, Column: 0}, {Line: 1, Column: 0}, {Line: 1, Column: 1}, {Line: 1, Column: 3},
		{Line: 1, Column: 15}, {Line: 1, Column: 130}, {Line: 1, Column: 4000},
		{Line: 2, Column: 1}, {Line: 2, Column: 8}, {Line: 3, Column: 5}, {Line: 4, Column: 2},
		{Line: 12, Column: 3}, {Line: 13, Column: 8}, {Line: 14, Column: 1}, {Line: 99, Column: 1},
		{Line: -1, Column: -1},
	}
	if n := len(sql); n > 0 {
		locs = append(locs, models.Location{Line: 1, Column: n}, models.Location{Line: 1, Column: n + 1}, models.Location{Line: 1, Column: n / 2})
	}
	return locs
}

var parityStrings = []string{"", "FROM", "FORM", "SELEC", "WHERE", "x", "'", "it's", "日本", "a very long token value that goes on and on", "COMMA", "(", "%s", "%d"}

// TestBuilderParity checks that every public builder returns the same fields,
// Context nil-ness included, and the same Error() text as the pre-rewrite
// builders, over the cross product of SQL texts, locations and token strings.
func TestBuilderParity(t *testing.T) {
	cause := errors.New("underlying cause")
	cases := 0
	for _, sql := range paritySQLs {
		for _, loc := range parityLocations(sql) {
			for _, s := range parityStrings {
				cases++
				l := fmt.Sprintf("sql=%q loc=%+v s=%q", sql, loc, s)
				sameError(t, "UnexpectedTokenError "+l, UnexpectedTokenError("IDENT", s, loc, sql), oracleUnexpectedToken("IDENT", s, loc, sql))
				sameError(t, "UnexpectedTokenError(type only) "+l, UnexpectedTokenError(s, "", loc, sql), oracleUnexpectedToken(s, "", loc, sql))
				sameError(t, "ExpectedTokenError "+l, ExpectedTokenError("FROM", s, loc, sql), oracleExpectedToken("FROM", s, loc, sql))
				sameError(t, "ExpectedTokenError(expected) "+l, ExpectedTokenError(s, "x", loc, sql), oracleExpectedToken(s, "x", loc, sql))
				sameError(t, "InvalidSyntaxError "+l, InvalidSyntaxError(s, loc, sql), oracleInvalidSyntax(s, loc, sql))
				sameError(t, "UnsupportedFeatureError "+l, UnsupportedFeatureError(s, loc, sql), oracleUnsupportedFeature(s, loc, sql))
				sameError(t, "MissingClauseError "+l, MissingClauseError(s, loc, sql), oracleMissingClause(s, loc, sql))
				sameError(t, "WrapError "+l, WrapError(ErrCodeInvalidSyntax, s, loc, sql, cause), oracleWrap(ErrCodeInvalidSyntax, s, loc, sql, cause))
				sameError(t, "WrapError(nil cause) "+l, WrapError(ErrCodeExpectedToken, s, loc, sql, nil), oracleWrap(ErrCodeExpectedToken, s, loc, sql, nil))
				sameError(t, "WrapError(custom code) "+l, WrapError("E9999", s, loc, sql, cause), oracleWrap("E9999", s, loc, sql, cause))
				sameError(t, "InvalidCTEError "+l, InvalidCTEError(s, loc, sql), oracleInvalidCTE(s, loc, sql))
				sameError(t, "InvalidSetOperationError "+l, InvalidSetOperationError("UNION", s, loc, sql), oracleInvalidSetOperation("UNION", s, loc, sql))
				sameError(t, "InvalidSetOperationError(op) "+l, InvalidSetOperationError(s, "d", loc, sql), oracleInvalidSetOperation(s, "d", loc, sql))
				sameError(t, "InvalidNumberError "+l, InvalidNumberError(s, loc, sql), oracleInvalidNumber(s, loc, sql))
				sameError(t, "UnsupportedDataTypeError "+l, UnsupportedDataTypeError(s, loc, sql), oracleUnsupportedDataType(s, loc, sql))
				sameError(t, "UnsupportedConstraintError "+l, UnsupportedConstraintError(s, loc, sql), oracleUnsupportedConstraint(s, loc, sql))
				sameError(t, "UnsupportedJoinError "+l, UnsupportedJoinError(s, loc, sql), oracleUnsupportedJoin(s, loc, sql))
				sameError(t, "UndefinedTableError "+l, UndefinedTableError(s, loc, sql), oracleUndefinedTable(s, loc, sql))
				sameError(t, "UndefinedColumnError "+l, UndefinedColumnError(s, "", loc, sql), oracleUndefinedColumn(s, "", loc, sql))
				sameError(t, "UndefinedColumnError(table) "+l, UndefinedColumnError("c", s, loc, sql), oracleUndefinedColumn("c", s, loc, sql))
				sameError(t, "TypeMismatchError "+l, TypeMismatchError(s, "INT", "", loc, sql), oracleTypeMismatch(s, "INT", "", loc, sql))
				sameError(t, "TypeMismatchError(ctx) "+l, TypeMismatchError("TEXT", "INT", s, loc, sql), oracleTypeMismatch("TEXT", "INT", s, loc, sql))
				sameError(t, "AmbiguousColumnError "+l, AmbiguousColumnError(s, nil, loc, sql), oracleAmbiguousColumn(s, nil, loc, sql))
				sameError(t, "AmbiguousColumnError(tables) "+l, AmbiguousColumnError(s, []string{"a", "b"}, loc, sql), oracleAmbiguousColumn(s, []string{"a", "b"}, loc, sql))
				sameError(t, "TokenLimitReachedError "+l, TokenLimitReachedError(len(s), 7, loc, sql), oracleTokenLimit(len(s), 7, loc, sql))
				sameError(t, "RecursionDepthLimitError "+l, RecursionDepthLimitError(len(s), 100, loc, sql), oracleRecursionDepth(len(s), 100, loc, sql))
				for _, r := range []rune{'x', '\'', '日', '\n', 0xFFFD, rune(0xD800), rune(-1), rune(0x110000)} {
					sameError(t, fmt.Sprintf("UnexpectedCharError %U %s", r, l), UnexpectedCharError(r, loc, sql), oracleUnexpectedChar(r, loc, sql))
				}
			}
			l := fmt.Sprintf("sql=%q loc=%+v", sql, loc)
			sameError(t, "UnterminatedStringError "+l, UnterminatedStringError(loc, sql), oracleUnterminatedString(loc, sql))
			sameError(t, "UnterminatedBacktickError "+l, UnterminatedBacktickError(loc, sql), oracleUnterminatedBacktick(loc, sql))
			sameError(t, "UnterminatedBlockCommentError "+l, UnterminatedBlockCommentError(loc, sql), oracleUnterminatedBlockComment(loc, sql))
			sameError(t, "IncompleteStatementError "+l, IncompleteStatementError(loc, sql), oracleIncompleteStatement(loc, sql))
		}
	}
	if cases < 200 {
		t.Fatalf("corpus too small: %d cases", cases)
	}
}

// TestNewErrorHelpURL pins the help link format NewError and the builders use.
func TestNewErrorHelpURL(t *testing.T) {
	for _, code := range []ErrorCode{ErrCodeUnexpectedToken, ErrCodeExpectedToken, "E9999", ""} {
		want := fmt.Sprintf("https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#%s", code)
		if got := NewError(code, "m", models.Location{}).HelpURL; got != want {
			t.Errorf("NewError(%q).HelpURL = %q, want %q", code, got, want)
		}
		if got := helpURL(code); got != want {
			t.Errorf("helpURL(%q) = %q, want %q", code, got, want)
		}
	}
}

// TestHelpURLTableCoversAllCodes parses errors.go and checks that every
// ErrCode constant has a precomputed help link, so no known code falls back to
// the allocating path.
func TestHelpURLTableCoversAllCodes(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range vs.Names {
			if !strings.HasPrefix(name.Name, "ErrCode") || i >= len(vs.Values) {
				continue
			}
			lit, ok := vs.Values[i].(*ast.BasicLit)
			if !ok {
				continue
			}
			code, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				t.Fatalf("%s: %v", name.Name, uerr)
			}
			found++
			if _, ok := helpURLs[ErrorCode(code)]; !ok {
				t.Errorf("%s (%s) missing from helpURLs", name.Name, code)
			}
		}
		return true
	})
	if found < 20 {
		t.Fatalf("only %d ErrCode constants found; parser out of date?", found)
	}
	for code, u := range helpURLs {
		if want := "https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#" + string(code); u != want {
			t.Errorf("helpURLs[%q] = %q, want %q", code, u, want)
		}
	}
}

// TestNewContextErrorMatchesChain pins newContextError to the public
// NewError/WithContext/WithHint/WithCause chain it replaces, including a
// non-nil Context for an empty SQL string and unset Hint/Cause when empty.
func TestNewContextErrorMatchesChain(t *testing.T) {
	cause := errors.New("c")
	for _, sql := range paritySQLs {
		for _, loc := range parityLocations(sql) {
			for _, hint := range []string{"", "a hint"} {
				for _, c := range []error{nil, cause} {
					want := NewError(ErrCodeInvalidSyntax, "msg", loc).WithContext(sql, 3)
					if hint != "" {
						want = want.WithHint(hint)
					}
					if c != nil {
						want = want.WithCause(c)
					}
					got := newContextError(ErrCodeInvalidSyntax, "msg", loc, sql, 3, hint, c)
					if got.Context == nil {
						t.Fatalf("Context is nil for sql %q", sql)
					}
					sameError(t, fmt.Sprintf("sql=%q loc=%+v hint=%q cause=%v", sql, loc, hint, c), got, want)
				}
			}
		}
	}
}

// TestErrorTextParityHandBuilt renders hand-assembled errors (the public struct
// literal and With* paths, a nil Context, an empty Context.SQL, a missing
// HelpURL) through the old and new Error().
func TestErrorTextParityHandBuilt(t *testing.T) {
	var cases []*Error
	for _, sql := range paritySQLs {
		for _, loc := range parityLocations(sql) {
			base := NewError(ErrCodeExpectedToken, "expected X, got Y", loc)
			cases = append(cases,
				base,
				base.WithHint("h"),
				base.WithContext(sql, 0),
				base.WithContext(sql, 1).WithHint("h"),
				base.WithContext(sql, 5000).WithHint("h"),
				base.WithContext(sql, -3),
				&Error{Code: "E1", Message: "m", Location: loc, Context: &ErrorContext{SQL: sql, HighlightLen: 2}},
				&Error{Code: "E1", Message: "", Location: loc, Hint: "only hint"},
				&Error{Location: loc, HelpURL: "u"},
			)
		}
	}
	if len(cases) < 200 {
		t.Fatalf("corpus too small: %d", len(cases))
	}
	for i, e := range cases {
		if got, want := e.Error(), oracleErrorText(e); got != want {
			t.Fatalf("case %d (%+v ctx=%+v): Error() text differs:\n got: %q\nwant: %q", i, e.Location, e.Context, got, want)
		}
	}
}

// TestRenderContextTrimMatchesSuffixTrim checks the trimFinalNewline option
// against trimming the rendered block, and renderContext against the oracle
// with other line windows (formatter.go uses wider ones).
func TestRenderContextTrimMatchesSuffixTrim(t *testing.T) {
	for _, sql := range paritySQLs {
		for _, loc := range parityLocations(sql) {
			for _, win := range [][2]int{{0, 0}, {1, 1}, {2, 3}, {5, 0}, {0, 5}, {-1, -1}} {
				var got, want strings.Builder
				ga, gok := renderContext(&got, sql, loc, 2, win[0], win[1])
				wa, wok := oracleRenderContext(&want, sql, loc, 2, win[0], win[1])
				if ga != wa || gok != wok || got.String() != want.String() {
					t.Fatalf("renderContext(%q, %+v, %v) = (%d,%v,%q), want (%d,%v,%q)", sql, loc, win, ga, gok, got.String(), wa, wok, want.String())
				}
				var trimmed strings.Builder
				ta, tok := renderContextOpt(&trimmed, sql, loc, 2, win[0], win[1], true)
				wantTrim := want.String()
				if wa > 0 {
					wantTrim = strings.TrimSuffix(wantTrim, "\n")
				}
				if ta != wa || tok != wok || trimmed.String() != wantTrim {
					t.Fatalf("renderContextOpt trim (%q, %+v, %v) = (%d,%v,%q), want (%d,%v,%q)", sql, loc, win, ta, tok, trimmed.String(), wa, wok, wantTrim)
				}
			}
		}
	}
}

func TestRepeatRunsCoverBound(t *testing.T) {
	if len(spaces) == 0 || len(carets) == 0 {
		t.Fatal("empty run constants")
	}
	if strings.Trim(spaces, " ") != "" || strings.Trim(carets, "^") != "" {
		t.Fatal("run constants must be a single repeated byte")
	}
}

// TestErrorAllocations pins the allocation counts the rewrite achieves.
func TestErrorAllocations(t *testing.T) {
	loc := models.Location{Line: 2, Column: 4}
	const sql = "SELECT a\nFROM , b\nWHERE x"
	if n := testing.AllocsPerRun(100, func() { _ = InvalidSyntaxError("bad thing", loc, sql) }); n > 2 {
		t.Errorf("InvalidSyntaxError allocs = %v, want <= 2 (error + message)", n)
	}
	if n := testing.AllocsPerRun(100, func() { _ = UnterminatedStringError(loc, sql) }); n > 1 {
		t.Errorf("UnterminatedStringError allocs = %v, want 1 (the co-allocated error)", n)
	}
	e := InvalidSyntaxError("bad thing", loc, sql)
	if n := testing.AllocsPerRun(100, func() { _ = e.Error() }); n > 1 {
		t.Errorf("Error() allocs = %v, want 1 (the result string)", n)
	}
}
