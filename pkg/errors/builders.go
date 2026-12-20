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

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// helpURLPrefix is the documentation anchor base every Error.HelpURL starts with.
const helpURLPrefix = "https://github.com/ajitpratap0/GoSQLX/blob/main/docs/ERROR_CODES.md#"

// helpURLs holds the precomputed help link of every defined error code, so
// building an error for a known code does not allocate the link. Codes outside
// the table (callers may define their own) fall back to concatenation, so an
// entry missing here only costs an allocation, never a wrong link.
var helpURLs = func() map[ErrorCode]string {
	codes := []ErrorCode{
		ErrCodeUnexpectedChar, ErrCodeUnterminatedString, ErrCodeInvalidNumber, ErrCodeInvalidOperator,
		ErrCodeInvalidIdentifier, ErrCodeInputTooLarge, ErrCodeTokenLimitReached, ErrCodeTokenizerPanic,
		ErrCodeUnterminatedBlockComment, ErrCodeUnexpectedToken, ErrCodeExpectedToken, ErrCodeMissingClause,
		ErrCodeInvalidSyntax, ErrCodeIncompleteStatement, ErrCodeInvalidExpression, ErrCodeRecursionDepthLimit,
		ErrCodeUnsupportedDataType, ErrCodeUnsupportedConstraint, ErrCodeUnsupportedJoin, ErrCodeInvalidCTE,
		ErrCodeInvalidSetOperation, ErrCodeUndefinedTable, ErrCodeUndefinedColumn, ErrCodeTypeMismatch,
		ErrCodeAmbiguousColumn, ErrCodeUnsupportedFeature, ErrCodeUnsupportedDialect,
	}
	m := make(map[ErrorCode]string, len(codes))
	for _, c := range codes {
		m[c] = helpURLPrefix + string(c)
	}
	return m
}()

// helpURL returns the documentation link for code: helpURLPrefix followed by
// the code, as fmt.Sprintf("%s%s", helpURLPrefix, code) would build it.
func helpURL(code ErrorCode) string {
	if u, ok := helpURLs[code]; ok {
		return u
	}
	return helpURLPrefix + string(code)
}

// errWithContext co-allocates an Error with its ErrorContext, so building an
// error that carries source context costs one allocation instead of the
// NewError / WithContext / WithHint copy chain (an Error and an ErrorContext
// per step). Error.Context points into the same allocation.
type errWithContext struct {
	err Error
	ctx ErrorContext
}

// newContextError builds exactly what
//
//	NewError(code, message, location).WithContext(sql, highlightLen).WithHint(hint).WithCause(cause)
//
// builds, in a single allocation. An empty hint and a nil cause leave Hint and
// Cause unset, as skipping WithHint/WithCause does. Context is non-nil even when
// sql is empty, as WithContext leaves it.
func newContextError(code ErrorCode, message string, location models.Location, sql string, highlightLen int, hint string, cause error) *Error {
	b := &errWithContext{
		ctx: ErrorContext{
			SQL:          sql,
			StartLine:    location.Line,
			EndLine:      location.Line,
			HighlightCol: location.Column,
			HighlightLen: highlightLen,
		},
	}
	b.err = Error{
		Code:     code,
		Message:  message,
		Location: location,
		Context:  &b.ctx,
		Hint:     hint,
		HelpURL:  helpURL(code),
		Cause:    cause,
	}
	return &b.err
}

// Builder functions for common error scenarios

// UnexpectedCharError creates an E1001 error for an unexpected character encountered
// during tokenization. The hint instructs the caller to remove or escape the character.
//
// Parameters:
//   - char: The invalid character found in the SQL input
//   - location: Line/column where the character appears
//   - sql: Full SQL source used to generate visual context
func UnexpectedCharError(char rune, location models.Location, sql string) *Error {
	c := string(char)
	return newContextError(
		ErrCodeUnexpectedChar,
		"unexpected character '"+c+"'",
		location, sql, 1,
		"Remove or escape the character '"+c+"'", nil,
	)
}

// UnterminatedStringError creates an E1002 error for an unterminated string literal.
// A string literal is considered unterminated when the tokenizer reaches end-of-input
// before finding the matching closing quote character.
//
// Parameters:
//   - location: Line/column where the opening quote was found
//   - sql: Full SQL source used to generate visual context
func UnterminatedStringError(location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUnterminatedString,
		"unterminated string literal",
		location, sql, 1,
		GenerateHint(ErrCodeUnterminatedString, "", ""), nil,
	)
}

// UnterminatedBacktickError creates an E1002 error for a backtick-quoted
// identifier that is never closed. It names the backtick so the message does
// not describe the identifier as a string literal.
//
// Parameters:
//   - location: Line/column of the opening backtick
//   - sql: Full SQL source used to generate visual context
func UnterminatedBacktickError(location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUnterminatedString,
		"unterminated backtick-quoted identifier (missing closing `)",
		location, sql, 1,
		"Close the identifier with a matching backtick (`)", nil,
	)
}

// UnterminatedBlockCommentError creates an E1009 error for a block comment that
// was opened with /* but never closed with */. The hint guides the caller to add
// the missing closing delimiter.
//
// Parameters:
//   - location: Line/column where the /* opening was found
//   - sql: Full SQL source used to generate visual context
func UnterminatedBlockCommentError(location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUnterminatedBlockComment,
		"unterminated block comment (missing */)",
		location, sql, 2,
		"Close the comment with */ or check for unmatched /*", nil,
	)
}

// InvalidNumberError creates an E1003 error for a malformed numeric literal, such as
// a number with multiple decimal points (1.2.3) or an invalid exponent format.
//
// Parameters:
//   - value: The raw string that could not be parsed as a number
//   - location: Line/column where the literal starts
//   - sql: Full SQL source used to generate visual context
func InvalidNumberError(value string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeInvalidNumber,
		"invalid numeric literal: '"+value+"'",
		location, sql, len(value),
		"Check the numeric format (e.g., 123, 123.45, 1.23e10)", nil,
	)
}

// UnexpectedTokenError creates an E2001 error for a token that does not fit the
// expected grammar at the current parse position. An intelligent "Did you mean?"
// hint is auto-generated using Levenshtein distance when the token resembles a
// known SQL keyword.
//
// Parameters:
//   - tokenType: The type of the unexpected token (e.g., "IDENT", "COMMA")
//   - tokenValue: The raw text of the token (empty string if not applicable)
//   - location: Line/column where the token was found
//   - sql: Full SQL source used to generate visual context
func UnexpectedTokenError(tokenType, tokenValue string, location models.Location, sql string) *Error {
	message := "unexpected token: " + tokenType
	if tokenValue != "" {
		message = "unexpected token: " + tokenType + " ('" + tokenValue + "')"
	}

	// Generate intelligent hint (empty when there is none, which leaves Hint unset)
	hint := GenerateHint(ErrCodeUnexpectedToken, "", tokenValue)

	return newContextError(ErrCodeUnexpectedToken, message, location, sql, len(tokenValue), hint, nil)
}

// ExpectedTokenError creates an E2002 error when a required token is absent or a
// different token appears in its place. The builder applies Levenshtein-based typo
// detection and auto-generates a "Did you mean?" hint when the found token is close
// to the expected one (e.g., FORM vs FROM).
//
// Parameters:
//   - expected: The token or keyword that was required (e.g., "FROM")
//   - got: The token or keyword that was actually found (e.g., "FORM")
//   - location: Line/column where the mismatch occurred
//   - sql: Full SQL source used to generate visual context
func ExpectedTokenError(expected, got string, location models.Location, sql string) *Error {
	message := "expected " + expected + ", got " + got

	// Generate intelligent hint with typo detection (empty when there is none,
	// which leaves Hint unset)
	hint := GenerateHint(ErrCodeExpectedToken, expected, got)

	return newContextError(ErrCodeExpectedToken, message, location, sql, len(got), hint, nil)
}

// MissingClauseError creates an E2003 error when a required SQL clause is absent.
// For example, a SELECT statement without a FROM clause, or a JOIN without an ON
// condition. A pre-built hint from CommonHints is used if available.
//
// Parameters:
//   - clause: Name of the missing clause (e.g., "FROM", "ON")
//   - location: Line/column where the clause should have appeared
//   - sql: Full SQL source used to generate visual context
func MissingClauseError(clause string, location models.Location, sql string) *Error {
	// Prefer the generated hint, falling back to the common-hint table.
	hint := GenerateHint(ErrCodeMissingClause, clause, "")
	if hint == "" {
		hint = GetCommonHint("missing_" + clause)
	}

	return newContextError(
		ErrCodeMissingClause,
		"missing required "+clause+" clause",
		location, sql, 1,
		hint, nil,
	)
}

// InvalidSyntaxError creates an E2004 general syntax error for violations that do
// not match any more specific error code. Use more specific builder functions (e.g.,
// ExpectedTokenError, MissingClauseError) when possible for better diagnostics.
//
// Parameters:
//   - description: Free-form description of the syntax problem
//   - location: Line/column where the violation was detected
//   - sql: Full SQL source used to generate visual context
func InvalidSyntaxError(description string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeInvalidSyntax,
		"invalid syntax: "+description,
		location, sql, 1,
		GenerateHint(ErrCodeInvalidSyntax, "", ""), nil,
	)
}

// UnsupportedFeatureError creates an E4001 error when the parser encounters a valid
// SQL construct that is recognised but not yet implemented. This distinguishes
// "not supported" from a syntax error so callers can handle the two cases separately.
//
// Parameters:
//   - feature: Name or description of the unsupported feature (e.g., "LATERAL JOIN")
//   - location: Line/column where the feature was encountered
//   - sql: Full SQL source used to generate visual context
func UnsupportedFeatureError(feature string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUnsupportedFeature,
		"unsupported feature: "+feature,
		location, sql, len(feature),
		GenerateHint(ErrCodeUnsupportedFeature, "", ""), nil,
	)
}

// IncompleteStatementError creates an E2005 error when the parser reaches the end
// of input before a SQL statement is complete. This typically means a clause or
// closing parenthesis is missing.
//
// Parameters:
//   - location: Line/column at end-of-input where parsing stopped
//   - sql: Full SQL source used to generate visual context
func IncompleteStatementError(location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeIncompleteStatement,
		"incomplete SQL statement",
		location, sql, 1,
		"Complete the SQL statement or check for missing clauses", nil,
	)
}

// WrapError creates a structured error that wraps an existing cause error.
// Use this to add error code, location, and SQL context to low-level errors
// (e.g., I/O errors, unexpected runtime panics) so they integrate with the
// GoSQLX error handling pipeline.
//
// Parameters:
//   - code: ErrorCode classifying the error category
//   - message: Human-readable description of what went wrong
//   - location: Line/column in the SQL where the problem occurred
//   - sql: Full SQL source used to generate visual context
//   - cause: Underlying error being wrapped (accessible via errors.Is / errors.As)
func WrapError(code ErrorCode, message string, location models.Location, sql string, cause error) *Error {
	return newContextError(code, message, location, sql, 1, "", cause)
}

// Tokenizer DoS Protection Errors (E1006-E1008)

// InputTooLargeError creates an E1006 error when the SQL input exceeds the
// configured maximum byte size. This protects against denial-of-service attacks
// that submit extremely large SQL strings. The hint advises reducing input or
// adjusting the MaxInputSize configuration.
//
// Parameters:
//   - size: Actual input size in bytes
//   - maxSize: Configured maximum size in bytes
//   - location: Typically the beginning of input (line 1, column 1)
func InputTooLargeError(size, maxSize int64, location models.Location) *Error {
	return NewError(
		ErrCodeInputTooLarge,
		fmt.Sprintf("input size %d bytes exceeds limit of %d bytes", size, maxSize),
		location,
	).WithHint(fmt.Sprintf("Reduce input size to under %d bytes or adjust MaxInputSize configuration", maxSize))
}

// TokenLimitReachedError creates an E1007 error when the number of tokens produced
// by the tokenizer exceeds the configured maximum. This protects against pathological
// SQL that generates an excessive token stream. The hint suggests simplifying the
// query or raising the MaxTokens limit.
//
// Parameters:
//   - count: Actual number of tokens produced
//   - maxTokens: Configured token count limit
//   - location: Position in SQL where the limit was hit
//   - sql: Full SQL source used to generate visual context
func TokenLimitReachedError(count, maxTokens int, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeTokenLimitReached,
		fmt.Sprintf("token count %d exceeds limit of %d tokens", count, maxTokens),
		location, sql, 1,
		fmt.Sprintf("Split the input into smaller statements; the limit is fixed at %d tokens per input", maxTokens), nil,
	)
}

// TokenizerPanicError creates an E1008 error for a panic that was recovered inside
// the tokenizer. This signals a tokenizer implementation bug rather than a user
// input problem. The hint asks the user to report the issue.
//
// Parameters:
//   - panicValue: The value recovered from the panic (may be an error or string)
//   - location: Position in SQL at the time of the panic
func TokenizerPanicError(panicValue any, location models.Location) *Error {
	return NewError(
		ErrCodeTokenizerPanic,
		fmt.Sprintf("tokenizer panic recovered: %v", panicValue),
		location,
	).WithHint("This indicates a serious tokenizer bug. Please report this issue with the SQL input.")
}

// Parser Feature Errors (E2007-E2012)

// RecursionDepthLimitError creates an E2007 error when the parser's recursion
// counter exceeds the configured maximum. This guards against deeply nested
// subqueries and expressions that could exhaust the call stack. The hint suggests
// simplifying the query structure.
//
// Parameters:
//   - depth: Current recursion depth when the limit was reached
//   - maxDepth: Configured maximum recursion depth
//   - location: Position in SQL where the depth limit was triggered
//   - sql: Full SQL source used to generate visual context
func RecursionDepthLimitError(depth, maxDepth int, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeRecursionDepthLimit,
		fmt.Sprintf("recursion depth %d exceeds limit of %d", depth, maxDepth),
		location, sql, 1,
		fmt.Sprintf("Simplify nested expressions or subqueries (current limit: %d levels)", maxDepth), nil,
	)
}

// UnsupportedDataTypeError creates an E2008 error when the parser encounters a
// column data type that GoSQLX does not yet support. Supported types include
// INTEGER, VARCHAR, TEXT, and TIMESTAMP.
//
// Parameters:
//   - dataType: The unrecognised data type string (e.g., "GEOMETRY", "JSONB")
//   - location: Line/column where the type token was found
//   - sql: Full SQL source used to generate visual context
func UnsupportedDataTypeError(dataType string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUnsupportedDataType,
		"data type '"+dataType+"' is not yet supported",
		location, sql, len(dataType),
		"Use a supported data type (e.g., INTEGER, VARCHAR, TEXT, TIMESTAMP)", nil,
	)
}

// UnsupportedConstraintError creates an E2009 error when a table constraint type
// is present in the SQL but not yet handled by the parser. Supported constraints
// are PRIMARY KEY, FOREIGN KEY, UNIQUE, NOT NULL, and CHECK.
//
// Parameters:
//   - constraint: The unrecognised constraint type (e.g., "EXCLUDE")
//   - location: Line/column where the constraint was found
//   - sql: Full SQL source used to generate visual context
func UnsupportedConstraintError(constraint string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUnsupportedConstraint,
		"constraint '"+constraint+"' is not yet supported",
		location, sql, len(constraint),
		"Supported constraints: PRIMARY KEY, FOREIGN KEY, UNIQUE, NOT NULL, CHECK", nil,
	)
}

// UnsupportedJoinError creates an E2010 error for a JOIN type that the parser
// recognises syntactically but does not yet fully support. Supported join types
// are INNER, LEFT, RIGHT, FULL, CROSS, and NATURAL.
//
// Parameters:
//   - joinType: The unrecognised or unsupported join type string
//   - location: Line/column where the join type token was found
//   - sql: Full SQL source used to generate visual context
func UnsupportedJoinError(joinType string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUnsupportedJoin,
		"JOIN type '"+joinType+"' is not yet supported",
		location, sql, len(joinType),
		"Supported JOINs: INNER JOIN, LEFT JOIN, RIGHT JOIN, FULL JOIN, CROSS JOIN, NATURAL JOIN", nil,
	)
}

// InvalidCTEError creates an E2011 error for malformed Common Table Expression
// (WITH clause) syntax. Common causes include a missing AS keyword, missing
// parentheses around the CTE body, or a missing trailing SELECT statement.
//
// Parameters:
//   - description: Explanation of the specific CTE syntax problem
//   - location: Line/column where the CTE syntax error was detected
//   - sql: Full SQL source used to generate visual context
func InvalidCTEError(description string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeInvalidCTE,
		"invalid CTE syntax: "+description,
		location, sql, 1,
		"Check WITH clause syntax: WITH cte_name AS (SELECT ...) SELECT * FROM cte_name", nil,
	)
}

// InvalidSetOperationError creates an E2012 error for an invalid UNION, INTERSECT,
// or EXCEPT set operation. The most common cause is a column count or type mismatch
// between the left and right queries.
//
// Parameters:
//   - operation: The set operation keyword (e.g., "UNION", "INTERSECT")
//   - description: Explanation of why the operation is invalid
//   - location: Line/column where the set operation was found
//   - sql: Full SQL source used to generate visual context
func InvalidSetOperationError(operation, description string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeInvalidSetOperation,
		"invalid "+operation+" operation: "+description,
		location, sql, len(operation),
		"Ensure both queries have the same number and compatible types of columns", nil,
	)
}

// Semantic Errors (E3001-E3004)

// UndefinedTableError creates an E3001 error when a table name referenced in the
// query cannot be resolved in the available schema. The hint suggests checking for
// typos and verifying the table exists.
//
// Parameters:
//   - tableName: The unresolved table name
//   - location: Line/column where the table reference was found
//   - sql: Full SQL source used to generate visual context
func UndefinedTableError(tableName string, location models.Location, sql string) *Error {
	return newContextError(
		ErrCodeUndefinedTable,
		"table '"+tableName+"' does not exist",
		location, sql, len(tableName),
		fmt.Sprintf("Check the table name '%s' for typos or ensure it exists in the schema", tableName), nil,
	)
}

// UndefinedColumnError creates an E3002 error when a column name cannot be found
// in the referenced table's schema. When tableName is non-empty, the error message
// includes the table context for clearer diagnosis.
//
// Parameters:
//   - columnName: The unresolved column name
//   - tableName: The table where the column was expected (empty if unknown)
//   - location: Line/column where the column reference was found
//   - sql: Full SQL source used to generate visual context
func UndefinedColumnError(columnName, tableName string, location models.Location, sql string) *Error {
	message := fmt.Sprintf("column '%s' does not exist", columnName)
	hint := fmt.Sprintf("Check the column name '%s' for typos or ensure it exists in the table", columnName)
	if tableName != "" {
		message = fmt.Sprintf("column '%s' does not exist in table '%s'", columnName, tableName)
		hint = fmt.Sprintf("Check that column '%s' exists in table '%s'", columnName, tableName)
	}
	return newContextError(
		ErrCodeUndefinedColumn,
		message,
		location, sql, len(columnName),
		hint, nil,
	)
}

// TypeMismatchError creates an E3003 error when two sides of an expression have
// incompatible types (e.g., comparing an INTEGER column to a TEXT literal without
// a CAST). When context is non-empty, it is included in the message for clarity.
//
// Parameters:
//   - leftType: Data type of the left operand (e.g., "INTEGER")
//   - rightType: Data type of the right operand (e.g., "TEXT")
//   - context: Optional description of where the mismatch occurs (e.g., "WHERE clause")
//   - location: Line/column where the type mismatch was detected
//   - sql: Full SQL source used to generate visual context
func TypeMismatchError(leftType, rightType, context string, location models.Location, sql string) *Error {
	message := fmt.Sprintf("type mismatch: cannot compare %s with %s", leftType, rightType)
	if context != "" {
		message = fmt.Sprintf("type mismatch in %s: cannot compare %s with %s", context, leftType, rightType)
	}
	return newContextError(
		ErrCodeTypeMismatch,
		message,
		location, sql, 1,
		fmt.Sprintf("Ensure compatible types or use explicit CAST to convert %s to %s", leftType, rightType), nil,
	)
}

// AmbiguousColumnError creates an E3004 error when a column name appears in more
// than one table in scope and no qualifier disambiguates it. The hint suggests
// qualifying the column with a table name or alias.
//
// Parameters:
//   - columnName: The ambiguous column name
//   - tables: Slice of table names that all contain the column (may be empty if unknown)
//   - location: Line/column where the ambiguous reference was found
//   - sql: Full SQL source used to generate visual context
func AmbiguousColumnError(columnName string, tables []string, location models.Location, sql string) *Error {
	tableList := "multiple tables"
	if len(tables) > 0 {
		tableList = fmt.Sprintf("tables: %s", joinStrings(tables, ", "))
	}
	return newContextError(
		ErrCodeAmbiguousColumn,
		fmt.Sprintf("column '%s' is ambiguous (appears in %s)", columnName, tableList),
		location, sql, len(columnName),
		fmt.Sprintf("Qualify the column with a table name or alias, e.g., 'table_name.%s'", columnName), nil,
	)
}

// joinStrings is a helper to join strings with a separator
func joinStrings(strs []string, sep string) string {
	return strings.Join(strs, sep)
}
