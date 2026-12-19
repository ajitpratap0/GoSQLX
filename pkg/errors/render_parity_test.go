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

// Builder and renderer parity checks against the frozen oracle in
// render_oracle_test.go.

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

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
