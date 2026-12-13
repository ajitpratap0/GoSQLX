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

package parser

import (
	stderrors "errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// Parse errors are reported at the offending token: a tab is one column, and
// comments or whitespace before the token do not move the position (#797).
func TestParseError_PositionIsTheOffendingToken(t *testing.T) {
	tests := []struct {
		name string
		sql  string
		line int
		col  int
		// text is what the editor shows at the reported position.
		text string
	}{
		{
			name: "tab before the error",
			sql:  "SELECT 1 FROM t\tWHERE x = = 1",
			line: 1, col: 27, text: "=",
		},
		{
			name: "block comment before the error",
			sql:  "SELECT * FROM t WHERE x = 1 /* x */ )",
			line: 1, col: 37, text: ")",
		},
		{
			name: "tab and comments before the error",
			sql:  "SELECT 1\tFROM t WHERE x = 1 /* a */ /* b */ )",
			line: 1, col: 45, text: ")",
		},
		{
			name: "multi-line with indentation and comments",
			sql:  "SELECT a\n\tFROM t -- note\n\t/* more\n\tlines */ WHERE ) x",
			line: 4, col: 17, text: ")",
		},
		{
			name: "multi-byte characters before the error count their bytes",
			sql:  "SELECT 'é' /* ü */ FROM t WHERE ) x",
			line: 1, col: 35, text: ")",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tkz := tokenizer.GetTokenizer()
			defer tokenizer.PutTokenizer(tkz)
			tokens, err := tkz.Tokenize([]byte(tt.sql))
			if err != nil {
				t.Fatalf("tokenize: %v", err)
			}
			p := NewParser()
			defer p.Release()
			_, err = p.ParseFromModelTokens(tokens)
			if err == nil {
				t.Fatalf("expected a parse error for %q", tt.sql)
			}

			var se *errors.Error
			if !stderrors.As(err, &se) {
				t.Fatalf("expected a structured error, got %T: %v", err, err)
			}
			want := models.Location{Line: tt.line, Column: tt.col}
			if se.Location != want {
				t.Errorf("location = %+v, want %+v (error: %v)", se.Location, want, err)
			}
			if msg := fmt.Sprintf("line %d, column %d", tt.line, tt.col); !strings.Contains(err.Error(), msg) {
				t.Errorf("message %q does not say %q", err.Error(), msg)
			}

			// The reported byte is the token the error is about.
			if got := byteAt(tt.sql, want); got != tt.text {
				t.Errorf("text at %+v is %q, want %q", want, got, tt.text)
			}
		})
	}
}

// byteAt returns the one-byte string at loc, where Column counts bytes from 1.
func byteAt(sql string, loc models.Location) string {
	line, start := 1, 0
	for i := 0; i < len(sql) && line < loc.Line; i++ {
		if sql[i] == '\n' {
			line++
			start = i + 1
		}
	}
	i := start + loc.Column - 1
	if i < 0 || i >= len(sql) {
		return ""
	}
	return sql[i : i+1]
}

func TestErrorPositions_NoZeroLocation(t *testing.T) {
	tests := []struct {
		name    string
		dialect keywords.SQLDialect
		sql     string
		code    errors.ErrorCode
		line    int
		col     int
		msg     string
	}{
		{"mysql unterminated string", keywords.DialectMySQL, "SELECT * FROM users WHERE name = 'bob;", errors.ErrCodeInvalidSyntax, 1, 34, "unterminated string"},
		{"mariadb lone executable comment", keywords.DialectMariaDB, "SELECT 1 /*! ", errors.ErrCodeInvalidSyntax, 1, 10, "unterminated block comment"},
		{"mariadb unterminated backtick", keywords.DialectMariaDB, "SELECT `a FROM t", errors.ErrCodeInvalidSyntax, 1, 8, "backtick"},
		{"snowflake unterminated identifier", keywords.DialectSnowflake, "SELECT 1;\nSELECT \"abc FROM t", errors.ErrCodeInvalidSyntax, 2, 8, "unterminated"},
		{"clickhouse unterminated string", keywords.DialectClickHouse, "SELECT 'a", errors.ErrCodeInvalidSyntax, 1, 8, "unterminated"},
		{"sqlite lone semicolon", keywords.DialectSQLite, ";", errors.ErrCodeIncompleteStatement, 1, 1, ""},
		{"generic lone semicolon", keywords.DialectGeneric, "  ;", errors.ErrCodeIncompleteStatement, 1, 3, ""},
		{"generic MERGE without WHEN", keywords.DialectGeneric, "MERGE INTO t USING s ON t.a=s.a", errors.ErrCodeMissingClause, 1, 32, ""},
		{"MERGE REMOVE DUPLICATES", keywords.DialectBigQuery, "MERGE INTO t USING s ON t.a=s.a REMOVE DUPLICATES", errors.ErrCodeMissingClause, 1, 33, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := func(t *testing.T, err error) {
				t.Helper()
				var e *errors.Error
				if !stderrors.As(err, &e) {
					t.Fatalf("expected *errors.Error, got %T (%v)", err, err)
				}
				if e.Code != tt.code {
					t.Errorf("code = %s, want %s", e.Code, tt.code)
				}
				if e.Location.Line != tt.line || e.Location.Column != tt.col {
					t.Errorf("location = %d:%d, want %d:%d", e.Location.Line, e.Location.Column, tt.line, tt.col)
				}
				if strings.Contains(err.Error(), "line 0, column 0") {
					t.Errorf("message reports line 0, column 0: %v", err)
				}
				if tt.msg != "" && !strings.Contains(err.Error(), tt.msg) {
					t.Errorf("message %q lacks %q", err.Error(), tt.msg)
				}
			}
			_, err := ParseWithDialect(tt.sql, tt.dialect)
			check(t, err)
			check(t, ValidateWithDialect(tt.sql, tt.dialect))
			check(t, ValidateBytesWithDialect([]byte(tt.sql), tt.dialect))
		})
	}
}

func TestBlankInputPosition(t *testing.T) {
	for _, tt := range []struct {
		sql       string
		line, col int
	}{
		{"", 1, 1},
		{"  \n  ", 2, 3},
	} {
		var e *errors.Error
		if err := Validate(tt.sql); !stderrors.As(err, &e) || e.Code != errors.ErrCodeIncompleteStatement {
			t.Fatalf("Validate(%q) = %v, want E2005", tt.sql, err)
		}
		if e.Location.Line != tt.line || e.Location.Column != tt.col {
			t.Errorf("Validate(%q) location = %d:%d, want %d:%d", tt.sql, e.Location.Line, e.Location.Column, tt.line, tt.col)
		}
	}
}

// A script with a lexical error later on reports the earliest error: a syntax
// error in a complete statement before it wins.
func TestValidateEarliestErrorWins(t *testing.T) {
	tests := []struct {
		name    string
		sql     string
		lexical bool
		line    int
	}{
		{"syntax before lexical", "SELECT 1;\nSELEC FROM x;\nSELECT 'abc", false, 2},
		{"lexical only", "SELECT 1;\nSELECT 2;\nSELECT 'abc", true, 3},
		{"unterminated tail after valid statement", "SELECT 1; SELECT 'abc", true, 1},
		{"open block cut by lexical error", "BEGIN SELECT 1; SELECT 'abc", true, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateWithDialect(tt.sql, keywords.DialectSQLServer)
			var e *errors.Error
			if !stderrors.As(err, &e) {
				t.Fatalf("got %v, want *errors.Error", err)
			}
			if e.Location.Line != tt.line {
				t.Errorf("line = %d, want %d (%v)", e.Location.Line, tt.line, err)
			}
			if lex := strings.Contains(err.Error(), "tokenization error"); lex != tt.lexical {
				t.Errorf("lexical = %v, want %v: %v", lex, tt.lexical, err)
			}
		})
	}
}

// A view whose query is cut off reports where the query broke, not 0:0.
func TestViewQueryErrorPosition(t *testing.T) {
	for _, sql := range []string{
		"CREATE VIEW v AS\nSELECT\n   ",
		"CREATE MATERIALIZED VIEW m TO d AS\nSELECT\n   ",
	} {
		_, err := ParseWithDialect(sql, keywords.DialectClickHouse)
		var e *errors.Error
		if !stderrors.As(err, &e) {
			t.Fatalf("%q: expected *errors.Error, got %v", sql, err)
		}
		if e.Location.Line == 0 || strings.Contains(err.Error(), "line 0, column 0") {
			t.Errorf("%q: error has no position: %v", sql, err)
		}
	}
}

// A syntax error reported at the ';' that ends a complete statement is still
// earlier than a later lexical error, and Parse* agrees with Validate*.
func TestEarliestErrorAtStatementTerminator(t *testing.T) {
	for _, sql := range []string{
		"SELECT 1 +;\nSELECT `abc",
		"SELECT 1 FROM;\nSELECT 'x",
		"\xEF\xBB\xBFSELECT 1 FROM;\nSELECT 'x",
		"SELECT 'é', 1 +;\nSELECT 'é' 'x",
		"SELECT 1; SELECT 'é' + ; SELECT 'é', \"abc",
		"SELECT 1; SELECT FROM t; SELECT 'a",
	} {
		check := func(name string, err error) {
			var e *errors.Error
			if !stderrors.As(err, &e) {
				t.Errorf("%s(%q) = %v, want *errors.Error", name, sql, err)
				return
			}
			if strings.Contains(err.Error(), "tokenization error") {
				t.Errorf("%s(%q) reported the lexical error: %v", name, sql, err)
			}
		}
		check("ValidateWithDialect", ValidateWithDialect(sql, keywords.DialectMySQL))
		_, err := ParseWithDialect(sql, keywords.DialectMySQL)
		check("ParseWithDialect", err)
		_, err = ParseBytes([]byte(sql))
		check("ParseBytes", err)
	}
}
