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

// Package emptyinput decides whether SQL text holds no statements: empty,
// whitespace-only, comment-only or ";"-only input. Every surface (library,
// CLI, MCP, WASM, C binding, linter) uses these functions, so they agree on
// what "no statements" means.
package emptyinput

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// HasStatementTokens reports whether tokens (with the tokenizer's comments)
// hold anything to parse besides the end-of-input marker and bare ";"
// terminators. A MySQL/MariaDB executable comment (/*! ... */ or
// /*M! ... */) next to bare terminators counts as content: the server runs it.
func HasStatementTokens(tokens []models.TokenWithSpan, comments []models.Comment) bool {
	sawTerminator := false
	for i := range tokens {
		switch tokens[i].Token.Type {
		case models.TokenTypeEOF:
		case models.TokenTypeSemicolon:
			sawTerminator = true
		default:
			return true
		}
	}
	if !sawTerminator {
		return false
	}
	for i := range comments {
		if t := comments[i].Text; strings.HasPrefix(t, "/*!") || strings.HasPrefix(t, "/*M!") {
			return true
		}
	}
	return false
}

// OnlyTerminators reports whether tokens hold nothing besides the
// end-of-input marker and bare ";" terminators, whatever comments surround
// them. The formatter, which keeps every comment as written (executable
// comments included), has no statement to render in such input and returns
// it verbatim (FormatResult): a MySQL/MariaDB executable comment followed by
// ";" (/*! SET x=1 */;) is then kept exactly as written, while validate,
// which unwraps executable comments, checks the statement inside it.
func OnlyTerminators(tokens []models.TokenWithSpan) bool {
	for i := range tokens {
		switch tokens[i].Token.Type {
		case models.TokenTypeEOF, models.TokenTypeSemicolon:
		default:
			return false
		}
	}
	return true
}

// HoldsNoStatements reports whether sql, tokenized for dialect ("" is the
// default), holds no statements. Executable comments are kept as comments,
// as in the formatter. Text the tokenizer rejects holds statements (the
// caller's parse error stands). Callers consult it only after a parse or
// validation failed, so valid input pays nothing.
func HoldsNoStatements(sql string, dialect keywords.SQLDialect) bool {
	if startsWithWord(sql) {
		// A letter, digit or '_' always starts a token that is not ";",
		// or a tokenizer error: either way the input holds statements.
		// This spares the error paths a second tokenization of the input.
		return false
	}
	return tokenizesToNoStatements(sql, dialect)
}

// tokenizesToNoStatements is HoldsNoStatements without the screen.
func tokenizesToNoStatements(sql string, dialect keywords.SQLDialect) bool {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if dialect != "" {
		tkz.SetDialect(dialect)
	}
	tokens, err := tkz.TokenizeString(sql)
	if err != nil {
		return false
	}
	return !HasStatementTokens(tokens, tkz.Comments)
}

// FormatResult is the formatted form of input that holds no statements:
// "" for blank (whitespace-only) input, otherwise the input verbatim, so
// comments are never dropped or rewritten.
func FormatResult(sql string) string {
	if strings.TrimSpace(sql) == "" {
		return ""
	}
	return sql
}

// startsWithWord reports whether the first byte of sql after ASCII spaces,
// tabs, line breaks and ';' is an ASCII letter, digit or '_'. Any other byte
// (a comment, a quote, a byte order mark ...) needs the tokenizer to decide.
func startsWithWord(sql string) bool {
	for i := 0; i < len(sql); i++ {
		switch c := sql[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';':
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
			return true
		default:
			return false
		}
	}
	return false
}
