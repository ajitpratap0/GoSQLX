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

package tokenizer

import (
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// markSnowflakeBinds turns Snowflake bind variables into placeholder tokens:
// ? (qmark binding) and :N (numeric binding, the colon and the digits written
// together), where an operand starts. The Snowflake connectors and the SQL
// API bind both on the server
// (https://docs.snowflake.com/en/developer-guide/python-connector/python-connector-example#qmark-or-numeric-binding,
// https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests#using-bind-variables-in-a-statement).
//
// Only the operand position is changed, so every form accepted before keeps
// its tokens: after an operand ? stays the generic ? operator and : the
// semi-structured path (v:a) or object constant ({'a': 1}) colon, and after
// [ the colon of a slice. It runs once over the finished tokens, which are
// the only place the previous token is known.
func markSnowflakeBinds(tokens []models.TokenWithSpan) []models.TokenWithSpan {
	for i := 0; i < len(tokens); i++ {
		tok := &tokens[i].Token
		switch tok.Type {
		case models.TokenTypeQuestion:
			if i == 0 || !endsOperand(tokens, i-1) {
				tok.Type = models.TokenTypePlaceholder
			}
		case models.TokenTypeColon:
			if i+1 >= len(tokens) || tokens[i+1].Token.Type != models.TokenTypeNumber ||
				tokens[i+1].Start != tokens[i].End || !allASCIIDigits(tokens[i+1].Token.Value) {
				continue
			}
			if i > 0 && (endsOperand(tokens, i-1) || tokens[i-1].Token.Type == models.TokenTypeLBracket) {
				continue
			}
			tokens[i].Token = models.Token{Type: models.TokenTypePlaceholder, Value: ":" + tokens[i+1].Token.Value}
			tokens[i].End = tokens[i+1].End
			// Delete zeroes the freed slot: tokens[len:cap] stays zero.
			tokens = slices.Delete(tokens, i+1, i+2)
		}
	}
	return tokens
}

// endsOperand reports whether tokens[i] can end an operand, so that a ? or :
// after it is an operator: a name, a literal, a placeholder, a closing
// bracket, or any word but one after which an expression starts.
func endsOperand(tokens []models.TokenWithSpan, i int) bool {
	tok := &tokens[i].Token
	switch tok.Type {
	case models.TokenTypeNumber, models.TokenTypePlaceholder, models.TokenTypeIdentifier,
		models.TokenTypeRParen, models.TokenTypeRBracket, models.TokenTypeRBrace,
		models.TokenTypeNull, models.TokenTypeTrue, models.TokenTypeFalse:
		if tok.Type == models.TokenTypeIdentifier && tok.Quote == 0 && startsOperandInContext(tokens, i) {
			return false
		}
		return true
	}
	if tok.Quote != 0 || tok.Type >= models.TokenTypeString && tok.Type <= models.TokenTypeHexStringLiteral {
		return true
	}
	if !isWordValue(tok.Value) {
		return false
	}
	for _, w := range operandStartWords {
		if strings.EqualFold(tok.Value, w) {
			return false
		}
	}
	return !startsOperandInContext(tokens, i)
}

// operandStartWords are the reserved keywords an expression can directly
// follow. They are never column names, so a ? or :N after them is a bind.
// FROM covers IS [NOT] DISTINCT FROM, EXTRACT(part FROM x) and
// SUBSTRING(x FROM n), FOR SUBSTRING(x FROM n FOR m), IN POSITION(s IN x).
var operandStartWords = [...]string{
	"SELECT", "WHERE", "AND", "OR", "NOT", "ON", "CASE", "WHEN", "THEN", "ELSE",
	"LIMIT", "OFFSET", "FETCH", "HAVING", "LIKE", "ILIKE", "BETWEEN", "DISTINCT",
	"ALL", "BY", "FROM", "FOR", "IN",
}

// startsOperandInContext reports the words that are column names in some
// places (first ? 'a' applies the ? operator to a column named first) and
// keywords before an expression in others:
//   - FIRST and NEXT after FETCH (FETCH FIRST ? ROWS ONLY);
//   - BOTH, LEADING and TRAILING as the first argument of TRIM;
//   - the infix keywords ESCAPE, RLIKE, REGEXP and QUALIFY right after an
//     operand (x LIKE 'a' ESCAPE ?, x RLIKE ?, FROM t QUALIFY ?), where a
//     column name cannot stand.
func startsOperandInContext(tokens []models.TokenWithSpan, i int) bool {
	v := tokens[i].Token.Value
	switch {
	case strings.EqualFold(v, "FIRST"), strings.EqualFold(v, "NEXT"):
		return i > 0 && strings.EqualFold(tokens[i-1].Token.Value, "FETCH")
	case strings.EqualFold(v, "BOTH"), strings.EqualFold(v, "LEADING"), strings.EqualFold(v, "TRAILING"):
		return i > 1 && tokens[i-1].Token.Type == models.TokenTypeLParen &&
			tokens[i-2].Token.Quote == 0 && strings.EqualFold(tokens[i-2].Token.Value, "TRIM")
	case strings.EqualFold(v, "ESCAPE"), strings.EqualFold(v, "RLIKE"), strings.EqualFold(v, "REGEXP"),
		strings.EqualFold(v, "QUALIFY"):
		return i > 0 && endsOperand(tokens, i-1)
	}
	return false
}

func isWordValue(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80) {
			return false
		}
	}
	return true
}

func allASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
