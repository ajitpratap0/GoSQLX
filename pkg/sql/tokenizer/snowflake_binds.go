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
			if i == 0 || !endsOperand(&tokens[i-1].Token) {
				tok.Type = models.TokenTypePlaceholder
			}
		case models.TokenTypeColon:
			if i+1 >= len(tokens) || tokens[i+1].Token.Type != models.TokenTypeNumber ||
				tokens[i+1].Start != tokens[i].End || !allASCIIDigits(tokens[i+1].Token.Value) {
				continue
			}
			if i > 0 && (endsOperand(&tokens[i-1].Token) || tokens[i-1].Token.Type == models.TokenTypeLBracket) {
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

// endsOperand reports whether tok can end an operand, so that a ? or : after
// it is an operator: a name, a literal, a placeholder, a closing bracket, or
// any word but the keywords after which an expression starts.
func endsOperand(tok *models.Token) bool {
	switch tok.Type {
	case models.TokenTypeNumber, models.TokenTypePlaceholder, models.TokenTypeIdentifier,
		models.TokenTypeRParen, models.TokenTypeRBracket, models.TokenTypeRBrace,
		models.TokenTypeNull, models.TokenTypeTrue, models.TokenTypeFalse:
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
	return true
}

// operandStartWords are the keywords an expression can directly follow.
var operandStartWords = [...]string{
	"SELECT", "WHERE", "AND", "OR", "NOT", "ON", "CASE", "WHEN", "THEN", "ELSE",
	"LIMIT", "OFFSET", "TOP", "FIRST", "NEXT", "FETCH", "HAVING", "QUALIFY",
	"LIKE", "ILIKE", "RLIKE", "REGEXP", "BETWEEN", "ESCAPE", "DISTINCT", "ALL",
	"ANY", "SOME", "BY", "RETURN",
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
