// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package tokenizer

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqldialect "github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// readPostgresOperator is called only at the start of a symbolic operator;
// nextToken has already processed comments. Retain dedicated token types
// needed by syntax such as = in assignments and => in named arguments.
func (t *Tokenizer) readPostgresOperator(out *models.Token) error {
	start := t.pos.Index
	end, raw := sqldialect.PostgreSQLOperatorRun(t.src[start:])
	if raw != end {
		t.postgresSignsEnd = uint32(start + raw)
	}
	text := t.src[start : start+end]
	t.pos.Index += len(text)
	t.pos.Column += len(text)
	kind := models.TokenTypeCustomBinaryOperator
	switch text {
	case "+":
		kind = models.TokenTypePlus
	case "-":
		kind = models.TokenTypeMinus
	case "*":
		kind = models.TokenTypeMul
	case "/":
		kind = models.TokenTypeDiv
	case "%":
		kind = models.TokenTypeMod
	case "^":
		kind = models.TokenTypeCaret
	case "=":
		kind = models.TokenTypeEq
	case "==":
		kind = models.TokenTypeDoubleEq
	case "<":
		kind = models.TokenTypeLt
	case ">":
		kind = models.TokenTypeGt
	case "<=":
		kind = models.TokenTypeLtEq
	case ">=":
		kind = models.TokenTypeGtEq
	case "<>", "!=":
		kind = models.TokenTypeNeq
	case "=>":
		kind = models.TokenTypeRArrow
	case "|":
		kind = models.TokenTypePipe
	case "||":
		kind = models.TokenTypeStringConcat
	case "&":
		kind = models.TokenTypeAmpersand
	case "&&":
		kind = models.TokenTypeOverlap
	case "<<":
		kind = models.TokenTypeShiftLeft
	case ">>":
		kind = models.TokenTypeShiftRight
	case "<=>":
		kind = models.TokenTypeSpaceship
	case "^@":
		kind = models.TokenTypeCaretAt
	case "@":
		kind = models.TokenTypeAtSign
	case "@@":
		kind = models.TokenTypeAtAt
	case "#":
		kind = models.TokenTypeSharp
	case "?":
		kind = models.TokenTypeQuestion
	case "->":
		kind = models.TokenTypeArrow
	case "->>":
		kind = models.TokenTypeLongArrow
	case "#>":
		kind = models.TokenTypeHashArrow
	case "#>>":
		kind = models.TokenTypeHashLongArrow
	case "#-":
		kind = models.TokenTypeHashMinus
	case "@>":
		kind = models.TokenTypeAtArrow
	case "<@":
		kind = models.TokenTypeArrowAt
	case "?|":
		kind = models.TokenTypeQuestionPipe
	case "?&":
		kind = models.TokenTypeQuestionAnd
	case "~":
		kind = models.TokenTypeTilde
	case "~*":
		kind = models.TokenTypeTildeAsterisk
	case "!~":
		kind = models.TokenTypeExclamationMarkTilde
	case "!~*":
		kind = models.TokenTypeExclamationMarkTildeAsterisk
	case "!":
		kind = models.TokenTypeExclamationMark
	}
	return setToken(out, models.Token{Type: kind, Value: text})
}

// postgresSymbolRun screens ordinary one-byte operators before entering the
// run scanner. A named parameter (@name) stays one token.
func (t *Tokenizer) postgresSymbolRun(r rune) bool {
	i := t.pos.Index + 1
	if r == '@' && sqldialect.PostgreSQLNamedParameter(string(t.input[t.pos.Index:min(t.pos.Index+2, len(t.input))])) {
		return false
	}
	return r == '@' ||
		t.pos.Index >= int(t.postgresSignsEnd) && i < len(t.input) && sqldialect.IsPostgreSQLOperatorByte(t.input[i]) &&
			r < 128 && sqldialect.IsPostgreSQLOperatorByte(byte(r))
}
