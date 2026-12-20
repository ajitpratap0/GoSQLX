// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The ModeFolded sign rule runs as a token pass after foldBinds, so that
// appendNormal, which every mode shares, does no folding work.

// signFrame is what foldSigns keeps per open parenthesis: the part of
// appendNormal's frame that decides whether a sign in it is kept.
type signFrame struct {
	// modifier: the parentheses may still hold a type modifier, as in
	// appendNormal (a '(' after a name in DDL, after '::', or after AS in a
	// cast, holding only numbers and commas so far).
	modifier bool
	// call: the name before the '(' follows an operator or an operand
	// keyword, so the parentheses hold function arguments (DEFAULT
	// abs(-1)). A type name follows a value (a column name, AS, '::'), and
	// after '(' and ',' a name can be a nested type (Nullable(Decimal(10,2))),
	// so there the parentheses stay a possible modifier.
	call bool
	// cast: the name before the '(' is a cast function (see castName).
	cast bool
}

// signState is the statement and context state of foldSigns.
type signState struct {
	d   keywords.SQLDialect
	ctx operandCtx
	// ctxPrev is the type of the token ctx was computed after; a dropped
	// ASC does not count.
	ctxPrev models.TokenType
	// operand: only an operand could follow the token before ctxPrev, and
	// that token is not '(' or ','.
	operand bool
	// prev and before are the last two tokens appendNormal saw, in their
	// dialect form.
	prev, before    models.TokenWithSpan
	ddl, statement  bool
	frames          []signFrame
	doubleQuotedStr bool
}

// foldSigns drops, in place, every sign written directly before a numeric
// literal where only an operand can start (see foldSign), so -1 normalizes
// like 1, and returns the shortened slice. Within a type modifier the sign
// is kept (NUMERIC(5,-2)); within the arguments of a function call in DDL
// (DEFAULT abs(-1)), where appendNormal first reads the parentheses as a
// possible modifier, the literal becomes a "?" placeholder, which ends that
// reading as the sign would and is redacted like any literal.
func foldSigns(ts []models.TokenWithSpan, d keywords.SQLDialect) []models.TokenWithSpan {
	var local [32]signFrame
	s := signState{
		d: d, ctx: ctxQuery, ctxPrev: models.TokenTypeEOF, frames: local[:0],
		doubleQuotedStr: d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectBigQuery,
	}
	w := 0
	for r := 0; r < len(ts); r++ {
		typ := ts[r].Token.Type
		if (typ == models.TokenTypeMinus || typ == models.TokenTypePlus) && s.dropSign(ts, r) {
			continue
		}
		s.see(ts, r)
		ts[w] = ts[r]
		w++
	}
	return ts[:w]
}

// dropSign reports whether the sign ts[r] is dropped. In a call frame it
// also turns the literal after the sign into a placeholder.
func (s *signState) dropSign(ts []models.TokenWithSpan, r int) bool {
	if !s.statementToken(ts, r) || !foldSign(ts, r, s.ctx) {
		return false
	}
	n := len(s.frames)
	if n == 0 || !s.frames[n-1].modifier {
		return true
	}
	f := &s.frames[n-1]
	if !f.call {
		return false
	}
	f.modifier = false
	j := skipSpace(ts, r+1)
	// No span: appendNormal writes the value of a placeholder without one.
	ts[j] = models.TokenWithSpan{Token: models.Token{Type: models.TokenTypePlaceholder, Value: "?"}}
	return true
}

// statementToken reports whether appendNormal processes ts[r] as a token of
// a statement: it skips EOF and whitespace, a statement made only of
// discarded ASC tokens, and handles ';' on its own.
func (s *signState) statementToken(ts []models.TokenWithSpan, r int) bool {
	typ := ts[r].Token.Type
	switch typ {
	case models.TokenTypeEOF, models.TokenTypeWhitespace, models.TokenTypeSemicolon:
		return false
	case models.TokenTypeAsc:
		return s.statement || nextType(ts, r) == models.TokenTypePeriod
	}
	return true
}

// nextType returns the type of ts[r+1], or EOF.
func nextType(ts []models.TokenWithSpan, r int) models.TokenType {
	if r+1 < len(ts) {
		return ts[r+1].Token.Type
	}
	return models.TokenTypeEOF
}

// see records token ts[r] as appendNormal does.
func (s *signState) see(ts []models.TokenWithSpan, r int) {
	typ := ts[r].Token.Type
	if typ == models.TokenTypeSemicolon {
		*s = signState{d: s.d, ctx: ctxQuery, ctxPrev: models.TokenTypeSemicolon, frames: s.frames[:0], doubleQuotedStr: s.doubleQuotedStr}
		return
	}
	if !s.statementToken(ts, r) {
		return
	}
	t := dialectToken(ts[r], s.doubleQuotedStr)
	if !s.statement {
		s.ddl = typ == models.TokenTypeCreate || typ == models.TokenTypeAlter
		s.statement = true
	}
	n := len(s.frames)
	if n > 0 && s.frames[n-1].modifier && typ != models.TokenTypeNumber && typ != models.TokenTypeComma && typ != models.TokenTypeRParen {
		s.frames[n-1].modifier = false
	}
	switch typ {
	case models.TokenTypeLParen:
		before := s.before.Token.Type
		m := (nameToken(s.prev) || s.prev.Token.Type.IsDataType()) &&
			(s.ddl || before == models.TokenTypeDoubleColon || (before == models.TokenTypeAs && n > 0 && s.frames[n-1].cast))
		s.frames = append(s.frames, signFrame{modifier: m, call: m && s.operand, cast: castName(s.prev, s.d)})
	case models.TokenTypeRParen:
		if n > 0 {
			s.frames = s.frames[:n-1]
		}
	}
	// The normal form drops ASC, so it does not change the context.
	dotted := typ.IsKeyword() && (s.prev.Token.Type == models.TokenTypePeriod || nextType(ts, r) == models.TokenTypePeriod)
	if typ != models.TokenTypeAsc || dotted {
		s.operand = s.ctx == ctxOperand && s.ctxPrev != models.TokenTypeComma
		s.ctx = advance(s.ctxPrev, s.ctx, &t, s.d)
		s.ctxPrev = typ
	}
	s.before, s.prev = s.prev, t
}
