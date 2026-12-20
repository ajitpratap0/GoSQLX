// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// Statement state and token rewriting for ModeFolded: foldBinds replaces
// every bind parameter with one "?" token and keeps declared and assigned
// names.

// T-SQL statement words that foldBinds tracks. The tokenizer reads most
// of them as identifiers.
const (
	wordOther   uint8 = iota
	wordDeclare       // DECLARE
	wordExec          // EXEC, EXECUTE
	// wordExpr: a statement word followed by an expression: WHILE, PRINT,
	// RETURN, THROW.
	wordExpr
)

// classifyWord returns the statement word t spells, whatever its case.
func classifyWord(t *models.TokenWithSpan) uint8 {
	v := t.Token.Value
	if len(v) < 4 || len(v) > 7 {
		return wordOther
	}
	kind := wordOther
	switch v[0] | 0x20 {
	case 'd':
		if strings.EqualFold(v, "DECLARE") {
			kind = wordDeclare
		}
	case 'e':
		if strings.EqualFold(v, "EXEC") || strings.EqualFold(v, "EXECUTE") {
			kind = wordExec
		}
	case 'w', 'p', 'r', 't':
		if strings.EqualFold(v, "WHILE") || strings.EqualFold(v, "PRINT") || strings.EqualFold(v, "RETURN") || strings.EqualFold(v, "THROW") {
			kind = wordExpr
		}
	}
	if kind == wordOther || !word(*t) {
		return wordOther
	}
	return kind
}

// endsDeclare reports whether a token of type typ that spells word kind,
// at nesting depth 0, ends the name list of a DECLARE statement: FOR
// (DECLARE c CURSOR FOR ..) or the start of the next statement in a batch
// without separators.
func endsDeclare(typ models.TokenType, kind uint8) bool {
	switch typ {
	case models.TokenTypeFor, models.TokenTypeSelect, models.TokenTypeInsert, models.TokenTypeUpdate,
		models.TokenTypeDelete, models.TokenTypeMerge, models.TokenTypeSet, models.TokenTypeWith,
		models.TokenTypeIf, models.TokenTypeBegin:
		return true
	}
	return kind == wordExec || kind == wordExpr
}

// skipSpace returns the index of the first token at or after k that is not
// whitespace.
func skipSpace(ts []models.TokenWithSpan, k int) int {
	for k < len(ts) && ts[k].Token.Type == models.TokenTypeWhitespace {
		k++
	}
	return k
}

// assignedAt reports whether the tokens from ts[k] make the name before
// them an assignment target: '=', ':=' or a compound operator such as '+='.
// colonEq reports ':=', which only assigns. The normal form writes '+=' as
// '+ =', so a space may separate the two tokens.
func assignedAt(ts []models.TokenWithSpan, k int) (assign, colonEq bool) {
	k = skipSpace(ts, k)
	if k >= len(ts) {
		return false, false
	}
	switch typ := ts[k].Token.Type; {
	case typ == models.TokenTypeAssignment:
		return true, true
	case typ == models.TokenTypeEq:
		return true, false
	case typ.IsOperator():
		if e := skipSpace(ts, k+1); e < len(ts) && ts[e].Token.Type == models.TokenTypeEq {
			return true, false
		}
	}
	return false, false
}

// outputAt reports whether the first token from ts[k] that is not
// whitespace is the argument mode OUTPUT or OUT, whatever its case.
func outputAt(ts []models.TokenWithSpan, k int) bool {
	k = skipSpace(ts, k)
	if k >= len(ts) || !word(ts[k]) {
		return false
	}
	v := ts[k].Token.Value
	return strings.EqualFold(v, "OUTPUT") || strings.EqualFold(v, "OUT")
}

// foldState is the statement context foldBinds needs to tell an @name that
// is a value (a parameter or a variable that is read) from one that is a
// name being declared or assigned.
type foldState struct {
	depth int
	// declare: inside the name list of a DECLARE statement.
	declare bool
	// exec: inside an EXEC or EXECUTE statement.
	exec bool
	// assign: in a list of assignments at depth 0 (after SET, or after a
	// SQL Server SELECT).
	assign bool
}

// update records a token of type typ that spells word kind at the end of
// a foldBinds step.
func (s *foldState) update(typ models.TokenType, kind uint8, d keywords.SQLDialect) {
	switch typ {
	case models.TokenTypeSemicolon:
		*s = foldState{}
		return
	case models.TokenTypeLParen:
		s.depth++
		return
	case models.TokenTypeRParen:
		if s.depth > 0 {
			s.depth--
		}
		return
	}
	if s.depth != 0 {
		return
	}
	// A statement word ends the DECLARE list, the EXEC arguments and the
	// assignment list before it (a T-SQL batch needs no separators).
	if endsDeclare(typ, kind) {
		s.declare, s.exec, s.assign = false, false, false
	}
	switch {
	case kind == wordDeclare:
		s.declare = true
	case kind == wordExec:
		s.exec = true
	case typ == models.TokenTypeSet:
		s.assign = true
	case typ == models.TokenTypeSelect && d == keywords.DialectSQLServer:
		s.assign = true
	case typ == models.TokenTypeFrom || typ == models.TokenTypeWhere:
		s.assign = false
	}
}

// boundName reports whether the @name ending before ts[end] is a name being
// bound rather than a value, so it keeps its spelling. No bind parameter can
// stand in these positions:
//   - a name in a DECLARE list (DECLARE @a INT, @b INT);
//   - an EXEC or EXECUTE argument name (EXEC p @a = 1, @b = 2), the
//     return-status target (EXEC @rc = p) and an output argument, positional
//     or named (EXEC p @a OUTPUT, EXEC p @x = @a OUT);
//   - an assignment target: @v := .. anywhere; @v = .. (or +=, ..) right
//     after SET, or after a comma in a SET list (MySQL SET @a = 1, @b = 2,
//     UPDATE t SET @v = a); in SQL Server also after SELECT or a comma in
//     its select list (SELECT @a = 1, @b = 2 assigns; elsewhere it compares).
//
// prev is the type of the token before the @name and prevKind its word.
func (s *foldState) boundName(ts []models.TokenWithSpan, end int, prev models.TokenType, prevKind uint8, d keywords.SQLDialect) bool {
	comma := prev == models.TokenTypeComma && s.depth == 0
	if s.declare && (comma || prevKind == wordDeclare) {
		return true
	}
	// EXEC p @a OUTPUT, EXEC p @x = @a OUT: the procedure writes to @a.
	if s.exec && s.depth == 0 && outputAt(ts, end) {
		return true
	}
	assign, colonEq := assignedAt(ts, end)
	switch {
	case !assign:
		return false
	case colonEq:
		return true
	case s.exec && s.depth == 0:
		return true
	case prev == models.TokenTypeSet:
		return true
	case prev == models.TokenTypeSelect && d == keywords.DialectSQLServer:
		return true
	}
	return comma && s.assign
}

// foldBinds rewrites ts in place so that every bind parameter is one
// TokenTypePlaceholder token with value "?" spanning its source text, and
// returns the shortened slice. ts is the tokenizer's scratch, owned by the
// caller until the tokenizer goes back to the pool; the write index never
// passes the read index.
func foldBinds(ts []models.TokenWithSpan, d keywords.SQLDialect) []models.TokenWithSpan {
	doubleQuotedStrings := d == keywords.DialectMySQL || d == keywords.DialectMariaDB || d == keywords.DialectBigQuery
	// prev is the type of the token before the current one after folding,
	// prevKind its statement word and c the context after it.
	prev, prevKind := models.TokenTypeEOF, wordOther
	c := ctxQuery
	var st foldState
	// qop: the token before is '?' read as the key-exists operator.
	qop := false
	w := 0
	for r := 0; r < len(ts); r++ {
		typ := ts[r].Token.Type
		if typ == models.TokenTypeEOF || typ == models.TokenTypeWhitespace {
			if w != r {
				ts[w] = ts[r]
			}
			w++
			continue
		}
		v := ts[r].Token.Value
		kind := classifyWord(&ts[r])
		at := typ == models.TokenTypeAtSign || (typ == models.TokenTypePlaceholder && v != "" && v[0] == '@')
		// An '@' right after a value is not a variable: the account name
		// 'app'@'host' or the Oracle database link remote_table@prod_link.
		// In an EXEC statement outside Oracle, an @name after the procedure
		// name is an argument (EXEC p @x, EXEC p @id = 1; see boundName),
		// and after a T-SQL statement word that the tokenizer reads as an
		// identifier (WHILE @i < 10) it is a value.
		afterValue := at && !prev.IsKeyword() && !operandPunct(prev) &&
			!(st.exec && st.depth == 0 && d != keywords.DialectOracle) && prevKind != wordExpr
		n := 0
		switch typ {
		case models.TokenTypePlaceholder:
			// After '.', a placeholder token is a name part (Snowflake t.$1).
			if prev == models.TokenTypePeriod || afterValue {
				break
			}
			if bindPlaceholder(v, d) {
				n = 1
				// ?N outside SQLite: the dialect reads '?' alone.
				if v == "?" && c != ctxValue && r+1 < len(ts) && adjacent(ts[r], ts[r+1]) &&
					ts[r+1].Token.Type == models.TokenTypeNumber && allDigits(ts[r+1].Token.Value) {
					n = 2
				}
			}
		case models.TokenTypeColon, models.TokenTypeQuestion, models.TokenTypeMod, models.TokenTypeAtSign:
			if prev != models.TokenTypePeriod {
				cc := c
				if qop && typ == models.TokenTypeMod {
					// data ? %s: the operand of the key-exists operator.
					cc = ctxOperand
				}
				n = bindTokens(ts, r, prev, cc, afterValue, d, doubleQuotedStrings)
			}
		case models.TokenTypeLBrace:
			if d == keywords.DialectClickHouse {
				n = braceTokens(ts, r)
			}
		}
		// A bind is a whole value: followed by '.', the name is a record such
		// as the Oracle trigger correlation names :NEW and :OLD
		// (:NEW.id), which are no binds and must stay apart.
		if n > 0 && r+n < len(ts) && ts[r+n].Token.Type == models.TokenTypePeriod {
			n = 0
		}
		// An @name being declared or assigned is a name, not a value.
		bound := n > 0 && at && st.boundName(ts, r+n, prev, prevKind, d)
		if kind != wordOther || tokenClass(typ)&classTracked != 0 {
			st.update(typ, kind, d)
		}
		if bound {
			n = 0
			// MySQL reads @'a', @"a", @`a` and @a as one variable: write an
			// assigned one as @a, or @`a b` where the name needs quotes.
			if typ == models.TokenTypeAtSign {
				if name, ok := userVariableName(ts[r+1], doubleQuotedStrings); ok {
					ts[w] = userVariableToken(name)
					r++
					w++
					c = ctxValue
					prev, prevKind = models.TokenTypePlaceholder, wordOther
					qop = false
					continue
				}
			}
		}
		if n > 0 {
			ts[w] = models.TokenWithSpan{
				Token: models.Token{Type: models.TokenTypePlaceholder, Value: "?"},
				Start: ts[r].Start,
				End:   ts[r+n-1].End,
			}
			r += n - 1
			typ = models.TokenTypePlaceholder
			kind = wordOther
		} else if w != r {
			ts[w] = ts[r]
		}
		w++
		qop = typ == models.TokenTypeQuestion && keyExists(prev, c)
		// The normal form drops ASC unless it is a dotted name part, so the
		// token before it is the context the next normalization sees.
		if typ == models.TokenTypeAsc && prev != models.TokenTypePeriod &&
			(r+1 >= len(ts) || ts[r+1].Token.Type != models.TokenTypePeriod) {
			continue
		}
		c = advance(prev, c, &ts[w-1], d)
		prev, prevKind = typ, kind
	}
	return ts[:w]
}

// keyExists reports whether a '?' after the token type prev, with context c
// after it, is the PostgreSQL key-exists operator (data ? %s, f(x) ? %s):
// it follows a name or a closing bracket. Only a pyformat parameter after it
// relies on this: its spelling %s must be adjacent, and the normal form of
// one that does not fold is '% s', so the reading cannot change when the
// normal form is read back, where literals and parameters are '?' too.
func keyExists(prev models.TokenType, c operandCtx) bool {
	return c == ctxValue && (prev == models.TokenTypeIdentifier || prev == models.TokenTypeRParen ||
		prev == models.TokenTypeRBracket || prev.IsKeyword())
}

// userVariableName returns the name of a MySQL user variable whose '@' is
// followed by the quoted token t: a string, a double-quoted token or a
// backtick name. It reports false for a name with U+FFFD or an invalid byte,
// which keeps its default spelling.
func userVariableName(t models.TokenWithSpan, doubleQuotedStrings bool) (string, bool) {
	t = dialectToken(t, doubleQuotedStrings)
	if !literalString(t.Token.Type) && t.Token.Type != models.TokenTypeDoubleQuotedString &&
		t.Token.Type != models.TokenTypeIdentifier {
		return "", false
	}
	if decoded(t.Token.Value) {
		return "", false
	}
	return t.Token.Value, true
}

// userVariableToken returns the variable token that the normal form writes
// as @name, or as @`name` (backticks doubled) when name is not a plain word.
// Both spellings tokenize back to one such token (TokenTypePlaceholder),
// which foldBinds writes the same way, so the token after it is spaced alike
// in both passes. It has no span: its text is not the source text, which the
// normal form would otherwise copy for an @ placeholder.
func userVariableToken(name string) models.TokenWithSpan {
	var v string
	if plainUserVariable(name) {
		v = "@" + name
	} else {
		v = "@`" + strings.ReplaceAll(name, "`", "``") + "`"
	}
	return models.TokenWithSpan{Token: models.Token{Type: models.TokenTypePlaceholder, Value: v}}
}

// plainUserVariable reports whether @name tokenizes as one variable: an
// ASCII letter or '_' followed by letters, digits, '_' and '$'.
func plainUserVariable(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z'):
		case i > 0 && (c == '$' || (c >= '0' && c <= '9')):
		default:
			return false
		}
	}
	return true
}
