// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/internal/tokhook"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

type normalBuffer struct{ data []byte }

var normalBuffers = sync.Pool{New: func() any { return &normalBuffer{data: make([]byte, 0, 1024)} }}

func putNormalBuffer(b *normalBuffer) {
	if cap(b.data) <= 64<<10 {
		b.data = b.data[:0]
		normalBuffers.Put(b)
	}
}

func normalizeTokens(sql string, opts Options, hash bool) (string, error) {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	// Executable comments (/*! .. */) stay comments, and the token shapes stay
	// those of the releases that stored fingerprints (see LegacyLexing).
	tkz.KeepExecutableComments(true)
	tkz.LegacyLexing(true)
	if opts.Dialect != "" {
		tkz.SetDialect(opts.Dialect)
		// Fingerprints are stored: keep the BigQuery token view they were
		// computed from (see internal/tokhook).
		tokhook.SetLegacyBigQueryLexing(tkz, opts.Dialect == keywords.DialectBigQuery)
	}
	toks, err := tokscratch.String(tkz, sql)
	if err != nil {
		return "", fmt.Errorf("fingerprint: tokenization failed: %w", err)
	}
	// From ASCII input, the common case, a name can hold U+FFFD only
	// through an escape (U&"\FFFD"), which is longer than what it decodes
	// to, so delimited already reports the name and the pass is skipped.
	if !asciiOnly(sql) {
		markDecodedNames(toks)
	}
	if opts.Mode == ModeFolded {
		toks = foldBinds(toks, opts.Dialect)
	}
	b, ok := normalBuffers.Get().(*normalBuffer)
	if !ok || b == nil {
		b = &normalBuffer{}
	}
	defer putNormalBuffer(b)
	b.data = appendNormalV2(b.data[:0], toks, sql, opts)
	if len(b.data) == 0 {
		return "", ErrEmpty
	}
	if !hash {
		return string(b.data), nil
	}
	digest := sha256.Sum256(b.data)
	var encoded [67]byte
	if opts.Mode == ModeFolded {
		copy(encoded[:], VersionFoldedPrefix)
	} else {
		copy(encoded[:], VersionPrefix)
	}
	hex.Encode(encoded[3:], digest[:])
	return string(encoded[:]), nil
}

type frame struct {
	cast, modifier, in, row                      bool
	call                                         bool // ModeFolded: a tentative modifier that holds function arguments (see foldCursor.call)
	start, element, comma, previous, previousEnd int
	rowPrevious, rowEnd, rowComma                int
}

// dialectToken applies v2's default quote semantics before any rule classifies
// a token. MySQL/MariaDB ANSI_QUOTES identifiers deliberately coarsen to strings.
func dialectToken(t models.TokenWithSpan, doubleQuotedStrings bool) models.TokenWithSpan {
	if doubleQuotedStrings && t.Token.Type == models.TokenTypeDoubleQuotedString {
		t.Token.Type = models.TokenTypeSingleQuotedString
	}
	return t
}

// delimited follows the single-line span-width predicate in
// internal/tokclass.NormalizeInPlace, except that a name whose token spans
// several lines is also treated as delimited (follow-up F2). The shared
// predicate requires Start.Line == End.Line (the legacy output renders the
// multiline case as a\nb); v2 is deliberately stricter so the name keeps its
// quotes and re-tokenizes as the same name.
//
// The width test finds a value that is shorter than its source text; a
// value that grew while it was decoded is marked by markDecodedNames.
func delimited(t models.TokenWithSpan) bool {
	if t.Token.Type == models.TokenTypeDoubleQuotedString {
		return true
	}
	if t.Token.Type != models.TokenTypeIdentifier {
		return false
	}
	q := t.Token.Quote
	return q == '"' || q == '[' || q == '`' || (q == 0 && (t.Start.Line != t.End.Line || (t.Start.Line != 0 && t.End.Column-t.Start.Column > len(t.Token.Value))))
}

// markDecodedNames gives a bare name (Quote 0) that the tokenizer decoded
// from a quoted source the backtick quote, so that delimited reports it and
// the normal form writes it quoted. Such a value can be as long as its
// source text or longer, which the width test in delimited cannot see: each
// invalid UTF-8 byte becomes U+FFFD, three bytes (SQL Server reads
// @@N'\xb2\xe8' as one name). No bare name contains U+FFFD or an invalid
// byte, since the tokenizer rejects both outside quotes. It runs once on the
// tokenizer's scratch, which the caller owns, so delimited stays cheap.
func markDecodedNames(ts []models.TokenWithSpan) {
	for i := range ts {
		t := &ts[i].Token
		if t.Type == models.TokenTypeIdentifier && t.Quote == 0 && decoded(t.Value) {
			t.Quote = '`'
		}
	}
}

// decoded reports whether name contains U+FFFD or an invalid UTF-8 byte.
func decoded(name string) bool {
	// Most names are ASCII: asciiOnly is cheap and inlined.
	return !asciiOnly(name) && (strings.ContainsRune(name, utf8.RuneError) || !utf8.ValidString(name))
}

// asciiOnly reports whether s holds no byte above 0x7f. It ORs eight bytes
// per step: normalizeTokens runs it over every input.
func asciiOnly(s string) bool {
	var m byte
	for len(s) >= 8 {
		m |= s[0] | s[1] | s[2] | s[3] | s[4] | s[5] | s[6] | s[7]
		s = s[8:]
	}
	for i := 0; i < len(s); i++ {
		m |= s[i]
	}
	return m < utf8.RuneSelf
}
func nameToken(t models.TokenWithSpan) bool {
	return t.Token.Type == models.TokenTypeIdentifier || delimited(t)
}
func literalString(t models.TokenType) bool {
	return t >= models.TokenRangeStringStart && t < models.TokenRangeStringEnd && t != models.TokenTypeDoubleQuotedString
}
func upperEqual(s, up string) bool {
	if len(s) != len(up) {
		return false
	}
	for i := range s {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		if c != up[i] {
			return false
		}
	}
	return true
}
func appendUpper(b []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		b = append(b, c)
	}
	return b
}

// castName reports whether t names a function whose AS operand is a type
// or a name. A delimited name counts when the normal form drops its quotes
// (see MustStayQuoted), since it is read back as that function.
func castName(t models.TokenWithSpan, d keywords.SQLDialect) bool {
	v := t.Token.Value
	// The spelling test is cheapest and fails for almost every name, so it
	// runs first.
	return (upperEqual(v, "CAST") || upperEqual(v, "TRY_CAST") || upperEqual(v, "SAFE_CAST") || upperEqual(v, "XMLATTRIBUTES") || upperEqual(v, "XMLFOREST")) &&
		(nameToken(t) || t.Token.Type.IsKeyword()) && (!delimited(t) || !namequote.MustStayQuoted(v, d))
}

// unaryAfter excludes value-ending punctuation and QUESTION placeholders from
// IsOperator's broad range. Redacting a number to '?' must not turn the next
// binary sign into a unary one on a second normalization (N6/N15).
func unaryAfter(t models.TokenType) bool {
	switch t {
	case models.TokenTypeEOF, models.TokenTypeLParen, models.TokenTypeLBracket, models.TokenTypeComma:
		return true
	case models.TokenTypeQuestion, models.TokenTypeRParen, models.TokenTypeRBracket,
		models.TokenTypeLBrace, models.TokenTypeRBrace, models.TokenTypePeriod,
		models.TokenTypeColon, models.TokenTypeSemicolon:
		return false
	}
	return t.IsOperator() || (t.IsKeyword() && t != models.TokenTypeEnd &&
		t != models.TokenTypeNull && t != models.TokenTypeTrue && t != models.TokenTypeFalse)
}

func unaryTarget(t, next models.TokenWithSpan) bool {
	k := t.Token.Type
	return k == models.TokenTypeNumber || k == models.TokenTypeTrue ||
		k == models.TokenTypeFalse || k == models.TokenTypeNull || literalString(k) ||
		k == models.TokenTypePlaceholder || k == models.TokenTypeQuestion ||
		nameToken(t) || k == models.TokenTypeLParen ||
		(k == models.TokenTypeColon && next.Token.Type == models.TokenTypeIdentifier)
}

// Keep AS pending until its next emitted token is known. This composes alias
// removal with discarded ASC/AS tokens without rescanning or extra lookahead.
func flushAliases(b []byte, written models.TokenWithSpan, count int) ([]byte, models.TokenWithSpan) {
	for ; count > 0; count-- {
		p := written.Token.Type
		if len(b) > 0 && p != models.TokenTypeEOF && p != models.TokenTypeLParen &&
			p != models.TokenTypeLBracket && p != models.TokenTypePeriod && p != models.TokenTypeDoubleColon {
			b = append(b, ' ')
		}
		b = append(b, 'A', 'S')
		written = models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeAs, Value: "AS"}}
	}
	return b, written
}

func finishElement(b []byte, f *frame) []byte {
	start := f.element
	if start < len(b) && b[start] == ' ' {
		start++
	}
	if f.previous >= 0 && bytes.Equal(b[f.previous:f.previousEnd], b[start:]) {
		return b[:f.comma]
	}
	f.previous = start
	f.previousEnd = len(b)
	return b
}

// A tentative modifier contains only numbers and commas. If another token
// disqualifies it, compact that numeric prefix in place before continuing.
// This avoids a second traversal of tokens or unbounded token lookahead.
func redactModifierPrefix(b []byte, start int) []byte {
	end := len(b)
	w := start
	for r := start; r < end; {
		if b[r] == ' ' || b[r] == ',' {
			b[w] = b[r]
			w++
			r++
			continue
		}
		b[w] = '?'
		w++
		for r < end && b[r] != ' ' && b[r] != ',' {
			r++
		}
	}
	return b[:w]
}

func appendNormalV2(b []byte, ts []models.TokenWithSpan, sql string, opts Options) []byte {
	doubleQuotedStrings := opts.Dialect == keywords.DialectMySQL || opts.Dialect == keywords.DialectMariaDB || opts.Dialect == keywords.DialectBigQuery
	// fold is the ModeFolded sign context (see foldCursor), nil in the
	// other modes: one pointer keeps the default loop's state small.
	var cursor foldCursor
	var fold *foldCursor
	if opts.Mode == ModeFolded {
		cursor = foldCursor{ctx: ctxQuery, prev: models.TokenTypeEOF, d: opts.Dialect}
		fold = &cursor
	}
	// Keep shallow queries on the stack; allocate only for deeper nesting.
	var local [32]frame
	stack := local[:]
	root := frame{rowPrevious: -1}
	depth := 0
	var prev, before models.TokenWithSpan
	var written models.TokenWithSpan
	var innerPrevious models.TokenWithSpan
	innerStart := -1
	var outerPrevious models.TokenWithSpan
	outerStart := -1
	joinSide := false
	var unary bool
	pendingInto := false
	pendingAS := 0
	unaryColon := false
	ddl, selected, with, main, statement, pending := false, false, false, false, false, false
	line, lineStart := 1, 0
	for i := range ts {
		t := dialectToken(ts[i], doubleQuotedStrings)
		typ := t.Token.Type
		if typ == models.TokenTypeEOF || typ == models.TokenTypeWhitespace {
			continue
		}
		var next models.TokenWithSpan
		if i+1 < len(ts) {
			next = dialectToken(ts[i+1], doubleQuotedStrings)
		}
		// A statement consisting only of discarded ASC tokens must not
		// introduce an empty statement or a leading separator (N10/N16).
		if !statement && typ == models.TokenTypeAsc && next.Token.Type != models.TokenTypePeriod {
			continue
		}
		if typ == models.TokenTypeSemicolon {
			b, written = flushAliases(b, written, pendingAS)
			pendingAS = 0
			if statement {
				pending = true
			}
			statement = false
			depth = 0
			root = frame{rowPrevious: -1}
			prev = models.TokenWithSpan{}
			before = prev
			written = prev
			innerStart = -1
			outerStart = -1
			joinSide = false
			unary = false
			pendingInto = false
			unaryColon = false
			if fold != nil {
				fold.ctx, fold.prev, fold.operand = ctxQuery, models.TokenTypeSemicolon, false
			}
			continue
		}
		// ModeFolded drops a sign before a numeric literal that is redacted,
		// before any state sees it, so -1 normalizes exactly like 1. Numbers
		// in a type modifier are kept, and so is their sign.
		if fold != nil && (typ == models.TokenTypeMinus || typ == models.TokenTypePlus) && foldSign(ts, i, fold.ctx) {
			if depth == 0 || depth > len(stack) || !stack[depth-1].modifier {
				continue
			}
			// In function arguments (DEFAULT abs(-1)) the sign ends the
			// tentative modifier, as it does in the default mode, so the
			// literal is redacted and the sign dropped.
			if f := &stack[depth-1]; f.call {
				b = redactModifierPrefix(b, f.start)
				f.modifier = false
				continue
			}
		}
		if !statement {
			if pending {
				b = append(b, ';', ' ')
				pending = false
			}
			ddl = typ == models.TokenTypeCreate || typ == models.TokenTypeAlter
			selected = false
			with = typ == models.TokenTypeWith
			main = false
			statement = true
		}
		if typ == models.TokenTypeSelect {
			selected = true
		}
		if with && depth == 0 && (typ == models.TokenTypeSelect || typ == models.TokenTypeInsert || typ == models.TokenTypeUpdate || typ == models.TokenTypeDelete || typ == models.TokenTypeMerge) {
			main = true
		}
		var f *frame
		if depth > 0 && depth <= len(stack) {
			f = &stack[depth-1]
		}
		parentRows := &root
		if f != nil {
			parentRows = f
		}
		if depth <= len(stack) && !(typ == models.TokenTypeComma && prev.Token.Type == models.TokenTypeRParen) && !(typ == models.TokenTypeLParen && prev.Token.Type == models.TokenTypeComma) {
			parentRows.rowPrevious = -1
		}
		if f != nil && f.modifier && typ != models.TokenTypeNumber && typ != models.TokenTypeComma && typ != models.TokenTypeRParen {
			b = redactModifierPrefix(b, f.start)
			f.modifier = false
		}
		skip := false
		value := t.Token.Value
		up := false
		quote := rune(0)
		// N2 name parts retain their spelling, including ASC (the N10 exception).
		dotted := typ.IsKeyword() && (prev.Token.Type == models.TokenTypePeriod || next.Token.Type == models.TokenTypePeriod)
		if !dotted {
			switch typ {
			case models.TokenTypeAsc:
				skip = true
			case models.TokenTypeAll:
				// N10 may have removed tokens between SELECT and ALL.
				// Apply N11 to the emitted stream so normalizing twice is stable.
				skip = pendingAS == 0 && written.Token.Type == models.TokenTypeSelect
				up = true
			case models.TokenTypeInner:
				up = true
			case models.TokenTypeOuter:
				up = true
			case models.TokenTypeInnerJoin:
				value = "JOIN"
			case models.TokenTypeOuterJoin:
				if pendingAS == 0 && joinSide {
					value = "JOIN"
				} else {
					value = "OUTER JOIN"
				}
			case models.TokenTypeAs:
				if !(f != nil && f.cast) && !(ddl && !selected) && !(with && depth == 0 && !main) {
					pendingAS++
					skip = true
				}
				up = true
			case models.TokenTypeNumber:
				if f == nil || !f.modifier {
					value = "?"
				}
			case models.TokenTypeNull:
				if prev.Token.Type == models.TokenTypeIs || prev.Token.Type == models.TokenTypeNot || (ddl && prev.Token.Type != models.TokenTypeDefault) {
					up = true
				} else {
					value = "?"
				}
			case models.TokenTypeTrue, models.TokenTypeFalse:
				if prev.Token.Type == models.TokenTypeIs || (prev.Token.Type == models.TokenTypeNot && before.Token.Type == models.TokenTypeIs) || upperEqual(prev.Token.Value, "IS NOT") {
					up = true
				} else {
					value = "?"
				}
			case models.TokenTypeNeq:
				value = "<>"
			case models.TokenTypeEq, models.TokenTypeDoubleEq:
				value = "="
			default:
				if delimited(t) {
					if namequote.MustStayQuoted(value, opts.Dialect) {
						quote = t.Token.Quote
						if quote == 0 {
							if typ == models.TokenTypeDoubleQuotedString {
								quote = '"'
							} else {
								quote = '`'
							}
						}
						// U& names can decode newlines even from a single-line
						// source. Ordinary double quotes reject newlines; the
						// backtick reader preserves them in every dialect.
						if quote == '"' && strings.ContainsRune(value, '\n') {
							quote = '`'
						}
					}
				} else if literalString(typ) || (typ == models.TokenTypePlaceholder && len(value) > 0 && value[0] == '@') {
					if typ == models.TokenTypePlaceholder || (prev.Token.Type == models.TokenTypeAs && !(f != nil && f.cast)) {
						// Kept aliases and @ placeholders need source spelling:
						// the tokenizer can decode a prefixed literal after '@'.
						// A token without a span has no source text and keeps
						// its value (an assigned user variable that ModeFolded
						// respelled).
						for line < t.Start.Line && lineStart < len(sql) {
							if sql[lineStart] == '\n' {
								line++
							}
							lineStart++
						}
						start := lineStart + t.Start.Column - 1
						endLine, endStart := line, lineStart
						for endLine < t.End.Line && endStart < len(sql) {
							if sql[endStart] == '\n' {
								endLine++
							}
							endStart++
						}
						end := endStart + t.End.Column - 1
						if t.Start.Line != 0 && start >= 0 && end >= start && end <= len(sql) {
							value = sql[start:end]
						}
					} else {
						value = "?"
					}
				} else if typ.IsKeyword() {
					up = prev.Token.Type != models.TokenTypePeriod && next.Token.Type != models.TokenTypePeriod
				} else if typ == models.TokenTypeIdentifier && literalString(next.Token.Type) {
					up = true
				}
			}
		}
		if !skip {
			if pendingAS > 0 {
				if !nameToken(t) {
					b, written = flushAliases(b, written, pendingAS)
					innerStart = -1
					joinSide = false
					unary = false
					unaryColon = false
					pendingInto = false
				}
				pendingAS = 0
			}
			// Discarded tokens can hide the query head from the opening
			// parenthesis's lookahead. Classify the first emitted token too.
			if f != nil && f.in && len(b) == f.start &&
				(typ == models.TokenTypeSelect || typ == models.TokenTypeWith || typ == models.TokenTypeValues || typ == models.TokenTypeTable) {
				f.in = false
			}
			// A colon and a bare name emit one bind parameter, even when the
			// dialect tokenizer returned two tokens or quotes were removed.
			// Preserve its spelling and track the emitted placeholder so the
			// following token sees the same context on the next normalization.
			bindName := written.Token.Type == models.TokenTypeColon && nameToken(t) && quote == 0
			if bindName {
				up = false
			}
			// Canonicalizing a combined INNER JOIN can expose a run of
			// preceding INNER tokens. Remove the whole emitted run so the
			// next normalization cannot discover another optional INNER.
			if !dotted && (typ == models.TokenTypeJoin || typ == models.TokenTypeInnerJoin) &&
				written.Token.Type == models.TokenTypeInner && innerStart >= 0 {
				b = b[:innerStart]
				written = innerPrevious
			}
			// Remove optional OUTER only after an emitted LEFT/RIGHT/FULL
			// and when the next emitted token becomes JOIN. This composes
			// with discarded ASC and canonicalized INNER JOIN in one pass.
			if !dotted && (typ == models.TokenTypeJoin || typ == models.TokenTypeInnerJoin) &&
				written.Token.Type == models.TokenTypeOuter && outerStart >= 0 {
				b = b[:outerStart]
				written = outerPrevious
			}
			// A discarded token can reveal a bare or quoted identifier
			// after a unary sign and colon. Match unaryTarget's identifier
			// lookahead even when the identifier retains its quotes.
			if unaryColon && (bindName || typ == models.TokenTypeIdentifier) && len(b) >= 3 && b[len(b)-2] == ' ' && b[len(b)-1] == ':' {
				b[len(b)-2] = ':'
				b = b[:len(b)-1]
			}
			unaryColon = unary && typ == models.TokenTypeColon
			// Delay N12 until the next emitted token. Discarded ASC tokens
			// cannot hide an INSERT/MERGE target from the canonical form.
			if pendingInto && nameToken(t) {
				b = append(b, " INTO"...)
				written = models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeInto, Value: "INTO"}}
			}
			pendingInto = !dotted && (typ == models.TokenTypeInsert || typ == models.TokenTypeMerge)
			if typ == models.TokenTypeComma && f != nil && f.in {
				b = finishElement(b, f)
				f.comma = len(b)
			}
			if typ == models.TokenTypeRParen && f != nil && f.in {
				b = finishElement(b, f)
			}
			noSpace := len(b) == 0 || written.Token.Type == models.TokenTypeEOF
			switch typ {
			case models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeRBracket, models.TokenTypePeriod, models.TokenTypeDoubleColon:
				noSpace = true
			case models.TokenTypeLParen:
				p := written.Token.Type
				noSpace = noSpace || nameToken(written) || p.IsAggregateFunction() || p.IsDataType() || p == models.TokenTypeCast
			}
			p := written.Token.Type
			if p == models.TokenTypeLParen || p == models.TokenTypeLBracket || p == models.TokenTypePeriod || p == models.TokenTypeDoubleColon || p == models.TokenTypeAtAt || bindName || (p == models.TokenTypeColon && typ == models.TokenTypeIdentifier) || (unary && unaryTarget(t, next)) {
				noSpace = true
			}
			first := byte(0)
			if len(value) > 0 {
				first = value[0]
			}
			if quote != 0 {
				first = byte(quote)
			}
			// Redacting a qualifier can make '.' start a leading-dot
			// number. Keep digit-starting names separate from the dot.
			if p == models.TokenTypePeriod && first >= '0' && first <= '9' {
				noSpace = false
			}
			if noSpace && len(b) > 0 {
				last := b[len(b)-1]
				if (last == '-' && first == '-') || (last == '/' && first == '*') || (last == '*' && first == '/') || (last == ':' && first == ':') {
					noSpace = false
				}
				// A retained bracket identifier must end before a following
				// ']'. Joining them creates a SQL Server escape and can consume
				// another token or leave the identifier unterminated.
				if written.Token.Quote == '[' && last == ']' && first == ']' {
					noSpace = false
				}
			}
			if !noSpace {
				b = append(b, ' ')
			}
			start := len(b)
			if quote != 0 {
				end := byte(quote)
				if quote == '[' {
					end = ']'
				}
				b = append(b, byte(quote))
				for j := 0; j < len(value); j++ {
					c := value[j]
					b = append(b, c)
					if c == end {
						b = append(b, c)
					}
				}
				b = append(b, end)
			} else if up {
				b = appendUpper(b, value)
			} else {
				b = append(b, value...)
			}
			if typ == models.TokenTypeLParen {
				parent := &root
				if f != nil {
					parent = f
				}
				// A frame owns either IN elements or VALUES rows. Applying both
				// rewinds to the same comma leaves the other's offsets stale.
				isRow := !parent.in && (prev.Token.Type == models.TokenTypeValues || (prev.Token.Type == models.TokenTypeComma && parent.rowPrevious >= 0))
				depth++
				if depth > len(stack) {
					stack = append(stack, frame{})
				}
				if depth <= len(stack) {
					m := (nameToken(prev) || prev.Token.Type.IsDataType()) && (ddl || before.Token.Type == models.TokenTypeDoubleColon || (before.Token.Type == models.TokenTypeAs && f != nil && f.cast))
					in := prev.Token.Type == models.TokenTypeIn && next.Token.Type != models.TokenTypeSelect && next.Token.Type != models.TokenTypeWith && next.Token.Type != models.TokenTypeValues && next.Token.Type != models.TokenTypeTable
					stack[depth-1] = frame{cast: castName(prev, opts.Dialect), modifier: m, call: m && fold.call(), in: in, row: isRow, start: len(b), element: len(b), previous: -1, rowPrevious: -1, comma: start}
				}
			} else if typ == models.TokenTypeRParen && depth > 0 {
				row := f != nil && f.row
				rowStart := 0
				if row {
					rowStart = f.start - 1
				}
				depth--
				parent := &root
				if depth > 0 && depth <= len(stack) {
					parent = &stack[depth-1]
				}
				if row {
					if parent.rowPrevious >= 0 && bytes.Equal(b[parent.rowPrevious:parent.rowEnd], b[rowStart:]) {
						b = b[:parent.rowComma]
					} else {
						parent.rowPrevious = rowStart
						parent.rowEnd = len(b)
					}
				}
			} else if typ == models.TokenTypeComma && depth <= len(stack) {
				if f != nil && f.in {
					f.element = len(b)
				}
				parent := &root
				if f != nil {
					parent = f
				}
				parent.rowComma = start
			}
			unary = false
			if typ == models.TokenTypePlus || typ == models.TokenTypeMinus {
				unary = unaryAfter(written.Token.Type)
			}
			if !dotted && typ == models.TokenTypeInner {
				if written.Token.Type != models.TokenTypeInner || innerStart < 0 {
					innerStart = start
					if start > 0 && b[start-1] == ' ' {
						innerStart--
					}
					innerPrevious = written
				}
			} else {
				innerStart = -1
				outerStart = -1
			}
			if !dotted && typ == models.TokenTypeOuter && joinSide {
				outerStart = start
				if start > 0 && b[start-1] == ' ' {
					outerStart--
				}
				outerPrevious = written
			}
			joinSide = !dotted && (typ == models.TokenTypeLeft || typ == models.TokenTypeRight || typ == models.TokenTypeFull)
			if bindName {
				t = models.TokenWithSpan{Token: models.Token{Type: models.TokenTypePlaceholder}}
			}
			written = t
			// SQL Server reads @@ joined to a word as one name (@@IS, like
			// @@VERSION), so what follows is spaced as after a name, as it
			// is when the normal form is read back.
			if p == models.TokenTypeAtAt && noSpace && quote == 0 && opts.Dialect == keywords.DialectSQLServer && nameStart(value) {
				written = models.TokenWithSpan{Token: models.Token{Type: models.TokenTypeIdentifier, Value: "@@" + value}}
			}
		}
		// The normal form drops ASC, so it does not change the context.
		if fold != nil && (typ != models.TokenTypeAsc || dotted) {
			fold.step(&t)
		}
		before = prev
		prev = t
	}
	b, _ = flushAliases(b, written, pendingAS)
	return b
}
