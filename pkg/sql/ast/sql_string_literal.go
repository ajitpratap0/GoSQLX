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

package ast

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// stringLiteralNeedsEscapeRaw is the RawBackslash counterpart of
// stringLiteralNeedsEscape: a quote, NUL or non-ASCII byte is rewritten, but
// backslashes, line breaks and Ctrl-Z are plain characters.
func stringLiteralNeedsEscapeRaw(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= utf8.RuneSelf || c == '\'' || c == 0 {
			return true
		}
	}
	return false
}

// writeRawStringLiteral escapes s for a single-quoted literal in a dialect
// where a backslash is an ordinary character: only the quote is doubled and
// invalid UTF-8 is replaced with U+FFFD. Such a dialect has no way to write a
// NUL, and a raw NUL byte would truncate the statement in C-string APIs, so
// NUL bytes are dropped. Parsed input cannot reach this (the tokenizer
// rejects a NUL inside a string in these dialects, and the transpiler
// refuses to target them with one); only a hand-built AST can.
func writeRawStringLiteral(buf *bytes.Buffer, s string) {
	if !stringLiteralNeedsEscapeRaw(s) {
		buf.WriteString(s)
		return
	}
	for _, r := range s {
		switch r {
		case '\'':
			buf.WriteString("''")
		case '\x00':
		default:
			buf.WriteRune(r)
		}
	}
}

// safeStringPrefix returns the literal's introducer, or "" when it is not a
// plain word (letters, digits, underscore). A hand-built AST could otherwise
// smuggle arbitrary text in front of the opening quote.
func (l *LiteralValue) safeStringPrefix() string {
	for i := 0; i < len(l.extrasRO().Prefix); i++ {
		c := l.extrasRO().Prefix[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return ""
		}
	}
	return l.extrasRO().Prefix
}

// safeCharset returns the literal's character-set introducer (see
// LiteralExtras.Charset), or "" when there is none or it is not an
// underscore followed by letters, digits and underscores.
func (l *LiteralValue) safeCharset() string {
	if l.extras == nil {
		return ""
	}
	cs := l.extras.Charset
	if len(cs) < 2 || cs[0] != '_' {
		return ""
	}
	for i := 1; i < len(cs); i++ {
		c := cs[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return ""
		}
	}
	return cs
}

// stringSQL renders a STRING literal.
func (l *LiteralValue) stringSQL() string {
	text := literalText(l.Value)
	if l.extrasRO().Prefix == "" && l.extrasRO().Pieces == nil {
		if l.extrasRO().BackslashQuote {
			if !stringLiteralNeedsEscape(text) {
				return "'" + text + "'"
			}
		} else if !l.extrasRO().RawBackslash && !stringLiteralNeedsEscape(text) {
			return "'" + text + "'"
		}
		if l.extrasRO().RawBackslash && !stringLiteralNeedsEscapeRaw(text) {
			return "'" + text + "'"
		}
	}
	buf := getBuf()
	defer putBuf(buf)
	l.writeStringSQL(buf)
	return buf.String()
}

// writeStringSQL writes a STRING literal: the introducer (if any), the opening
// quote, the text escaped with the literal's own rules, and the closing quote.
func (l *LiteralValue) writeStringSQL(buf *bytes.Buffer) {
	text := literalText(l.Value)
	if x := l.extrasRO(); x.Pieces != nil && (len(x.Pieces.Texts) > 1 || len(x.Pieces.DoubleQuoted) > 0) {
		if x.Pieces.BigQueryPrefixes != nil {
			if writeBigQueryLiteralChunks(buf, text, x.Pieces) {
				return
			}
		} else if (x.Prefix == "" || x.Prefix == "N" || isCharsetIntroducer(x.Prefix)) && strings.Join(x.Pieces.Texts, "") == text {
			writeJoinedStringPieces(buf, l, x)
			return
		}
	}
	switch l.extrasRO().Prefix {
	case "E", "e":
		// PostgreSQL escape string: backslash sequences are decoded, so the
		// text is escaped like a MySQL string, except that Ctrl-Z has no \Z.
		buf.WriteString("E'")
		writeEscapedEStringLiteral(buf, text)
		buf.WriteByte('\'')
		return
	case "q", "Q", "nq", "NQ", "nQ", "Nq":
		// Oracle alternative quoting: no escaping at all, so pick a delimiter
		// that does not close early. If none works, fall back to a plain
		// string, which means the same (a national string for nq).
		national := len(l.extrasRO().Prefix) == 2
		if open, closer, ok := altQuoteDelimiters(text); ok {
			if national {
				buf.WriteString("nq'")
			} else {
				buf.WriteString("q'")
			}
			buf.WriteByte(open)
			buf.WriteString(text)
			buf.WriteByte(closer)
			buf.WriteByte('\'')
			return
		}
		if national {
			buf.WriteByte('N')
		}
		buf.WriteByte('\'')
		writeRawStringLiteral(buf, text)
		buf.WriteByte('\'')
		return
	}
	if raw, isBytes := bigQueryRawPrefix(l.extrasRO().Prefix); raw {
		writeBigQueryRawString(buf, text, isBytes, isBytes && l.extrasRO().BytesFirst)
		return
	}
	buf.WriteString(l.safeStringPrefix())
	buf.WriteByte('\'')
	switch x := l.extrasRO(); {
	case x.BackslashQuote && !x.RawBackslash && isBigQueryBytesPrefix(x.Prefix):
		writeBigQueryBytesLiteral(buf, text)
	case x.BackslashQuote && !x.RawBackslash:
		writeBigQueryStringLiteral(buf, text)
	case x.RawBackslash:
		writeRawStringLiteral(buf, text)
	case x.RawControl:
		writeEscapedStringLiteralVariant(buf, text, true, false)
	default:
		writeEscapedStringLiteral(buf, text)
	}
	buf.WriteByte('\'')
}

func writeJoinedStringPieces(buf *bytes.Buffer, l *LiteralValue, x *LiteralExtras) {
	// A MySQL charset introducer (_binary 'a' 'b') applies to the
	// whole run and is written once, before the first piece.
	buf.WriteString(x.Prefix)
	piece := LiteralValue{Type: l.Type}
	piece.setFlags(l.escapeFlags())
	for i, s := range x.Pieces.Texts {
		if i > 0 {
			if x.Pieces.OnLines {
				buf.WriteByte('\n')
			} else {
				buf.WriteByte(' ')
			}
		}
		if i < len(x.Pieces.DoubleQuoted) && x.Pieces.DoubleQuoted[i] {
			writeMySQLDoubleQuotedString(buf, s, l.escapeFlags())
		} else {
			piece.Value = s
			piece.writeStringSQL(buf)
		}
	}
}

// writeBigQueryStringLiteral escapes s for a BigQuery single-quoted literal.
// BigQuery reads two quotes in a row as the end of one literal and the start
// of the next, so a quote is written \'. It has no \Z, and invalid UTF-8 is replaced with U+FFFD (a string
// holds text; bytes literals are written raw or as b'..').
func writeBigQueryStringLiteral(buf *bytes.Buffer, s string) {
	for _, r := range s {
		switch r {
		case '\'':
			buf.WriteString(`\'`)
		case '\\':
			buf.WriteString(`\\`)
		case 0:
			// Three octal digits, so a following digit is not read as part
			// of the escape.
			buf.WriteString(`\000`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			buf.WriteRune(r)
		}
	}
}

// isCharsetIntroducer reports whether prefix is a MySQL character-set
// introducer such as _binary or _utf8mb4.
func isCharsetIntroducer(prefix string) bool {
	return len(prefix) > 1 && prefix[0] == '_'
}

// isBigQueryBytesPrefix reports whether prefix is the BigQuery bytes
// introducer b or B (not raw).
func isBigQueryBytesPrefix(prefix string) bool {
	return len(prefix) == 1 && prefix[0]|0x20 == 'b'
}

// writeBigQueryBytesLiteral escapes the bytes s for a BigQuery b'..'
// literal. Its value is bytes, not text: a byte that is not part of a valid
// UTF-8 sequence, and every control byte, is written as \xhh so that the
// literal reads back as the same bytes; valid UTF-8 text is written as it
// is.
func writeBigQueryBytesLiteral(buf *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	for i := 0; i < len(s); {
		c := s[i]
		switch c {
		case '\'':
			buf.WriteString(`\'`)
			i++
			continue
		case '\\':
			buf.WriteString(`\\`)
			i++
			continue
		case '\n':
			buf.WriteString(`\n`)
			i++
			continue
		case '\r':
			buf.WriteString(`\r`)
			i++
			continue
		case '\t':
			buf.WriteString(`\t`)
			i++
			continue
		}
		if c >= utf8.RuneSelf {
			if r, size := utf8.DecodeRuneInString(s[i:]); r != utf8.RuneError || size > 1 {
				buf.WriteString(s[i : i+size])
				i += size
				continue
			}
		} else if c >= 0x20 && c != 0x7f {
			buf.WriteByte(c)
			i++
			continue
		}
		buf.WriteString(`\x`)
		buf.WriteByte(hexDigits[c>>4])
		buf.WriteByte(hexDigits[c&0xf])
		i++
	}
}

// altQuoteDelimiters picks the delimiters of an Oracle q'..' literal for text:
// the first of [], {}, (), <>, !!, # # whose closing delimiter followed by a
// quote does not occur in text. ok is false when text has a NUL or invalid
// UTF-8 (which a plain literal normalises) or no delimiter fits.
func altQuoteDelimiters(text string) (open, closer byte, ok bool) {
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return 0, 0, false
	}
	for _, d := range [...][2]byte{{'[', ']'}, {'{', '}'}, {'(', ')'}, {'<', '>'}, {'!', '!'}, {'#', '#'}} {
		if !strings.Contains(text, string(d[1])+"'") {
			return d[0], d[1], true
		}
	}
	return 0, 0, false
}

// writeEscapedEStringLiteral escapes s for a PostgreSQL E'..' literal.
func writeEscapedEStringLiteral(buf *bytes.Buffer, s string) {
	for _, r := range s {
		switch r {
		case '\'':
			buf.WriteString("''")
		case '\\':
			buf.WriteString(`\\`)
		case 0:
			// Three octal digits, so a following digit is not read as part
			// of the escape.
			buf.WriteString(`\000`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			buf.WriteRune(r)
		}
	}
}

// bigQueryRawPrefix reports whether prefix is a BigQuery raw string
// introducer: r (raw string) or rb / br (raw bytes), in any case.
func bigQueryRawPrefix(prefix string) (raw, isBytes bool) {
	switch len(prefix) {
	case 1:
		return prefix[0]|0x20 == 'r', false
	case 2:
		a, b := prefix[0]|0x20, prefix[1]|0x20
		ok := (a == 'r' && b == 'b') || (a == 'b' && b == 'r')
		return ok, ok
	}
	return false, false
}

// bigQueryRawFits reports whether text can stand between the delimiter
// quote (one character, or three when triple) of a raw string unchanged. A
// raw string keeps a backslash and the character after it, so \' does not
// close it, but a backslash may not end the text, a single-quoted body may
// not hold a line break, and a triple-quoted body may not end with the quote.
func bigQueryRawFits(text string, quote byte, triple bool) bool {
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\':
			if i+1 >= len(text) {
				return false
			}
			i++
		case c == 0:
			return false
		case !triple && (c == quote || c == '\n' || c == '\r'):
			return false
		case triple && c == quote && i+2 < len(text) && text[i+1] == quote && text[i+2] == quote:
			return false
		}
	}
	return !triple || text == "" || text[len(text)-1] != quote
}

// writeBigQueryRawString writes text as a BigQuery raw string (r'..', or
// rb'..' when isBytes, br'..' when bytesFirst too), picking the first delimiter among ' " \'\'\' and """
// that holds the text unchanged. A text no raw form can hold (it ends in a
// backslash, or has a NUL or invalid UTF-8) is written as an ordinary string
// or bytes literal with the same value instead.
func writeBigQueryRawString(buf *bytes.Buffer, text string, isBytes, bytesFirst bool) {
	if utf8.ValidString(text) {
		for _, d := range [...]struct {
			quote  byte
			triple bool
		}{{'\'', false}, {'"', false}, {'\'', true}, {'"', true}} {
			if !bigQueryRawFits(text, d.quote, d.triple) {
				continue
			}
			switch {
			case bytesFirst:
				buf.WriteString("br")
			case isBytes:
				buf.WriteString("rb")
			default:
				buf.WriteByte('r')
			}
			n := 1
			if d.triple {
				n = 3
			}
			for range n {
				buf.WriteByte(d.quote)
			}
			buf.WriteString(text)
			for range n {
				buf.WriteByte(d.quote)
			}
			return
		}
	}
	if isBytes {
		buf.WriteString("b'")
		writeBigQueryBytesLiteral(buf, text)
		buf.WriteByte('\'')
		return
	}
	buf.WriteByte('\'')
	for _, r := range text {
		switch r {
		case '\'':
			buf.WriteString(`\'`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case 0:
			buf.WriteString(`\0`)
		default:
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('\'')
}

// writeEscapedStringLiteralVariant escapes s like writeEscapedStringLiteral
// with two dialect variants. keepLines writes line feeds and carriage returns
// as they are: the backslash escape for them reads back as two characters
// under MySQL's NO_BACKSLASH_ESCAPES, the raw character is valid in both
// modes. backslashQuote writes an embedded quote as \' because BigQuery does
// not read a doubled quote. NUL and Ctrl-Z stay escaped: a raw NUL truncates
// the statement in C-string APIs and a raw Ctrl-Z ends a file on Windows.
func writeEscapedStringLiteralVariant(buf *bytes.Buffer, s string, keepLines, backslashQuote bool) {
	for _, r := range s {
		switch r {
		case '\'':
			if backslashQuote {
				buf.WriteString(`\'`)
			} else {
				buf.WriteString("''")
			}
		case '\\':
			buf.WriteString(`\\`)
		case '\x00':
			buf.WriteString(`\0`)
		case '\x1a':
			buf.WriteString(`\Z`)
		case '\n':
			if keepLines {
				buf.WriteByte('\n')
			} else {
				buf.WriteString(`\n`)
			}
		case '\r':
			if keepLines {
				buf.WriteByte('\r')
			} else {
				buf.WriteString(`\r`)
			}
		default:
			buf.WriteRune(r)
		}
	}
}

func writeMySQLDoubleQuotedString(buf *bytes.Buffer, text string, flags LiteralExtras) {
	buf.WriteByte('"')
	for _, r := range text {
		if flags.RawBackslash && r != '"' {
			buf.WriteRune(r)
			continue
		}
		switch r {
		case '"':
			buf.WriteString(`""`)
		case '\\':
			buf.WriteString(`\\`)
		case 0:
			buf.WriteString(`\0`)
		case '\x1a':
			buf.WriteString(`\Z`)
		case '\n':
			if flags.RawControl {
				buf.WriteByte('\n')
			} else {
				buf.WriteString(`\n`)
			}
		case '\r':
			if flags.RawControl {
				buf.WriteByte('\r')
			} else {
				buf.WriteString(`\r`)
			}
		default:
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}
