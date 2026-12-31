// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package tokenizer

import (
	"strings"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// SetHostSyntax selects the notations of the surrounding program that are
// read in addition to the dialect (see models.HostSyntax). Like the dialect,
// the setting survives Tokenize calls and PutTokenizer clears it.
func (t *Tokenizer) SetHostSyntax(h models.HostSyntax) {
	t.host = h
}

// HostSyntax returns the setting of SetHostSyntax.
func (t *Tokenizer) HostSyntax() models.HostSyntax {
	return t.host
}

// readHostParam reads the application parameter that starts at the current
// '?', ':' or '%', and reports whether there was one. The bytes before it
// decide, as the drivers do: after an operand the same characters are an
// operator (a % b, data ? 'key'), an array slice (a[1:n]) or a path (v:a).
func (t *Tokenizer) readHostParam(out *models.Token) bool {
	at := t.pos.Index
	end := hostParamEnd(t.src, at)
	if end == 0 {
		return false
	}
	typ := models.TokenTypePlaceholder
	if t.src[at:end] == "%%" {
		typ = models.TokenTypeMod
	} else if !t.hostParamStarts(at) {
		return false
	}
	for t.pos.Index < end {
		r, size := utf8.DecodeRune(t.input[t.pos.Index:])
		t.pos.AdvanceRune(r, size)
	}
	*out = models.Token{Type: typ, Value: t.src[at:end], Long: typ == models.TokenTypePlaceholder}
	return true
}

// hostParamEnd returns the end of the text at src[at:] that is spelled like
// an application parameter (or the %% operator), or 0.
func hostParamEnd(src string, at int) int {
	i := at + 1
	switch src[at] {
	case '?':
		for i < len(src) && isDigitByte(src[i]) {
			i++
		}
		return i
	case ':':
		if i < len(src) && isDigitByte(src[i]) {
			for i < len(src) && isDigitByte(src[i]) {
				i++
			}
		} else {
			for i < len(src) && isNameByte(src[i]) {
				i++
			}
		}
		if i == at+1 || i < len(src) && isNameByte(src[i]) {
			return 0
		}
		return i
	case '%':
		if i < len(src) && src[i] == '%' {
			return i + 1
		}
		if i < len(src) && src[i] == '(' {
			n := strings.IndexAny(src[i:], ")\n")
			if n < 2 || src[i+n] != ')' {
				return 0
			}
			i += n + 1
		}
		if i < len(src) && (src[i] == 's' || src[i] == 'b' || src[i] == 't') &&
			(i+1 == len(src) || !isNameByte(src[i+1])) {
			return i + 1
		}
	}
	return 0
}

// hostParamStarts reports whether an operand can start at offset at, going by
// the source before it.
func (t *Tokenizer) hostParamStarts(at int) bool {
	src := t.src
	i := t.skipTriviaBack(at)
	if i == 0 {
		return true
	}
	switch c := src[i-1]; {
	case c == ')', c == ']', c == '}', c == '\'', c == '"', c == '`':
		return false
	case c == '[' && src[at] == ':':
		// a[:n] is a slice without a lower bound; [:n] and ARRAY[:n] hold
		// an element.
		w := wordStart(src, i-1)
		if w == i-1 {
			return w == 0 || src[w-1] != ')' && src[w-1] != ']' && src[w-1] != '"' && src[w-1] != '`'
		}
		return strings.EqualFold(src[w:i-1], "ARRAY")
	case !isNameByte(c):
		return true
	}

	w := wordStart(src, i)
	if isDigitByte(src[w]) || w > 0 && strings.IndexByte(".:@$?%#", src[w-1]) >= 0 {
		// A number, the last part of a qualified name, or a parameter.
		return false
	}
	word := src[w:i]
	if src[at] != '?' {
		if i == at {
			return false // v:a, a%s
		}
		if src[at] == '%' || t.dialect != keywords.DialectSnowflake && t.dialect != keywords.DialectClickHouse {
			return true
		}
		// v :a is a path in Snowflake, and c ? x :y a conditional in
		// ClickHouse, so there only a keyword puts the bind first.
	}
	if hostOperandWord(word) {
		return true
	}
	if strings.EqualFold(word, "FIRST") || strings.EqualFold(word, "NEXT") {
		j := t.skipTriviaBack(w)
		return strings.EqualFold(src[wordStart(src, j):j], "FETCH")
	}
	return false
}

// hostOperandWord reports whether an expression follows the keyword word.
// data ? 'key' uses the ? operator of PostgreSQL, so a word that is likely a
// column name is not one of them.
func hostOperandWord(word string) bool {
	for _, w := range operandStartWords {
		if strings.EqualFold(word, w) {
			return true
		}
	}
	for _, w := range hostOperandWords {
		if strings.EqualFold(word, w) {
			return true
		}
	}
	return false
}

// hostOperandWords adds the words that operandStartWords leaves out because a
// Snowflake column can have their name.
var hostOperandWords = [...]string{
	"INTERVAL", "VALUES", "TOP", "RLIKE", "REGEXP", "ESCAPE", "TO", "ANY", "SOME",
	"RETURNING", "USING", "DIV", "MOD", "XOR", "IS", "SET", "QUALIFY", "PREWHERE",
	"RETURN", "GLOB", "BOTH", "LEADING", "TRAILING", "ROWS", "RANGE", "ZONE",
}

// skipTriviaBack returns the end of the code before offset i, stepping back
// over whitespace and the comments captured so far.
func (t *Tokenizer) skipTriviaBack(i int) int {
	k := len(t.Comments) - 1
	for {
		i = len(strings.TrimRight(t.src[:i], " \t\r\n\f\v"))
		for k >= 0 && t.offsetOf(t.Comments[k].Start) >= i {
			k--
		}
		if k < 0 || t.offsetOf(t.Comments[k].End) < i {
			return i
		}
		i = t.offsetOf(t.Comments[k].Start)
	}
}

// offsetOf is the byte offset of a location in the current input.
func (t *Tokenizer) offsetOf(l models.Location) int {
	if l.Line < 1 || l.Line > len(t.lineStarts) {
		return 0
	}
	return t.lineStarts[l.Line-1] + l.Column - 1
}

// wordStart returns the start of the word that ends at offset end.
func wordStart(src string, end int) int {
	for end > 0 && isNameByte(src[end-1]) {
		end--
	}
	return end
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

// isNameByte reports a byte of an unquoted name; the bytes of a non-ASCII
// letter count.
func isNameByte(c byte) bool {
	return c == '_' || isDigitByte(c) || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= utf8.RuneSelf
}
