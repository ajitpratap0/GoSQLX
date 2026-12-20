// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/internal/tokhook"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// sourceQuotesKept reports whether out, the SQL rendered in dialect from the
// source tokens src, whose string literals and delimited tokens c counts
// (spellgate.Certificate), writes back the quoting of the source:
//
//   - one single-quoted string for each string literal of the source, so no
//     string the parser read as a syntax word comes out as a bare word
//     (EXTRACT('DAY' FROM x)) and no word comes out as a string;
//   - its delimited words ('"', '`' or brackets) are the delimited tokens of
//     the source, with the same delimiter and in the same order, so no word
//     the source wrote bare comes out delimited (a table named ROW in
//     MariaDB, written `ROW`; a ClickHouse function named LIKE, written
//     "LIKE");
//   - and a delimited source token it writes bare is a name, not a string,
//     and comes out as a name, not as a keyword ("TO" or `MAX` read as a
//     syntax word, written TO or MAX).
//
// RestoreSourceCase pairs the n-th occurrence of a word in out with the n-th
// in the source, counting delimited names and bare names as occurrences and
// strings and keywords as none, so any of these adds or drops an occurrence
// and shifts the pairing. A parse that certifies its spellings (see
// internal/spellgate) holds only when this is true; out of order delimited
// words only fail closed. It does not allocate unless a delimited source
// token comes out bare.
func sourceQuotesKept(out string, src []models.TokenWithSpan, dialect string, c spellgate.Certificate) bool {
	brackets := dialect == string(keywords.DialectSQLServer) || dialect == string(keywords.DialectSQLite)
	backslash := dialect == string(keywords.DialectMySQL) || dialect == string(keywords.DialectMariaDB)
	oracle := dialect == string(keywords.DialectOracle)
	// c counts the source literals and delimited tokens. The delimited
	// tokens, which the scan of out matches in order, are only looked up
	// when there are some (on the stack unless there are many).
	literals := c.Literals
	var buf [64]int32
	delimited := buf[:0]
	if c.Delimited > 0 {
		for i := range src {
			if sourceDelimiter(&src[i]) != 0 {
				delimited = append(delimited, int32(i))
			}
		}
	} else if literals == 0 && strings.IndexByte(out, '\'') < 0 &&
		strings.IndexByte(out, '"') < 0 && strings.IndexByte(out, '`') < 0 &&
		(!brackets || strings.IndexByte(out, '[') < 0) {
		return true
	}
	next := 0 // the first delimited source token not yet matched or skipped
	for i := 0; i < len(out); {
		c := out[i]
		if !quoteScanStops[c] {
			i++
			continue
		}
		switch {
		case c == '\'':
			literals--
			if oracle && i > 0 && out[i-1]|0x20 == 'q' && i+1 < len(out) {
				// An Oracle q'<d>...<d>' string, which may hold quotes.
				end := indexFrom(out, string(qQuoteCloser(out[i+1]))+"'", i+2)
				if end < 0 {
					return false
				}
				i = end + 2
				continue
			}
			// '' is a quote inside the string, and so is \' where the
			// dialect has backslash escapes (a stray one only makes the
			// scan restore).
			i++
			for i < len(out) {
				if out[i] == '\\' && backslash {
					i += 2
					continue
				}
				if out[i] == '\'' {
					if i+1 < len(out) && out[i+1] == '\'' {
						i += 2
						continue
					}
					break
				}
				i++
			}
			if i >= len(out) {
				return false
			}
			i++
		case c == '-' && i+1 < len(out) && out[i+1] == '-', c == '#' && backslash:
			for i < len(out) && out[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			end := indexFrom(out, "*/", i+2)
			if end < 0 {
				return false
			}
			i = end + 2
		case c == '"' || c == '`' || c == '[' && brackets:
			closer := c
			if c == '[' {
				closer = ']'
			}
			j := i + 1
			for ; j < len(out); j++ {
				if out[j] == closer {
					if j+1 < len(out) && out[j+1] == closer {
						j++
						continue
					}
					break
				}
			}
			if j >= len(out) {
				return false
			}
			matched := false
			for ; next < len(delimited) && !matched; next++ {
				k := int(delimited[next])
				switch {
				case sourceDelimiter(&src[k]) == rune(c) && delimitedEquals(out[i+1:j], closer, src[k].Token.Value):
					matched = true
				case !writtenBareAsName(src, k, dialect):
					return false
				}
			}
			if !matched {
				return false
			}
			i = j + 1
		default:
			i++
		}
	}
	for ; next < len(delimited); next++ {
		if !writtenBareAsName(src, int(delimited[next]), dialect) {
			return false
		}
	}
	return literals == 0
}

// quoteScanStops are the bytes sourceQuotesKept looks at in out: quotes,
// delimiters and the starts of comments. Every other byte is skipped.
var quoteScanStops = [256]bool{'\'': true, '"': true, '`': true, '[': true, '-': true, '/': true, '#': true}

// sourceDelimiter returns the delimiter of a delimited source token ('"',
// '`' or '['), or 0. An identifier whose backquotes the tokenizer dropped
// without recording a quote (it spans more of the source than its value)
// counts as backquoted.
func sourceDelimiter(tw *models.TokenWithSpan) rune {
	t := &tw.Token
	switch t.Quote {
	case '"', '`', '[':
		return t.Quote
	case 0:
		if t.Type == models.TokenTypeIdentifier && t.Value != "" &&
			(tw.Start.Line != tw.End.Line || tw.End.Column-tw.Start.Column != len(t.Value)) {
			return '`'
		}
	}
	return 0
}

// writtenBareAsName reports whether the delimited source token src[i] may come
// out bare: it is a name, and written bare it is still one name occurrence
// in dialect.
func writtenBareAsName(src []models.TokenWithSpan, i int, dialect string) bool {
	return nameShape(src, i) && !bareIsKeyword(src[i].Token.Value, dialect)
}

// delimitedEquals reports whether raw, the text between a delimiter and its
// closer (a doubled closer standing for one), is value.
func delimitedEquals(raw string, closer byte, value string) bool {
	k := 0
	for j := 0; j < len(raw); j++ {
		if raw[j] == closer {
			j++ // a doubled closer: the scan of out ends at a single one
		}
		if k >= len(value) || value[k] != raw[j] {
			return false
		}
		k++
	}
	return k == len(value)
}

func init() {
	spellgate.QuotesKept = sourceQuotesKept
}

// qQuoteCloser returns the closing delimiter of an Oracle q'<open>...' string.
func qQuoteCloser(open byte) byte {
	switch open {
	case '[':
		return ']'
	case '{':
		return '}'
	case '(':
		return ')'
	case '<':
		return '>'
	}
	return open
}

// indexFrom returns the index of sub in s at or after from, or -1.
func indexFrom(s, sub string, from int) int {
	for i := from; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// bareIsKeyword reports whether name, written bare, is not one name
// occurrence for RestoreSourceCase in dialect: it lexes as a keyword, or not
// as a single word.
func bareIsKeyword(name, dialect string) bool {
	if plainWord(name) && tokhook.WordType != nil {
		typ := tokhook.WordType(name)
		if typ.IsKeyword() {
			return true
		}
		return typ == models.TokenTypeNumber || typ >= models.TokenRangeStringStart && typ < models.TokenRangeStringEnd
	}
	return bareIsKeywordLexed(name, dialect)
}

// bareIsKeywordLexed is bareIsKeyword by tokenizing name in dialect.
func bareIsKeywordLexed(name, dialect string) bool {
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	if d, err := keywords.ResolveDialect(dialect); err == nil && d != "" {
		tkz.SetDialect(d)
	}
	toks, err := tokscratch.String(tkz, name)
	if err != nil {
		return true
	}
	n := 0
	for i := range toks {
		if toks[i].Token.Type == models.TokenTypeEOF {
			continue
		}
		n++
	}
	return n != 1 || !nameOccurrence(toks, 0)
}

// plainWord reports whether name is an ASCII word of letters, digits and
// '_' that starts with a letter or '_' and has a letter: one word token in
// every dialect, whose type tokhook.WordType gives without tokenizing.
func plainWord(name string) bool {
	letter := false
	for i := 0; i < len(name); i++ {
		switch c := name[i] | 0x20; {
		case c >= 'a' && c <= 'z':
			letter = true
		case name[i] == '_':
		case name[i] >= '0' && name[i] <= '9' && i > 0:
		default:
			return false
		}
	}
	return letter
}
