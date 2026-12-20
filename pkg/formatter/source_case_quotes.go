// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package formatter

import (
	"github.com/ajitpratap0/GoSQLX/internal/spellgate"
	"github.com/ajitpratap0/GoSQLX/internal/tokhook"
	"github.com/ajitpratap0/GoSQLX/internal/tokscratch"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// sourceQuotesKept reports whether out, the SQL rendered in dialect (a
// resolved dialect name) from the source tokens src, whose string literals
// and delimited tokens c counts (spellgate.Certificate), writes back the
// quoting of the source: read with the dialect's tokenizer, out holds the
// string literals and delimited tokens of src in the same order, each of the
// same kind with the same value, except that a delimited source name may
// come out bare when it is still a name bare (not a keyword: "TO" or `MAX`
// written TO or MAX).
//
// RestoreSourceCase pairs the n-th occurrence of a word in out with the n-th
// in the source, counting delimited names and bare names as occurrences and
// strings and keywords as none, so a string the renderer writes as a word
// or the reverse, a word it delimits (a MariaDB table named ROW, written
// `ROW`) or a delimited name it writes as a keyword adds or drops an
// occurrence and shifts the pairing. A parse that certifies its spellings
// (see internal/spellgate) holds only when this is true.
//
// out is tokenized only when it has a quote, a delimiter or a comment, and
// only the part from the first to the last of them (quotedTextSpan), with a
// pooled tokenizer.
func sourceQuotesKept(out string, src []models.TokenWithSpan, dialect string, c spellgate.Certificate) bool {
	from, to := quotedTextSpan(out)
	if from < 0 {
		// No string, delimited word or comment in out.
		if c.Literals > 0 {
			return false
		}
		if c.Delimited > 0 {
			for i := range src {
				if sourceDelimiter(&src[i]) != 0 && !writtenBareAsName(src, i, dialect) {
					return false
				}
			}
		}
		return true
	}
	tkz := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tkz)
	tkz.KeepExecutableComments(true)
	if dialect != "" {
		tkz.SetDialect(keywords.SQLDialect(dialect))
	}
	toks, err := tokscratch.String(tkz, out[from:to])
	if err != nil {
		return false
	}
	// k is the next source token to match; lits and delims count the source
	// literals and delimited tokens not yet matched or skipped. The parse
	// counts them as quotedKind classifies them (TestCertificateCountsQuotedKind),
	// so when both reach zero no source token is left to check.
	k, lits, delims := 0, c.Literals, c.Delimited
	for j := range toks {
		o := &toks[j]
		oKind := quotedKind(o)
		if oKind == 0 {
			continue
		}
		for {
			for k < len(src) && quotedKind(&src[k]) == 0 {
				k++
			}
			if k >= len(src) {
				return false
			}
			sKind := quotedKind(&src[k])
			if sKind == kindLiteral {
				lits--
			} else {
				delims--
			}
			if sKind == oKind && sameQuoted(&src[k], o, sKind) {
				k++
				break
			}
			if sKind != kindDelimited || !writtenBareAsName(src, k, dialect) {
				return false
			}
			k++
		}
	}
	if lits == 0 && delims == 0 {
		return true
	}
	for ; k < len(src); k++ {
		switch quotedKind(&src[k]) {
		case kindLiteral:
			return false
		case kindDelimited:
			if !writtenBareAsName(src, k, dialect) {
				return false
			}
		}
	}
	return true
}

// The kinds of quoted token sourceQuotesKept matches (quotedKind).
const (
	kindLiteral   = 1 // a string literal
	kindDelimited = 2 // a delimited name or double-quoted or backquoted string
)

// quotedKind returns the kind of quoted token tw is, or 0.
func quotedKind(tw *models.TokenWithSpan) int {
	t := &tw.Token
	switch {
	case t.Quote == '"' || t.Quote == '`' || t.Quote == '[':
		return kindDelimited
	case t.Type >= models.TokenRangeStringStart && t.Type < models.TokenRangeStringEnd:
		return kindLiteral
	case t.Quote == 0 && t.Type == models.TokenTypeIdentifier && sourceDelimiter(tw) != 0:
		return kindDelimited // backquotes the tokenizer dropped
	}
	return 0
}

// sameQuoted reports whether the quoted tokens a and b, both of kind, are the
// same: the same value for a literal (its spelling may change, a dollar-quoted
// string written in single quotes: no literal is a name occurrence), the same
// delimiter and value for a delimited token.
func sameQuoted(a, b *models.TokenWithSpan, kind int) bool {
	if a.Token.Value != b.Token.Value {
		return false
	}
	return kind == kindLiteral || sourceDelimiter(a) == sourceDelimiter(b)
}

// quoteOpeners are the bytes that can start a string, a delimited word or a
// comment in some dialect ('-' and '/' only as "--" and "/*"), and
// quoteClosers those that can end one ("*/" for a block comment; a line
// comment ends with its line, see quotedTextSpan).
var quoteOpeners, quoteClosers = func() (open, close [256]bool) {
	for _, c := range []byte("'\"`[$#-/") {
		open[c] = true
	}
	for _, c := range []byte("'\"`]$#-/") {
		close[c] = true
	}
	return
}()

// quotedTextSpan returns the part of out sourceQuotesKept tokenizes, out[from:to]:
// from the start of the whitespace-separated run holding the first byte that
// can open a string, a delimited word or a comment in some dialect, to the
// end of the run holding the last byte that can close one, or from = -1 when
// out has no opener. Nothing outside it is inside a string, delimited word
// or comment, and it starts and ends at token boundaries. (A line comment
// cut at the end of its run is still a comment, of text with no quote; a
// cut that splits a block comment fails to tokenize, which fails closed.)
func quotedTextSpan(out string) (from, to int) {
	from = -1
	for i := 0; i < len(out); i++ {
		c := out[i]
		if !quoteOpeners[c] {
			continue
		}
		if (c == '-' || c == '/') && (i+1 >= len(out) || out[i+1] != '-' && c == '-' || out[i+1] != '*' && c == '/') {
			continue
		}
		from = i
		break
	}
	if from < 0 {
		return -1, 0
	}
	to = from + 1
	for i := len(out) - 1; i > from; i-- {
		c := out[i]
		if !quoteClosers[c] {
			continue
		}
		if c == '-' && out[i-1] != '-' || c == '/' && out[i-1] != '*' {
			continue
		}
		to = i + 1
		break
	}
	for from > 0 && !isSpaceByte(out[from-1]) {
		from--
	}
	for to < len(out) && !isSpaceByte(out[to]) {
		to++
	}
	return from, to
}

// isSpaceByte reports whether c is ASCII white space.
func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\n' || c == '\t' || c == '\r' || c == '\f' || c == '\v'
}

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

func init() {
	spellgate.QuotesKept = sourceQuotesKept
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
