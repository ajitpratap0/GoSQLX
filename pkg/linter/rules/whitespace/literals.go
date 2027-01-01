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

package whitespace

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// delimiters open a string literal or a quoted identifier.
const delimiters = "'\"`[$"

// literals walks the string literals and quoted identifiers of one source
// text. Their whitespace is part of their value, so no rule may change it.
//
// It reads the tokens as the caller moves forward, so the offsets passed to
// its methods must not decrease, and it does not allocate. The zero value
// holds no literal.
type literals struct {
	sql  string
	toks []models.TokenWithSpan
	// line is the 1-based line that starts at byte lineStart.
	line, lineStart int
	// start and end are the byte range of the current literal.
	start, end int
}

// findLiterals returns the literals of sql, using toks when they are the
// tokens of sql and tokenizing otherwise. ok is false when sql does not
// tokenize, so that the literals are unknown.
func findLiterals(sql string, toks []models.TokenWithSpan, dialect sqlkeywords.SQLDialect, host models.HostSyntax) (found literals, ok bool) {
	if !strings.ContainsAny(sql, delimiters) {
		return literals{}, true
	}
	if toks == nil {
		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)
		if dialect != "" && dialect != sqlkeywords.DialectUnknown {
			tkz.SetDialect(dialect)
		}
		tkz.SetHostSyntax(host)
		var err error
		if toks, err = tkz.TokenizeString(sql); err != nil {
			return literals{}, false
		}
	}
	return literals{sql: sql, toks: toks, line: 1}, true
}

// offset returns the byte offset of loc, which must not be on a line before
// that of the last call.
func (l *literals) offset(loc models.Location) (int, bool) {
	for l.line < loc.Line {
		i := strings.IndexByte(l.sql[l.lineStart:], '\n')
		if i < 0 {
			return 0, false
		}
		l.lineStart += i + 1
		l.line++
	}
	off := l.lineStart + loc.Column - 1
	return off, loc.Line == l.line && loc.Column >= 1 && off <= len(l.sql)
}

// seek makes the current literal the first one that ends after off, if any.
func (l *literals) seek(off int) {
	for l.end <= off && len(l.toks) > 0 {
		tok := &l.toks[0]
		l.toks = l.toks[1:]
		from, ok := l.offset(tok.Start)
		if !ok {
			continue
		}
		to, ok := l.offset(tok.End)
		if ok && from < to && isLiteral(l.sql[from:to]) {
			l.start, l.end = from, to
		}
	}
}

// openAt returns the number of bytes from off to the end of the literal that
// off is inside, or 0. The opening delimiter itself is not inside.
func (l *literals) openAt(off int) int {
	l.seek(off)
	if l.start < off && off < l.end {
		return l.end - off
	}
	return 0
}

// inside reports whether the byte at off is part of a literal that opened
// before it.
func (l *literals) inside(off int) bool { return l.openAt(off) > 0 }

// isLiteral reports whether the source text of a token is delimited, possibly
// after a prefix such as N'..' or X'..'. A compound keyword (ORDER  BY) is
// not.
func isLiteral(text string) bool {
	i := 0
	for i < len(text) && (text[i]|0x20 >= 'a' && text[i]|0x20 <= 'z' || text[i] == '&' || text[i] == '_') {
		i++
	}
	return i < len(text) && strings.IndexByte(delimiters, text[i]) >= 0
}
