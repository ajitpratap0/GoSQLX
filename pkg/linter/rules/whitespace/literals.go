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
	"sort"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqlkeywords "github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

// delimiters open a string literal or a quoted identifier.
const delimiters = "'\"`[$"

// literal is the byte range [start, end) of a string literal or a quoted
// identifier. Its whitespace is part of its value, so no rule may change it.
type literal struct{ start, end int }

// literals are the literal ranges of one source text, in source order.
type literals []literal

// inside reports whether the byte at off is part of a literal that opened
// before it. The opening delimiter itself is not inside.
func (l literals) inside(off int) bool {
	i := sort.Search(len(l), func(i int) bool { return l[i].end > off })
	return i < len(l) && l[i].start < off
}

// findLiterals returns the literals of sql, using toks when they are the
// tokens of sql and tokenizing otherwise. ok is false when sql does not
// tokenize, so that the literals are unknown.
func findLiterals(sql string, toks []models.TokenWithSpan, dialect sqlkeywords.SQLDialect) (literals, bool) {
	if !strings.ContainsAny(sql, delimiters) {
		return nil, true
	}
	if toks == nil {
		tkz := tokenizer.GetTokenizer()
		defer tokenizer.PutTokenizer(tkz)
		if dialect != "" && dialect != sqlkeywords.DialectUnknown {
			tkz.SetDialect(dialect)
		}
		var err error
		if toks, err = tkz.TokenizeString(sql); err != nil {
			return nil, false
		}
	}

	lineStarts := []int{0}
	for i := 0; i < len(sql); i++ {
		if sql[i] == '\n' {
			lineStarts = append(lineStarts, i+1)
		}
	}
	offset := func(loc models.Location) (int, bool) {
		if loc.Line < 1 || loc.Line > len(lineStarts) || loc.Column < 1 {
			return 0, false
		}
		off := lineStarts[loc.Line-1] + loc.Column - 1
		return off, off <= len(sql)
	}

	var found literals
	for i := range toks {
		from, ok := offset(toks[i].Start)
		to, ok2 := offset(toks[i].End)
		if ok && ok2 && from < to && isLiteral(sql[from:to]) {
			found = append(found, literal{from, to})
		}
	}
	return found, true
}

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

// openAt returns the number of bytes from off to the end of the literal that
// off is inside, or 0.
func (l literals) openAt(off int) int {
	i := sort.Search(len(l), func(i int) bool { return l[i].end > off })
	if i < len(l) && l[i].start < off {
		return l[i].end - off
	}
	return 0
}
