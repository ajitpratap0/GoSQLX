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

package lsp

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

type symbolKind string

const (
	tableKind symbolKind = "table"
	aliasKind symbolKind = "alias"
	cteKind   symbolKind = "cte"
)

type occurrence struct {
	start, end   int
	isDefinition bool
}
type symbol struct {
	kind           symbolKind
	name           string
	occurrences    []occurrence
	linked         bool
	implicitColumn bool // a PostgreSQL table function may export its alias as a column
	unsure         int  // first line on which rename might miss a reference
}

func (s *symbol) doubt(line int) {
	if s != nil && (s.unsure == 0 || line < s.unsure) {
		s.unsure = line
	}
}

type symbolToken struct {
	start, end, line int
	word             string // upper case for syntax, empty for delimited identifiers
	key              string // dialect-normalized identifier
	quote            byte
	path             string // schema prefix inside a BigQuery backtick pair
	close            int
	literal          bool
	skip             bool
	scope            *queryScope
	sym              *symbol
	def              bool
}

type symbolTable struct {
	content string
	d       keywords.SQLDialect
	tokens  []symbolToken
	symbols []*symbol
	ranges  [][2]int
	remote  map[string]*symbol
	// Each spelling initially gets a distinct table. Coalesce suffixes
	// only after all statements have contributed their qualified names.
	tables  map[string]*symbol
	longest map[string]string
	opaque  map[string]int
}

func (r *symbolTable) lookup(offset int) *symbol {
	for _, t := range r.tokens {
		if t.start > offset {
			break
		}
		if t.sym != nil && offset <= t.end {
			return t.sym
		}
	}
	return nil
}

func foldName(name string, q byte, d keywords.SQLDialect) string {
	switch d {
	case "clickhouse":
		return name
	case "postgresql":
		if q != 0 {
			return name
		}
		return strings.ToLower(name)
	case "oracle", "snowflake":
		if q != 0 {
			return name
		}
	}
	return strings.ToUpper(name)
}
func nameStart(c rune) bool { return c == '_' || unicode.IsLetter(c) }
func namePart(c rune) bool {
	return nameStart(c) || unicode.IsDigit(c) || c == '$' || unicode.IsMark(c)
}
func closing(q byte) byte {
	if q == '[' {
		return ']'
	}
	return q
}
func unquoteName(raw string, q byte) string {
	end := string(closing(q))
	return strings.ReplaceAll(raw[1:len(raw)-1], end+end, end)
}

// resolveSymbols keeps syntax recognition separate from binding. Statement
// and arm scans attach declarations to their tokens. A final source-order
// pass binds forward qualifiers and groups occurrences for navigation.
// No parser nodes or tokenizer pool entries escape the request.
func resolveSymbols(content string, d keywords.SQLDialect) *symbolTable {
	if usesDefaultPipeline(d) {
		d = "generic"
	}
	r := &symbolTable{content: content, d: d, tables: map[string]*symbol{}, longest: map[string]string{}, opaque: map[string]int{}}
	if !r.lex(content) {
		return &symbolTable{d: d}
	}
	r.statements()
	r.finish()
	return r
}

func (r *symbolTable) lex(content string) bool {
	z := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(z)
	if !usesDefaultPipeline(r.d) {
		z.SetDialect(r.d)
	}
	ts, err := z.TokenizeString(content)
	if err != nil {
		return false
	}
	lines := []int{0}
	for i, b := range content {
		if b == '\n' {
			lines = append(lines, i+1)
		}
	}
	r.tokens = make([]symbolToken, 0, len(ts))
	for _, v := range ts {
		if v.Token.Type == models.TokenTypeEOF {
			continue
		}
		if v.Start.Line < 1 || v.End.Line < 1 || v.Start.Line > len(lines) || v.End.Line > len(lines) {
			return false
		}
		a, b := lines[v.Start.Line-1]+v.Start.Column-1, lines[v.End.Line-1]+v.End.Column-1
		if a < 0 || b <= a || b > len(content) || len(r.tokens) > 0 && a < r.tokens[len(r.tokens)-1].end {
			return false
		}
		raw := content[a:b]
		if strings.HasPrefix(raw, "--") || strings.HasPrefix(raw, "/*") {
			continue
		}
		i := len(r.tokens)
		t := symbolToken{start: a, end: b, line: v.Start.Line}
		first, _ := utf8.DecodeRuneInString(raw)
		switch {
		case len(raw) >= 2 && (raw[0] == '"' || raw[0] == '`' || v.Token.Quote == '[') && raw[b-a-1] == closing(raw[0]):
			t.quote = raw[0]
			if t.quote == '`' && r.d == "bigquery" {
				if dot := strings.LastIndexByte(raw, '.'); dot > 0 {
					t.path = foldName(strings.ReplaceAll(raw[1:dot], ".", "\x00"), t.quote, r.d) + "\x00"
					t.start += dot + 1
					t.end--
					t.key = foldName(raw[dot+1:len(raw)-1], t.quote, r.d)
					break
				}
			}
			t.key = foldName(unquoteName(raw, t.quote), t.quote, r.d)
		case v.Token.Type == models.TokenTypeDollarQuotedString || v.Token.Type == models.TokenTypeNationalStringLiteral || v.Token.Type == models.TokenTypeEscapedStringLiteral || v.Token.Type == models.TokenTypeString || raw[0] == '\'' || v.Token.Quote == '\'':
			t.literal = true
			if v.Token.Type == models.TokenTypeDollarQuotedString {
				r.markOpaque(v.Token.Value, t.line)
			}
		case nameStart(first) || raw[0] == '#' && len(raw) > 1:
			if i > 0 && r.tokens[i-1].word == "#" && r.tokens[i-1].end == a {
				i--
				t.start--
				raw = content[t.start:b]
				r.tokens = r.tokens[:i]
			}
			t.word = strings.ToUpper(raw)
			// The tokenizer combines GROUP BY, ORDER BY and several JOIN forms.
			if strings.ContainsAny(t.word, " \r\n\t") {
				if strings.HasSuffix(t.word, "JOIN") {
					t.word = "JOIN"
				} else {
					t.word = strings.Fields(t.word)[0]
				}
				break
			}
			t.key = foldName(raw, 0, r.d)
		default:
			t.word = raw

		}
		r.tokens = append(r.tokens, t)
	}
	return true
}

func dynamicSQL(raw string) bool {
	for word := range strings.FieldsFuncSeq(raw, func(c rune) bool { return !namePart(c) }) {
		switch strings.ToUpper(word) {
		case "SELECT", "FROM", "JOIN", "UPDATE", "INSERT", "INTO", "DELETE", "MERGE", "TABLE", "VIEW", "TRUNCATE", "EXEC", "EXECUTE", "COPY", "REFERENCES":
			return true
		}
	}
	return false
}

func (r *symbolTable) markOpaque(raw string, line int) {
	// Preserve exact names containing spaces or punctuation in opaque
	// statements and quoted SQL bodies, as well as individual bare words.
	remember := func(name string) {
		k := strings.ToUpper(name)
		if r.opaque[k] == 0 || line < r.opaque[k] {
			r.opaque[k] = line
		}
	}
	remember(raw)
	for row := range strings.SplitSeq(raw, "\n") {
		for i := 0; i < len(row); i++ {
			q := row[i]
			if q != '"' && q != '[' && q != '`' {
				continue
			}
			j := i + 1
			for j < len(row) {
				if row[j] == closing(q) {
					if j+1 == len(row) || row[j+1] != closing(q) {
						remember(unquoteName(row[i:j+1], q))
						break
					}
					j++
				}
				j++
			}
			i = j
		}

		for name := range strings.FieldsFuncSeq(row, func(c rune) bool { return !namePart(c) && c != '#' || c == '$' }) {
			remember(name)
		}
		line++
	}
}

func (r *symbolTable) word(i int) string {
	if i < 0 || i >= len(r.tokens) {
		return ""
	}
	return r.tokens[i].word
}
func (r *symbolTable) next(i int) int {
	if r.word(i) == "(" {
		return r.tokens[i].close + 1
	}
	return i + 1
}
func (r *symbolTable) is(i int, words ...string) bool {
	w := r.word(i)
	for _, v := range words {
		if w == v {
			return true
		}
	}
	return false
}

// Balance each batch separately. An incomplete edit cannot pair with a
// parenthesis in a later statement, or disable navigation in that statement.
func (r *symbolTable) statements() {
	start := 0
	var stack []int
	invalid := false
	for i := 0; i <= len(r.tokens); i++ {
		switch r.word(i) {
		case "(":
			if len(stack) == 500 {
				invalid = true
			} else {
				stack = append(stack, i)
			}
		case ")":
			if len(stack) == 0 {
				invalid = true
			} else {
				r.tokens[stack[len(stack)-1]].close = i
				stack = stack[:len(stack)-1]
			}
		case "GO":
			if r.d != "generic" && r.d != "sqlserver" || i > 0 && r.tokens[i-1].line == r.tokens[i].line || i+1 < len(r.tokens) && r.tokens[i+1].line == r.tokens[i].line {
				continue
			}
			fallthrough
		case ";", "":
			if i < len(r.tokens) && r.word(i) == "" {
				continue
			}
			if invalid || len(stack) > 0 {
				for _, t := range r.tokens[start:i] {
					if t.key != "" {
						r.markOpaque(t.key, t.line)
					}
					if t.literal {
						r.markOpaque(r.content[t.start:t.end], t.line)
					}
				}
			} else {
				r.batch(start, i)
			}
			start = i + 1
			stack = stack[:0]
			invalid = false
		}
	}
}

func (r *symbolTable) statement(start, end int) {
	if start >= end {
		return
	}
	r.ranges = append(r.ranges, [2]int{start, end})
	r.query(start, end, nil, nil)
}

func (r *symbolTable) batch(start, end int) {
	if r.d != "sqlserver" {
		r.statement(start, end)
		return
	}
	verb := ""
	trigger := false
	for i := start; i < end; i = r.next(i) {
		w := r.word(i)
		if w == "TRIGGER" && (verb == "CREATE" || verb == "ALTER") {
			trigger = true
		}
		if w == "IF" && r.is(i+1, "EXISTS", "NOT") && r.is(i-1, "TABLE", "VIEW", "INDEX", "TRIGGER") {
			continue
		}
		if !r.is(i, "BEGIN", "COMMIT", "ROLLBACK", "DENY", "REVOKE", "SELECT", "UPDATE", "DELETE", "INSERT", "MERGE", "CREATE", "DROP", "ALTER", "TRUNCATE", "EXEC", "EXECUTE", "GRANT", "DECLARE", "PRINT", "USE", "IF", "WHILE", "RETURN", "SET") {
			continue
		}
		privilegeList := (verb == "GRANT" || verb == "DENY" || verb == "REVOKE") && r.is(i-1, "GRANT", "DENY", "REVOKE", ",")
		clause := r.is(i-1, "FOR", "THEN", "DO", "UNION", "EXCEPT", "INTERSECT", "ALL", "KEY", "OR") ||
			r.is(i-1, "AS") && w != "RETURN" || // AS RETURN starts the body of an inline function
			r.is(i-1, "ON") && r.is(i, "UPDATE", "DELETE") || w == "SET" && (verb == "MERGE" || verb == "UPDATE")
		if trigger || privilegeList || clause {
			continue
		}
		if verb != "" && !(w == "SELECT" && verb == "INSERT") {
			r.statement(start, i)
			start = i
		}
		verb = w
	}
	r.statement(start, end)
}
