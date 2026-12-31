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

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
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
		clause := r.is(i-1, "FOR", "THEN", "DO", "UNION", "EXCEPT", "INTERSECT", "ALL", "AS", "KEY", "OR") ||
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

// A list is populated incrementally while visiting bodies. A nested WITH
// gets its own map, so lookup depth is bounded by parenthesis depth.
type cteScope struct {
	parent *cteScope
	names  map[string]*symbol
}
type queryScope struct {
	parent    *queryScope
	exposed   map[string]*symbol
	paths     qualifierNode
	ambiguous map[string][]*symbol
}

// A trie avoids repeatedly hashing every prefix of a long dotted name.
type qualifierNode struct {
	children map[string]*qualifierNode
	bound    bool
	sym      *symbol
}

func (s *queryScope) expose(key string, sym *symbol, line int) {
	if strings.ContainsRune(key, 0) {
		n := &s.paths
		for part := range strings.SplitSeq(key, "\x00") {
			if n.children == nil {
				n.children = map[string]*qualifierNode{}
			}
			if n.children[part] == nil {
				n.children[part] = &qualifierNode{}
			}
			n = n.children[part]
		}
		if n.bound {
			n.sym.doubt(line)
			sym.doubt(line)
			n.sym = nil
		} else {
			n.bound = true
			n.sym = sym
		}
		return
	}
	if prev, ok := s.exposed[key]; ok {
		// Two schemas can legitimately expose the same short name. Only
		// an actual short reference makes those bindings unsafe.
		if sym.kind == tableKind && (prev != nil && prev.kind == tableKind || len(s.ambiguous[key]) > 0) {
			if s.ambiguous == nil {
				s.ambiguous = map[string][]*symbol{}
			}
			if prev != nil {
				s.ambiguous[key] = append(s.ambiguous[key], prev)
			}
			s.ambiguous[key] = append(s.ambiguous[key], sym)
			s.exposed[key] = nil
			return
		}
		s.doubtAmbiguous(key, line)
		prev.doubt(line)
		sym.doubt(line)
		s.exposed[key] = nil
	} else {
		s.exposed[key] = sym
	}
}

func (s *queryScope) doubtAmbiguous(key string, line int) {
	for _, sym := range s.ambiguous[key] {
		sym.doubt(line)
	}
	delete(s.ambiguous, key)
}

func (r *symbolTable) declare(i int, kind symbolKind) *symbol {
	t := &r.tokens[i]
	t.sym = &symbol{kind: kind, name: t.key}
	t.def = true
	return t.sym
}

func (r *symbolTable) with(i, end int, parent *queryScope, outer *cteScope) (int, *cteScope) {
	type body struct{ index, open, scalarEnd int }
	var bodies []body
	rec := r.is(i+1, "RECURSIVE")
	j := i + 1
	if rec {
		j++
	}
	for j < end {
		// ClickHouse interleaves "expression AS value" and "name AS
		// (query)". A scalar contributes no relation alias, but its
		// subqueries see the preceding CTEs in the same list.
		if r.d == "clickhouse" {
			as := j
			for as < end && !r.is(as, "AS", ",", "SELECT") {
				as = r.next(as)
			}
			if as+1 < end && r.is(as, "AS") && r.tokens[as+1].key != "" && !r.is(as+1, "NOT", "MATERIALIZED") {
				bodies = append(bodies, body{index: -1, open: j, scalarEnd: as})
				j = as + 2
				if !r.is(j, ",") {
					break
				}
				j++
				continue
			}
		}
		if r.tokens[j].key == "" {
			break
		}
		name := j
		j++
		if r.is(j, "(") {
			j = r.next(j)
		}
		if !r.is(j, "AS") {
			break
		}
		j++
		if r.is(j, "NOT") {
			j++
		}
		if r.is(j, "MATERIALIZED") {
			j++
		}
		if !r.is(j, "(") {
			break
		}
		bodies = append(bodies, body{index: name, open: j})
		j = r.next(j)
		// SEARCH and CYCLE belong to the preceding recursive CTE. Commas
		// before SET separate columns, not entries in the WITH list.
		for r.is(j, "SEARCH", "CYCLE") {
			for j < end && !r.is(j, "SET", "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE") {
				j = r.next(j)
			}
			if !r.is(j, "SET") {
				break
			}
			j += 2
			if r.is(j, "TO") {
				j = r.next(j + 1)
				if r.is(j, "DEFAULT") {
					j = r.next(j + 1)
				}
			}
			if r.is(j, "USING") {
				j += 2
			}
		}
		if !r.is(j, ",") {
			break
		}
		j++
	}
	if len(bodies) == 0 {
		return i, outer
	}
	scope := &cteScope{outer, map[string]*symbol{}}
	add := func(index int) {
		sym := r.declare(index, cteKind)
		if other := scope.names[sym.name]; other != nil {
			other.doubt(r.tokens[index].line)
			sym.doubt(r.tokens[index].line)
		}
		scope.names[sym.name] = sym
	}
	all := r.d == "sqlite" || rec && (r.d == "generic" || r.d == "postgresql" || r.d == "bigquery")
	self := rec || r.d == "sqlserver" || r.d == "oracle" || r.d == "snowflake"
	if all {
		for _, b := range bodies {
			if b.index >= 0 {
				add(b.index)
			}
		}
	}
	for _, b := range bodies {
		if b.index < 0 {
			for k := b.open; k < b.scalarEnd; k++ {
				if r.is(k, "(") && r.is(k+1, "SELECT", "WITH") {
					r.query(k+1, r.tokens[k].close, parent, scope)
					k = r.tokens[k].close
				}
			}
			continue
		}
		if !all && self {
			add(b.index)
		}
		r.query(b.open+1, r.tokens[b.open].close, parent, scope)
		if !all && !self {
			add(b.index)
		}
	}
	return j, scope
}

func (r *symbolTable) query(start, end int, parent *queryScope, ctes *cteScope) {
	if start >= end {
		return
	}
	if r.is(start, "EXPLAIN") {
		for start < end && !r.is(start, "SELECT", "UPDATE", "DELETE", "INSERT", "WITH") {
			start = r.next(start)
		}
	}
	if r.is(start, "WITH") {
		start, ctes = r.with(start, end, parent, ctes)
	}
	for i := start; i < end; i = r.next(i) {
		if r.is(i, "UNION", "EXCEPT", "MINUS", "INTERSECT") && !(r.is(i, "EXCEPT") && r.is(i-1, "*") && r.is(i+1, "(")) {
			r.arm(start, i, parent, ctes)
			start = i + 1
			if r.is(start, "ALL", "DISTINCT") {
				start++
			}
		}
	}
	r.arm(start, end, parent, ctes)
}

var aliasStop = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range keywords.RESERVED_FOR_TABLE_ALIAS {
		m[k.Word] = true
	}
	for _, w := range strings.Fields("LOG VERSIONS TO SET VALUES RETURNING OUTPUT INTO USING WHEN MATCHED THEN END FOR WINDOW QUALIFY CONNECT START MODEL SAMPLE TABLESAMPLE APPLY STRAIGHT_JOIN NATURAL CROSS OUTER SEMI ANTI ASOF GLOBAL ARRAY PREWHERE SETTINGS FORMAT OPTION LOCK INDEXED NOT PARTITION CLONE LIKE REFERENCES DEFAULT ON CONFLICT OVERWRITE DISTRIBUTE CLUSTER") {
		m[w] = true
	}
	return m
}()

func (r *symbolTable) alias(i, end int) int {
	for i < end {
		switch {
		case r.is(i, "WITH", "PARTITION", "AT", "BEFORE", "PIVOT", "UNPIVOT") && r.is(i+1, "("):
			i = r.next(i + 1)
		case r.is(i, "WITH") && r.is(i+1, "ORDINALITY"):
			i += 2
		case r.is(i, "UNPIVOT") && r.is(i+1, "INCLUDE", "EXCLUDE"):
			i = r.next(i + 3)
		case r.d == "clickhouse" && r.is(i, "ANY", "ALL", "ASOF", "SEMI", "ANTI", "GLOBAL", "LEFT", "RIGHT", "INNER", "FULL"):
			return -1
		case r.is(i, "FINAL") && r.d == "clickhouse":
			i++
		case r.is(i, "FOR") && r.is(i+1, "SYSTEM_TIME"):
			i += 2
			switch r.word(i) {
			case "ALL":
				i++
			case "AS":
				i = r.next(i + 2)
			case "FROM", "BETWEEN":
				i = r.next(r.next(i+1) + 1)
			case "CONTAINED":
				i = r.next(i + 2)
			default:
				return -1
			}
		case r.is(i, "AS") && r.is(i+1, "OF"):
			i += 2
			if r.is(i, "TIMESTAMP", "SCN") {
				i++
			}
			i = r.next(i)
			if r.is(i, "(") {
				i = r.next(i)
			}
		case r.is(i, "AS"):
			if i+1 < end && r.tokens[i+1].key != "" {
				return i + 1
			}
			return -1
		default:
			t := r.tokens[i]
			if t.key != "" && (t.quote != 0 || !aliasStop[t.word] && !namequote.IsEngineReserved(t.word, r.d)) {
				return i
			}
			return -1
		}
	}
	return -1
}

// A source is resolved immediately against the visible WITH list. Targets
// of UPDATE and DELETE wait for FROM, which can declare the target alias.
type armResolver struct {
	*symbolTable
	scope      *queryScope
	ctes       *cteScope
	targets    []int
	subqueries *[]pendingQuery
	groups     map[int]bool
}

type pendingQuery struct {
	open   int
	parent *queryScope
	ctes   *cteScope
}

func (r *symbolTable) arm(start, end int, parent *queryScope, ctes *cteScope) {
	if start >= end {
		return
	}
	var pending []pendingQuery
	a := armResolver{symbolTable: r, scope: &queryScope{parent: parent, exposed: map[string]*symbol{}}, ctes: ctes, groups: map[int]bool{}, subqueries: &pending}
	verb := r.word(start)
	known := r.is(start, "SELECT", "VALUES", "INSERT", "UPDATE", "REPLACE", "DELETE", "MERGE", "TRUNCATE", "GRANT", "COMMENT", "EXPLAIN", "(")
	if r.is(start, "CREATE", "DROP", "ALTER") {
		for i := start + 1; i < end; i++ {
			if r.is(i, "OR", "REPLACE", "ALTER", "TEMP", "TEMPORARY", "GLOBAL", "LOCAL", "MATERIALIZED", "UNIQUE", "UNLOGGED", "EXTERNAL", "CLUSTERED", "NONCLUSTERED", "SECURE", "TRANSIENT", "FORCE", "ONLINE", "FULLTEXT", "SPATIAL", "BITMAP") {
				continue
			}
			known = r.is(i, "TABLE", "VIEW", "INDEX", "TRIGGER")
			break
		}
	}
	if verb == "UPDATE" && r.is(start+1, "STATISTICS") {
		known = false
	}
	if !known {
		for i := start; i < end; i++ {
			t := r.tokens[i]
			// Keep the wrapper opaque, excluding its independently scoped queries.
			if r.d == "sqlserver" && r.is(start, "SET", "IF", "WHILE", "DECLARE", "RETURN", "PRINT") && t.word == "(" && r.is(i+1, "SELECT", "WITH") {
				r.query(i+1, t.close, parent, ctes)
				i = t.close
				continue
			}
			if t.key != "" {
				r.markOpaque(t.key, t.line)
			}
			if t.literal {
				r.markOpaque(r.content[t.start:t.end], t.line)
			}
		}
		return
	}
	a.scan(start, end, verb)
	for _, i := range a.targets {
		t := &r.tokens[i]
		if sym := a.scope.exposed[t.key]; sym != nil && sym.kind == aliasKind {
			t.sym = sym
			continue
		}
		t.sym = a.destination(t.key, t.key)
		if _, ok := a.scope.exposed[t.key]; !ok {
			a.scope.exposed[t.key] = t.sym
		}
	}
	// A correlated FROM path may refer to a source that follows the
	// subquery in the enclosing SELECT list.
	for _, q := range pending {
		r.query(q.open+1, r.tokens[q.open].close, q.parent, q.ctes)
	}
}

func (a *armResolver) relation(path, key string) *symbol {
	if path == key {
		for c := a.ctes; c != nil; c = c.parent {
			if sym := c.names[key]; sym != nil {
				return sym
			}
		}
	}
	return a.table(path, key)
}

// PostgreSQL writes to a base relation even when a WITH item has
// the same name. SQL Server also permits updating a CTE directly.
func (a *armResolver) destination(path, key string) *symbol {
	if a.d == "sqlserver" {
		return a.relation(path, key)
	}
	return a.table(path, key)
}

func (a *armResolver) table(path, key string) *symbol {
	if s := a.tables[path]; s != nil {
		return s
	}
	s := &symbol{kind: tableKind, name: key}
	a.tables[path] = s
	if len(path) > len(a.longest[key]) {
		a.longest[key] = path
	}
	return s
}

type sourceMode int

const (
	fromSource sourceMode = iota
	targetSource
	namedSource
	tableUse
	tableDefinition
)

func (a *armResolver) source(i, end int, mode sourceMode) int {
	for i < end && a.is(i, "LATERAL", "ONLY") {
		i++
	}
	if i >= end {
		return end
	}
	j := i
	var sym *symbol
	tableFunction := false
	path := ""
	switch {
	case mode == fromSource && a.d == "snowflake" && a.content[a.tokens[i].start] == '@':
		// A stage is not a table. Consume its contiguous path and options
		// before picking up its alias.
		for j < end && !a.is(j, "(", ",") && (j == i || a.tokens[j].start == a.tokens[j-1].end) {
			a.tokens[j].skip = true
			j++
		}
		if a.is(j, "(") {
			j = a.next(j)
		}
	case a.is(i, "("):
		if mode != fromSource {
			return i
		}
		if !a.is(i+1, "SELECT", "WITH", "VALUES") {
			a.groups[i] = a.alias(a.next(i), end) >= 0
		}
		j = a.next(i)
	case mode == fromSource && a.is(i, "ROWS") && a.is(i+1, "FROM") && a.is(i+2, "("):
		a.tokens[i+1].skip = true
		j = a.next(i + 2)
	case mode == fromSource && a.is(i, "VALUES") && a.is(i+1, "("):
		j = a.next(i + 1)
		for a.is(j, ",") && a.is(j+1, "(") {
			j = a.next(j + 1)
		}
	default:
		if a.tokens[i].key == "" || a.tokens[i].skip {
			return i
		}
		var p strings.Builder
		// BigQuery allows hyphens in the project component only. Require
		// adjacency on both sides so subtraction remains an expression.
		if a.d == "bigquery" {
			k := j
			for k+2 < end && a.is(k+1, "-") && a.tokens[k].end == a.tokens[k+1].start && a.tokens[k+1].end == a.tokens[k+2].start &&
				(a.tokens[k+2].key != "" || a.content[a.tokens[k+2].start] >= '0' && a.content[a.tokens[k+2].start] <= '9') {
				k += 2
			}
			if k > j && a.is(k+1, ".") {
				p.WriteString(strings.ToUpper(a.content[a.tokens[j].start:a.tokens[k].start]))
				for ; j < k; j++ {
					a.tokens[j].skip = true
				}
			}
		}
		for {
			t := &a.tokens[j]
			t.skip = true
			p.WriteString(t.path)
			p.WriteString(t.key)
			if j+3 < end && a.is(j+1, ".") && a.is(j+2, ".") && a.tokens[j+3].key != "" {
				p.WriteString("\x00\x00")
				j += 3
				continue
			}
			if j+2 >= end || !a.is(j+1, ".") || a.tokens[j+2].key == "" {
				break
			}
			p.WriteByte(0)
			j += 2
		}
		path = p.String()
		t := &a.tokens[j]
		leaf := j
		j++
		// A dotted source can walk a row or XML value instead of naming
		// another relation. Only prior sources and enclosing arms are visible.
		var rowPath bool
		if mode == fromSource && leaf > i && a.is(i+1, ".") && (a.d == "bigquery" || a.d == "redshift" || a.d == "sqlserver") {
			first := &a.tokens[i]
			for scope := a.scope; scope != nil; scope = scope.parent {
				if owner, ok := scope.exposed[first.key]; ok {
					first.sym = owner
					first.skip = false
					scope.doubtAmbiguous(first.key, first.line)
					rowPath = true
					break
				}
			}
		}
		if rowPath {
			if a.is(j, "(") {
				j = a.next(j)
			}
		} else if a.d == "oracle" && j < end && strings.HasPrefix(a.word(j), "@") {
			// Keep database links out of the local suffix-merging map.
			link := strings.TrimPrefix(a.word(j), "@")
			j++
			if link == "" && j < end {
				link = a.tokens[j].key
				a.tokens[j].skip = true
				j++
			}
			var full strings.Builder
			full.WriteString(strings.ToUpper(link))
			for j+1 < end && a.is(j, ".") && a.tokens[j+1].key != "" {
				full.WriteByte('.')
				full.WriteString(a.tokens[j+1].key)
				a.tokens[j+1].skip = true
				j += 2
			}
			key := path + "\x00@" + full.String()
			if a.remote == nil {
				a.remote = map[string]*symbol{}
			}
			if a.remote[key] == nil {
				a.remote[key] = &symbol{kind: tableKind, name: t.key, linked: true}
			}
			sym = a.remote[key]
			t.sym = sym
		} else if mode == fromSource && a.d == "sqlserver" && a.is(j, "(") && a.is(j+1, "NOLOCK", "UPDLOCK", "READPAST", "ROWLOCK", "HOLDLOCK") {
			sym = a.relation(path, t.key)
			t.sym = sym
			j = a.next(j)
		} else if mode == fromSource && a.is(j, "(") {
			tableFunction = true
			j = a.next(j)
		} else if mode == targetSource && path == t.key && a.alias(j, end) < 0 {
			a.targets = append(a.targets, j-1)
		} else {
			if mode == tableDefinition {
				sym = a.table(path, t.key)
			} else if mode != fromSource {
				sym = a.destination(path, t.key)
			} else {
				sym = a.relation(path, t.key)
			}
			t.sym = sym
			t.def = mode == tableDefinition
		}
	}
	if mode == tableUse || mode == tableDefinition {
		return j
	}
	if k := a.alias(j, end); k >= 0 {
		t := &a.tokens[k]
		t.skip = true
		alias := a.declare(k, aliasKind)
		alias.implicitColumn = tableFunction && (a.d == "postgresql" || a.d == "generic") && !a.is(k+1, "(")
		a.scope.expose(t.key, alias, t.line)
		return k + 1
	}
	if sym != nil {
		a.scope.expose(sym.name, sym, a.tokens[i].line)
		if path != sym.name {
			a.scope.expose(path, sym, a.tokens[i].line)
		}
	}
	return j
}

// An empty verb denotes a non-query expression group. Still descend into
// subqueries and collect qualifiers there, but never treat e.g. EXTRACT's
// FROM as a table introducer. Unaliased JOIN groups share the current arm.
func (a *armResolver) scan(start, end int, verb string) {
	from := verb == "JOIN"
	// One trailing WITH list is possible for INSERT/CREATE ... SELECT.
	// Never grow an unbounded chain on malformed flat input.
	allowWith := verb == "INSERT" || verb == "REPLACE" || verb == "CREATE"
	var insertScope *queryScope
	insertTarget := func(i int) {
		if insertScope != nil || a.is(start+1, "ALL", "FIRST") {
			a.source(i, end, tableUse)
			return
		}
		// The destination is visible in ON CONFLICT and RETURNING, not in
		// the source SELECT. Keep it out of the source's alias map.
		dest := *a
		insertScope = &queryScope{parent: a.scope.parent, exposed: map[string]*symbol{}}
		dest.scope = insertScope
		j := dest.source(i, end, namedSource)
		// SQLite FTS commands use a hidden column with the table's name.
		if a.d == "sqlite" && a.is(j, "(") {
			for _, col := range a.tokens[j+1 : a.tokens[j].close] {
				if owner := insertScope.exposed[col.key]; owner != nil {
					owner.doubt(col.line)
				}
			}
		}
	}
	ddl := verb == "CREATE" || verb == "ALTER" || verb == "DROP"
	materializedView := false
	triggerBody := false
	onTarget, output, selecting := false, false, verb == "SELECT"
	if from {
		a.source(start, end, fromSource)
	}
	target := start + 1
	if verb == "UPDATE" || verb == "DELETE" {
		if a.is(target, "OR") {
			target += 2
		}
		if a.is(target, "TOP") {
			target = a.next(target + 1)
		}
		for a.is(target, "LOW_PRIORITY", "QUICK", "IGNORE", "HISTORY") {
			target++
		}
		if !a.is(target, "FROM") {
			a.source(target, end, targetSource)
			from = true
		}
	}
	if verb == "MERGE" && !a.is(start+1, "INTO") {
		a.source(start+1, end, namedSource)
	}
	if verb == "INSERT" || verb == "REPLACE" {
		j := start + 1
		if a.is(j, "TOP") {
			j = a.next(j + 1)
		}
		if a.is(j, "OR") {
			j += 2
		}
		for a.is(j, "IGNORE", "OVERWRITE", "LOW_PRIORITY", "HIGH_PRIORITY", "DELAYED") {
			j++
		}
		if !a.is(j, "INTO", "ALL", "FIRST") {
			insertTarget(j)
		}
	}
	if verb == "TRUNCATE" && !a.is(start+1, "TABLE") {
		a.tableList(start+1, end, tableUse)
	}
	deleteTargets := verb == "DELETE" && (a.d == "mysql" || a.d == "mariadb")
	values := false
	for i := start; i < end; i = a.next(i) {
		t := &a.tokens[i]
		if t.skip {
			continue
		}
		if insertScope != nil && (t.word == "RETURNING" || t.word == "ON" && a.is(i+1, "CONFLICT", "DUPLICATE")) {
			a.scope = insertScope
		}
		if t.literal {
			raw := a.content[t.start:t.end]
			if dynamicSQL(raw) {
				a.markOpaque(raw, t.line)
			}
			continue
		}
		if t.quote == '"' && a.d == "bigquery" && dynamicSQL(t.key) {
			a.markOpaque(t.key, t.line)
		}
		if t.word == "(" {
			if a.is(i-1, "OBJECT_ID", "TO_REGCLASS") {
				// Nested parentheses and concatenations can hide a literal at
				// any depth. Avoid depending on a fixed token distance.
				for _, arg := range a.tokens[i+1 : t.close] {
					if arg.literal || arg.quote == '"' {
						a.markOpaque(a.content[arg.start:arg.end], arg.line)
					}
				}
			}
			if a.is(i+1, "SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE") {
				*a.subqueries = append(*a.subqueries, pendingQuery{i, a.scope, a.ctes})
			} else if aliased, group := a.groups[i]; group {
				// A join alias hides all the group's input names outside it.
				child := *a
				if aliased {
					child.scope = &queryScope{parent: a.scope, exposed: map[string]*symbol{}}
				}
				child.scan(i+1, t.close, "JOIN")
			} else {
				a.scan(i+1, t.close, "")
			}
			continue
		}
		if t.key != "" {
			t.scope = a.scope
		}
		if a.is(i-1, ".") || a.is(i+1, ".") {
			continue
		}
		if ddl && !selecting && !a.is(start+1, "INDEX", "TRIGGER") {
			if t.word == "VIEW" && a.is(i-1, "MATERIALIZED") {
				materializedView = true
			}
			a.ddlSource(i, end, verb, materializedView)
		}
		if t.word == "REFERENCES" || t.word == "LIKE" && (ddl && !selecting || verb == "" && a.is(i-1, "(") && a.is(i-3, "TABLE")) || t.word == "CLONE" && ddl {
			a.source(i+1, end, tableUse)
		}
		if verb == "" {
			continue
		}
		switch t.word {
		case "VALUES":
			values = insertScope != nil && !selecting
		case "AS":
			if values && a.d == "mysql" && a.is(i-1, ")") && i+1 < end && a.tokens[i+1].key != "" {
				alias := &a.tokens[i+1]
				alias.skip = true
				insertScope.expose(alias.key, a.declare(i+1, aliasKind), alias.line)
				values = false
			}
		case "COLUMN":
			if verb == "COMMENT" && a.is(i-1, "ON") {
				j := i + 1
				for j+2 < end && a.is(j+1, ".") {
					j += 2
				}
				if j >= i+3 {
					a.source(i+1, j-1, tableUse)
				}
			}
		case "WITH":
			if allowWith && i > start && !a.is(i+1, "(", "TIES", "ORDINALITY") && (a.is(i-1, "AS", "INSERT", ")") || a.tokens[i-1].skip) {
				if j, ctes := a.with(i, end, a.scope, a.ctes); j > i {
					allowWith = false
					a.ctes = ctes
					i = j - 1
				}
			}
		case "SELECT":
			selecting = true
		case "TABLE", "VIEW":
			if verb == "INSERT" && t.word == "TABLE" && !selecting {
				a.source(i+1, end, tableUse)
			} else if ddl && !selecting || verb == "TRUNCATE" || verb == "COMMENT" && a.is(i-1, "ON") {
				j := i + 1
				if a.is(j, "IF") {
					j++
					if a.is(j, "NOT") {
						j++
					}
					if a.is(j, "EXISTS") {
						j++
					}
				}
				if verb == "CREATE" {
					a.source(j, end, tableDefinition)
				} else {
					a.tableList(j, end, tableUse)
				}
			}
		case "PIVOT", "UNPIVOT":
			if a.is(i+1, "(") && i > start && a.tokens[i-1].def {
				if k := a.alias(a.next(i+1), end); k >= 0 {
					v := &a.tokens[k]
					v.skip = true
					a.scope.expose(v.key, a.declare(k, aliasKind), v.line)
				}
			}
		case "INSERT", "UPDATE", "DELETE":
			if triggerBody && (a.is(i-1, "BEGIN", "ROW", "AS") || a.is(i+1, "INTO", "FROM")) {
				a.query(i, end, nil, a.ctes)
				return
			}
		case "INDEX", "TRIGGER":
			onTarget = ddl && !selecting
		case "ON":
			if a.is(i+1, "DUPLICATE", "CONFLICT") {
				from = false
			}
			if verb == "GRANT" && (a.is(i+1, "WAREHOUSE", "DATABASE", "ALL", "FUTURE", "SCHEMA", "FUNCTION", "PROCEDURE") || a.is(i+2, ".") && a.is(i+3, "*") || a.is(start+1, "EXECUTE")) {
				continue
			}
			if onTarget || verb == "GRANT" {
				triggerBody = onTarget && a.is(start+1, "TRIGGER") || onTarget && a.is(start+3, "TRIGGER")
				j := i + 1
				if a.is(j, "TABLE", "VIEW") {
					j++
				}
				a.tableList(j, end, tableUse)
				onTarget = false
			}
		case "OUTPUT":
			from = false
			output = true
		case "INTO":
			switch {
			case output:
				a.source(i+1, end, tableUse)
				output = false
			case selecting:
				if a.d != "mysql" && a.d != "mariadb" && a.d != "oracle" {
					j := i + 1
					for a.is(j, "TEMP", "TEMPORARY", "UNLOGGED", "TABLE") {
						j++
					}
					a.source(j, end, tableDefinition)
				}
			case verb == "MERGE":
				a.source(i+1, end, namedSource)
			case verb == "INSERT" || verb == "REPLACE":
				if a.is(i+1, "FUNCTION") && a.d == "clickhouse" {
					continue
				}
				insertTarget(i + 1)
			}
		case "FROM":
			if a.is(i-1, "DISTINCT") && (a.is(i-2, "IS") || a.is(i-2, "NOT") && a.is(i-3, "IS")) {
				continue
			}
			from = true
			if verb == "DELETE" && i == target {
				a.source(i+1, end, targetSource)
			} else {
				deleteTargets = false
				a.source(i+1, end, fromSource)
			}
		case "USING":
			deleteTargets = false
			if (verb == "DELETE" || verb == "MERGE") && !a.is(i+1, "(") || verb == "MERGE" && a.is(i+2, "SELECT", "WITH", "VALUES") {
				from = true
				a.source(i+1, end, fromSource)
			}
		case "JOIN", "APPLY", "STRAIGHT_JOIN":
			if ddl && !selecting {
				continue
			}
			if t.word == "APPLY" && !from {
				continue
			}
			if a.is(i-1, "ARRAY") && a.d == "clickhouse" {
				from = false
				continue
			}
			a.source(i+1, end, fromSource)
		case ",":
			if from && deleteTargets {
				a.source(i+1, end, targetSource)
			} else if from {
				a.source(i+1, end, fromSource)
			}
		case "FOR":
			if a.d != "oracle" && a.d != "sqlserver" {
				a.lockTargets(i+1, end)
			}
			if !a.is(i+1, "SYSTEM_TIME") {
				from = false
			}
		case "LOG", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "RETURNING", "SET", "WHEN", "QUALIFY", "WINDOW", "PREWHERE", "SETTINGS", "CONNECT":
			from = false
		}
	}
}

// OF in a locking clause names visible sources. In Oracle and SQL
// Server it names columns, whose qualifiers follow ordinary expression rules.
func (a *armResolver) lockTargets(j, end int) {
	if a.is(j, "NO") {
		j++
	}
	if a.is(j, "KEY") {
		j++
	}
	if !a.is(j, "UPDATE", "SHARE") || !a.is(j+1, "OF") {
		return
	}
	for j += 2; j < end && a.tokens[j].key != ""; j += 2 {
		t := &a.tokens[j]
		if a.is(j+1, ".") {
			return
		}
		t.sym = a.scope.exposed[t.key]
		a.scope.doubtAmbiguous(t.key, t.line)
		if !a.is(j+1, ",") {
			return
		}
	}
}

// Additional relation positions in table and materialized-view DDL.
func (a *armResolver) ddlSource(i, end int, verb string, materializedView bool) {
	j := i + 1
	switch a.word(i) {
	case "PARTITION":
		if a.is(j, "OF") {
			j++
		} else if a.d != "postgresql" && a.d != "generic" || !a.is(i-1, "ATTACH", "DETACH") {
			return
		}
	case "INHERITS":
		if a.is(j, "(") {
			a.tableList(j+1, a.tokens[j].close, tableUse)
		}
		return
	case "SWAP":
		if !a.is(j, "WITH") {
			return
		}
		j++
	case "RENAME":
		if verb != "ALTER" {
			return
		}
		if a.is(j, "TO", "AS") {
			j++
		} else if (a.d != "mysql" && a.d != "mariadb") || a.is(j, "COLUMN", "INDEX", "KEY", "CONSTRAINT") {
			return
		}
	case "TO":
		if a.d != "clickhouse" || verb != "CREATE" || !materializedView {
			return
		}
	case "AS":
		if verb != "CREATE" || i == 0 || !a.tokens[i-1].def || a.is(j, "SELECT", "WITH", "VALUES") {
			return
		}
		if a.is(j, "TABLE") {
			a.tokens[j].skip = true
			j++
		} else if a.d != "clickhouse" || materializedView || a.is(i-2, "VIEW") {
			return
		}
	case "DISTRIBUTED":
		if a.d != "clickhouse" || !a.is(j, "(") || !a.is(i-1, "=", "ENGINE") {
			return
		}
		end = a.tokens[j].close
		j++
		for range 2 {
			for j < end && !a.is(j, ",") {
				j = a.next(j)
			}
			j++
		}
		if j < end && a.tokens[j].literal {
			a.markOpaque(a.content[a.tokens[j].start:a.tokens[j].end], a.tokens[j].line)
		}
	default:
		return
	}
	a.source(j, end, tableUse)
}

func (a *armResolver) tableList(i, end int, mode sourceMode) {
	for i < end {
		j := a.source(i, end, mode)
		if !a.is(j, ",") {
			break
		}
		i = j + 1
	}
}

func (r *symbolTable) finish() {
	// Resolve the longest spelling once for each distinct leaf, not
	// once for each reference to a potentially very long path.
	canonical := make(map[string]*symbol, len(r.longest))
	for name, path := range r.longest {
		canonical[name] = r.tables[path]
	}
	for path, s := range r.tables {
		longest := r.longest[s.name]
		if path != longest && !strings.HasSuffix(longest, "\x00"+path) {
			delete(canonical, s.name)
		}
	}
	// Qualifiers are bound after all arms, including enclosing arms, are
	// complete. Keep even unbound tokens in the stream for rename validation.
	for i := 0; i < len(r.tokens); i++ {
		t := &r.tokens[i]
		if t.scope == nil || t.sym != nil || t.skip || r.is(i-1, ".") {
			continue
		}
		if r.is(i+1, ".") {
			j := i
			for j+2 < len(r.tokens) && r.is(j+1, ".") && r.tokens[j+2].key != "" && r.is(j+3, ".") {
				j += 2
			}
			// A schema-qualified function call is not a column reference.
			if !r.is(j+3, "(") || r.d == "oracle" && r.is(j+4, "+") && r.is(j+5, ")") {
				r.qualifier(i, j)
			}
			i = j
		} else if (r.d == "generic" || r.d == "postgresql" || r.d == "redshift" || r.d == "bigquery" || r.d == "sqlite") && !r.is(i+1, "(") && !r.is(i-1, "AS") {
			for s := t.scope; s != nil; s = s.parent {
				if sym, ok := s.exposed[t.key]; ok {
					s.doubtAmbiguous(t.key, t.line)
					sym.doubt(t.line)
					break
				}
			}
		}
	}
	seen := map[*symbol]bool{}
	for i := range r.tokens {
		t := &r.tokens[i]
		s := t.sym
		if s == nil {
			continue
		}
		if s.kind == tableKind {
			if merged := canonical[s.name]; !s.linked && merged != nil {
				if s.unsure != 0 {
					merged.doubt(s.unsure)
				}
				s = merged
				t.sym = s
			}
			if line := r.opaque[strings.ToUpper(s.name)]; line > 0 {
				s.doubt(line)
			}
		}
		if !seen[s] {
			r.symbols = append(r.symbols, s)
			seen[s] = true
		}
		s.occurrences = append(s.occurrences, occurrence{t.start, t.end, t.def})
	}
	r.checkUnbound()
}

// A missed qualifier can survive both re-resolution and parsing. Keep
// statement-local evidence for aliases and CTEs, file-wide evidence for
// tables. Two passes avoid searching the entire file for each symbol.
func (r *symbolTable) checkUnbound() {
	tables := map[string]int{}
	for _, span := range r.ranges {
		start, end := span[0], span[1]
		local := map[string]int{}
		columns := map[string]int{}
		ddl := r.is(start, "CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "COMMENT", "RENAME")
		for i := start; i < end; i++ {
			t := r.tokens[i]
			if t.word == "SELECT" && !r.is(start, "GRANT") {
				ddl = false
			}
			if t.key == "" {
				continue
			}
			// Recognized relation paths have a binding on the table component.
			// Schema-qualified function calls also have a known non-row role.
			j := i
			bound := t.sym != nil
			for j+2 < end && r.is(j+1, ".") && r.tokens[j+2].key != "" {
				j += 2
				bound = bound || r.tokens[j].sym != nil
			}
			last := j
			if r.is(j+1, ".") {
				last += 2
			}
			unresolved := !bound && last > i && !r.is(j+1, "(")
			for k := i; k <= j; k += 2 {
				part := r.tokens[k]
				if part.sym != nil {
					continue
				}
				if k == last && columns[part.key] == 0 {
					columns[part.key] = part.line
				}
				suspect := unresolved && k < last
				// A pseudo-row cannot expose a second table name. Still check
				// the leading name itself if a real symbol has that spelling.
				if k != i && r.is(i, "INSERTED", "DELETED", "EXCLUDED", "NEW", "OLD") {
					suspect = false
				}
				if suspect && local[part.key] == 0 {
					local[part.key] = part.line
				}
				if (suspect || ddl) && tables[part.key] == 0 {
					tables[part.key] = part.line
				}
			}
			i = j
		}
		for _, t := range r.tokens[start:end] {
			if t.def && t.sym != nil && t.sym.kind != tableKind {
				if line := columns[t.key]; t.sym.implicitColumn && line > 0 {
					t.sym.doubt(line)
				}
				if line := local[t.key]; line > 0 {
					t.sym.doubt(line)
				}
			}
		}
	}
	for _, s := range r.symbols {
		if s.kind == tableKind {
			if line := tables[s.name]; line > 0 {
				s.doubt(line)
			}
		}
	}
}

func (r *symbolTable) qualifier(i, last int) {
	first := r.tokens[i]
	for scope := first.scope; scope != nil; scope = scope.parent {
		best := -1
		var match *symbol
		if first.path == "" {
			if sym, ok := scope.exposed[first.key]; ok {
				best = i
				match = sym
			}
		}
		n := &scope.paths
		for j := i; j <= last && n != nil; j += 2 {
			t := r.tokens[j]
			if t.path != "" {
				for part := range strings.SplitSeq(strings.TrimSuffix(t.path, "\x00"), "\x00") {
					n = n.children[part]
					if n == nil {
						break
					}
				}
				if n == nil {
					break
				}
			}
			n = n.children[t.key]
			if n != nil && n.bound {
				best = j
				match = n.sym
			}
		}
		if best >= 0 {
			if best == i && match == nil {
				scope.doubtAmbiguous(first.key, first.line)
			}
			r.tokens[best].sym = match
			return
		}
	}
}
