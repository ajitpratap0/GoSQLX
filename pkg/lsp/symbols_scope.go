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

	"github.com/ajitpratap0/GoSQLX/internal/namequote"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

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
		if r.d == "duckdb" && r.is(j, "USING") && r.is(j+1, "KEY") {
			j = r.next(j + 2)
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

// duckDBQuery reports whether token i is a word that starts a query in
// DuckDB only: FROM without a SELECT in front, and the PIVOT statements.
func (r *symbolTable) duckDBQuery(i int) bool {
	return r.d == "duckdb" && r.is(i, "FROM", "PIVOT", "PIVOT_WIDER", "UNPIVOT", "PIVOT_LONGER")
}

func (r *symbolTable) query(start, end int, parent *queryScope, ctes *cteScope) {
	if start >= end {
		return
	}
	if r.is(start, "EXPLAIN") {
		for start < end && !r.is(start, "SELECT", "UPDATE", "DELETE", "INSERT", "WITH") && !r.duckDBQuery(start) {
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
			if r.is(start, "BY") && r.is(start+1, "NAME") {
				start += 2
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
	known := r.is(start, "SELECT", "VALUES", "INSERT", "UPDATE", "REPLACE", "DELETE", "MERGE", "TRUNCATE", "GRANT", "COMMENT", "EXPLAIN", "(") || r.duckDBQuery(start)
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
