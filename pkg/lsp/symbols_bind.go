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
)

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
					if r.keyword(i) {
						break
					}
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

// keyword reports whether token i is syntax and cannot be a name: an
// undelimited word that the engine reserves. A name such as "select" must
// not be confused with the SELECT around it.
func (r *symbolTable) keyword(i int) bool {
	d := r.d
	if d == "generic" {
		d = "postgresql" // the keyword rules of the default pipeline
	}
	t := &r.tokens[i]
	return t.quote == 0 && namequote.IsEngineReserved(t.word, d)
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
			if last == i && !bound && r.keyword(i) {
				continue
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
