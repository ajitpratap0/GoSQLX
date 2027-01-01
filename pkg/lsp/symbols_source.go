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

import "strings"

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
	// DuckDB can write the alias first: FROM o: orders.
	prefix := -1
	if a.d == "duckdb" && mode == fromSource && a.is(i+1, ":") && i+2 < end && a.tokens[i].key != "" {
		prefix = i
		i += 2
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
		if !a.is(i+1, "SELECT", "WITH", "VALUES") && !a.duckDBQuery(i+1) {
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
	if prefix >= 0 {
		t := &a.tokens[prefix]
		t.skip = true
		a.scope.expose(t.key, a.declare(prefix, aliasKind), t.line)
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
