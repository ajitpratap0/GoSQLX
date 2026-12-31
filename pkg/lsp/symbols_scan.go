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
	brackets := 0 // open [ and {: a comma inside does not add a source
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
			if a.is(i-1, "OBJECT_ID", "TO_REGCLASS") || a.d == "duckdb" && a.is(i-1, "QUERY_TABLE") {
				// Nested parentheses and concatenations can hide a literal at
				// any depth. Avoid depending on a fixed token distance.
				for _, arg := range a.tokens[i+1 : t.close] {
					if arg.literal || arg.quote == '"' {
						a.markOpaque(a.content[arg.start:arg.end], arg.line)
					}
				}
			}
			// DuckDB also reads (DESCRIBE t) and the like in FROM. They stay
			// opaque, so a rename of t is refused and not done in part.
			if a.is(i+1, "SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE") ||
				a.d == "duckdb" && !a.is(i-1, "TRIM") && (a.duckDBQuery(i+1) || a.is(i+1, "DESCRIBE", "DESC", "SHOW", "SUMMARIZE", "TABLE")) {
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
			from = false // FROM can come first in DuckDB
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
		case "PIVOT", "UNPIVOT", "PIVOT_WIDER", "PIVOT_LONGER":
			if a.d == "duckdb" && !from && !selecting {
				// The statement form names its source first.
				a.source(i+1, end, fromSource)
				continue
			}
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
		case "[", "{":
			brackets++
		case "]", "}":
			brackets--
		case ",":
			if brackets > 0 {
				continue
			}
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
