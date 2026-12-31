// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// joined binds a FROM list and the joins after it. before returns the rows of
// the tables to the left of the list, which LATERAL items can use.
func (t *columnTracer) joined(scope *lineageScope, before func() *lineageRelation, tables []ast.TableReference, joins []ast.JoinClause) *lineageRelation {
	// A comma binds looser than JOIN, so joins apply to the last table only.
	var listed, last *lineageRelation
	visible := func() *lineageRelation { return t.concat(t.concat(before(), listed), last) }
	for i := range tables {
		listed, last = t.concat(listed, last), nil
		last = t.source(scope, visible, &tables[i], false)
	}
	for i := range joins {
		j := &joins[i]
		if i == 0 && len(tables) == 0 {
			last = t.source(scope, visible, &j.Left, false)
		}
		right := t.source(scope, visible, &j.Right, strings.Contains(j.Type, "APPLY"))
		if j.Comma {
			listed, last = t.concat(listed, last), right
			continue
		}
		last = t.join(last, right, j)
		if a := j.Right.ColumnAliases; a != nil && a.UsingAlias != "" {
			// The alias names only the merged columns, which come first.
			keys := unknownRelation(lineageIssue("unsupported alias %q of USING columns", a.UsingAlias).at(j.Pos))
			if n := len(j.Using); n <= len(last.cols) {
				keys = &lineageRelation{cols: last.cols[:n:n]}
			}
			scope.sources = append(scope.sources, lineageSource{name: a.UsingAlias, quoted: a.UsingAliasQuote.Part(0), rel: keys})
		}
	}
	if rows := t.concat(listed, last); rows != nil {
		return rows
	}
	return &lineageRelation{}
}

// join combines two inputs. The columns of USING and NATURAL occur once, first.
func (t *columnTracer) join(left, right *lineageRelation, j *ast.JoinClause) *lineageRelation {
	var keys []string
	for _, e := range j.Using {
		id, ok := e.(*ast.Identifier)
		if !ok || id == nil {
			return unknownRelation(lineageIssue("unsupported USING column").at(j.Pos))
		}
		keys = append(keys, id.Name)
	}
	if strings.Contains(j.Type, "NATURAL") {
		for _, r := range []*lineageRelation{left, right} {
			if r.unknown != nil || r.open != nil {
				return unknownRelation(lineageIssue("NATURAL JOIN with a table whose columns are unknown").at(j.Pos))
			}
		}
		for i := range left.cols {
			// PostgreSQL also joins on the name it gives an expression.
			name := left.cols[i].name
			if name == "" {
				return unknownRelation(lineageIssue("NATURAL JOIN with a column that has no name").at(j.Pos))
			}
			if _, ok := right.at(name); ok {
				keys = append(keys, name)
			}
		}
		if slices.ContainsFunc(right.cols, func(c lineageColumn) bool { return c.name == "" }) {
			return unknownRelation(lineageIssue("NATURAL JOIN with a column that has no name").at(j.Pos))
		}
	}

	r := &lineageRelation{}
	if len(keys) == 0 {
		r = t.concat(left, right)
	} else {
		merged := make(map[string]bool, len(keys))
		for _, key := range keys {
			merged[strings.ToLower(key)] = true
			var sides [2]lineageColumn
			for i, side := range []*lineageRelation{left, right} {
				if at, ok := side.at(key); ok && at >= 0 {
					sides[i] = side.cols[at]
				}
				if at, ok := side.at(key); ok && (at < 0 || sides[i].name == "") {
					return unknownRelation(lineageIssue("the joined column %q is not a single named column", key).at(j.Pos))
				}
			}
			if a, b := &sides[0], &sides[1]; a.name != "" && b.name != "" && differ(a.name, a.quoted, b.name, b.quoted) {
				return unknownRelation(caseIssue(key).at(j.Pos))
			}
			value := func(r *lineageRelation) lineageValue {
				v, ok := r.column(key)
				if !ok {
					v.issue = lineageIssue("USING column %q does not exist in both inputs", key).at(j.Pos)
				}
				return v
			}
			// An outer join takes the value of the side that keeps its rows.
			col := lineageColumn{name: key}
			switch {
			case strings.Contains(j.Type, "FULL"):
				col.value = t.merge(value(left), value(right))
			case strings.Contains(j.Type, "RIGHT"):
				col.value = value(right)
			case !strings.Contains(j.Type, "LEFT") && sides[0].value.dataType != sides[1].value.dataType &&
				sides[0].value.dataType != "" && sides[1].value.dataType != "":
				// PostgreSQL takes the side that needs no cast.
				col.value.issue = lineageIssue("dialects take the joined column %q from either table, because the types differ", key).at(j.Pos)
			default:
				col.value = value(left)
			}
			r.cols = append(r.cols, col)
		}
		rest := func(r *lineageRelation) *lineageRelation {
			c := *r
			c.index = nil
			c.cols = slices.DeleteFunc(slices.Clone(r.cols), func(col lineageColumn) bool {
				return merged[strings.ToLower(col.name)]
			})
			return &c
		}
		moved := false
		for i, key := range keys {
			moved = moved || i >= len(left.cols) || !strings.EqualFold(left.cols[i].name, key)
		}
		r = t.concat(r, t.concat(rest(left), rest(right)))
		if moved && r.star == nil {
			// SQLite and DuckDB leave the joined columns where the left table has them.
			c := *r
			c.star = lineageIssue("dialects differ on the column order of a join with USING or NATURAL").at(j.Pos)
			r = &c
		}
	}
	if kind := strings.ToUpper(j.Type + " " + j.Strictness); r.star == nil && (strings.Contains(kind, "SEMI") || strings.Contains(kind, "ANTI")) {
		c := *r
		c.star = lineageIssue("dialects differ on the columns of a SEMI or ANTI JOIN").at(j.Pos)
		return &c
	}
	return r
}

// source binds one FROM item and adds its name to scope.
func (t *columnTracer) source(scope *lineageScope, visible func() *lineageRelation, ref *ast.TableReference, lateral bool) *lineageRelation {
	if !t.spend(0) {
		return unknownRelation(lineageLimit())
	}
	if g := ast.TableRefJoinGroup(ref); g != nil {
		t.depth++
		defer func() { t.depth-- }()
		if t.depth > columnLineageDepth {
			return unknownRelation(lineageLimit())
		}
		return t.joined(scope, visible, g.Tables, g.Joins)
	}
	// Only a LATERAL item sees the tables before it.
	inner := scope.outer
	if lateral || ref.Lateral || ref.TableFunc != nil {
		n := len(scope.sources)
		inner = &lineageScope{outer: scope.outer, env: scope.env, sources: scope.sources[:n:n], rows: visible()}
	} else if inner != nil {
		inner = t.withoutLateral(scope, visible())
	}

	src := lineageSource{name: ref.Alias, quoted: ref.AliasQuote.Part(0)}
	m := ref.Modifiers
	what := ref.Alias
	if what == "" {
		what = ref.Name
	}
	switch {
	case ref.Pivot != nil || ref.Unpivot != nil || ref.MatchRecognize != nil:
		src.rel = unknownRelation(lineageIssue("unsupported PIVOT, UNPIVOT or MATCH_RECOGNIZE of %q", what))
	case m != nil && m.Dialect != nil && m.Dialect.Pipe != nil:
		src.rel = t.query(m.Dialect.Pipe, scope.env, inner)
	case m != nil && m.Dialect != nil && m.Dialect.Query != nil:
		src.rel = t.query(m.Dialect.Query, scope.env, inner)
	case m != nil && m.Dialect != nil && m.Dialect.File:
		// The name is a path or URL, not a table: the message leaves it out.
		src.rel = unknownRelation(lineageIssue("unsupported file in FROM"))
	case ref.Subquery != nil:
		src.rel = t.query(ref.Subquery, scope.env, inner)
	case ref.SetSubquery != nil:
		src.rel = t.query(ref.SetSubquery, scope.env, inner)
	case m != nil && m.Values != nil:
		src.rel = t.values(m.Values, &lineageScope{outer: inner, env: scope.env})
	case ref.TableFunc != nil:
		if src.name == "" {
			src.name = ref.Name
		}
		src.rel = t.tableFunction(ref, inner)
	case ref.Name == "" || ref.Stage || m != nil && (len(m.RowsFrom) != 0 || m.DBLink != "" || m.ForPath || m.FlowResult || m.UnpivotObject ||
		m.WithOffset != nil && m.WithOffset.At):
		src.rel = unknownRelation(lineageIssue("unsupported FROM item %q", what))
	default:
		src.schema, src.name, src.rel = t.table(ref, scope.env)
		if ref.Alias != "" {
			src.schema, src.name = "", ref.Alias
		} else {
			src.quoted = ref.NameQuote.Part(0)
		}
	}
	if ref.ColumnAliases != nil && len(ref.ColumnAliases.Names) != 0 && ref.TableFunc == nil {
		src.rel = t.rename(src.rel, ref.ColumnAliases.Names, ref.ColumnAliases.Quotes, "the alias "+what)
	}
	if src.name != "" {
		scope.sources = append(scope.sources, src)
	}
	return src.rel
}

// withoutLateral returns the scope of a derived table inside a correlated
// subquery. DuckDB lets it use the tables before it without LATERAL. Other
// dialects look for the name in the enclosing queries.
func (t *columnTracer) withoutLateral(scope *lineageScope, before *lineageRelation) *lineageScope {
	if before == nil {
		return scope.outer
	}
	if !t.spend(len(before.cols) + len(scope.sources)) {
		return &lineageScope{env: scope.env, rows: unknownRelation(lineageLimit())}
	}
	unclear := unknownRelation(lineageIssue("a derived table without LATERAL names a table before it, which only some dialects can see"))
	rows := &lineageRelation{cols: slices.Clone(before.cols)}
	for i := range rows.cols {
		rows.cols[i].value = lineageValue{issue: unclear.unknown}
	}
	if before.unknown != nil || before.open != nil {
		rows.unknown = unclear.unknown
	}
	sources := slices.Clone(scope.sources)
	for i := range sources {
		sources[i].rel = unclear
	}
	return &lineageScope{outer: scope.outer, env: scope.env, sources: sources, rows: rows}
}

// table resolves a name to a CTE or a catalog table.
func (t *columnTracer) table(ref *ast.TableReference, env *lineageCTE) (schema, name string, rel *lineageRelation) {
	parts, n := ref.NameDots().Parts(ref.Name, ref.NameQuote)
	if n == 3 && t.catalog.Name != "" && strings.EqualFold(parts[0], t.catalog.Name) {
		parts[0], parts[1], n = parts[1], parts[2], 2
	}
	var owner *Schema
	var table *Table
	switch n {
	case 1:
		name = parts[0]
		rel, selves := t.cte(name, ref.NameQuote.Part(0), env)
		if rel == nil {
			var err error
			if owner, table, err = t.catalog.ResolveTable(name); err != nil {
				rel = unknownRelation(&ValidationError{Severity: "error", Message: err.Error()})
			}
		}
		for _, c := range selves {
			c.hides = c.hides || rel != nil || table != nil
		}
		if rel != nil {
			return "", name, rel
		}
		if table == nil && strings.EqualFold(name, "dual") {
			return "", name, &lineageRelation{star: lineageIssue("wildcard over DUAL")}
		}
	case 2:
		schema, name = parts[0], parts[1]
		if owner, _ = t.catalog.GetSchema(schema); owner != nil {
			table, _ = owner.GetTable(name)
		}
	default:
		// The parts beyond the third are not known. No column can name them.
		return "", "", unknownRelation(lineageIssue("unsupported name %q in FROM", ref.Name))
	}
	if owner != nil && (t.catalog.clashes[strings.ToLower(owner.Name)] || owner.clashes[strings.ToLower(name)]) {
		return schema, name, unknownRelation(caseIssue(ref.Name))
	}
	if table == nil {
		return schema, name, unknownRelation(&ValidationError{Severity: "error", Message: fmt.Sprintf("table %q does not exist in schema", ref.Name)})
	}
	return owner.Name, name, t.physical(owner, table)
}

func (t *columnTracer) physical(owner *Schema, table *Table) *lineageRelation {
	key := lineageTable{owner, table}
	if r := t.tables[key]; r != nil {
		return r
	}
	if !t.spend(len(table.Columns)) {
		return unknownRelation(lineageLimit())
	}
	r := &lineageRelation{}
	cols, ordered := table.OrderedColumns()
	if !ordered {
		r.star = lineageIssue("the catalog does not know the column order of table %q", table.Name)
		for _, col := range table.Columns {
			cols = append(cols, col)
		}
	}
	for _, col := range cols {
		if col == nil || col.Name == "" || table.Name == "" {
			r = unknownRelation(lineageIssue("the catalog has an invalid column in table %q", table.Name))
			break
		}
		if table.clashes[strings.ToLower(col.Name)] {
			r = unknownRelation(caseIssue(col.Name))
			break
		}
		input := gosqlx.QualifiedName{Schema: owner.Name, Table: table.Name, Name: col.Name}
		r.cols = append(r.cols, lineageColumn{name: col.Name, quoted: col.quoted, value: lineageValue{
			inputs: []gosqlx.QualifiedName{input}, composite: compositeType(col.DataType), dataType: baseType(col.DataType)}})
	}
	if len(cols) == 0 {
		r = unknownRelation(lineageIssue("the catalog has no columns for table %q", table.Name))
	}
	t.tables[key] = r
	return r
}

// baseType returns a type without its length, by one of its names.
func baseType(name string) string {
	name, _, _ = strings.Cut(strings.ToUpper(name), "(")
	switch name = strings.TrimSpace(name); name {
	case "INTEGER", "INT4", "SERIAL":
		return "INT"
	case "INT8", "BIGSERIAL":
		return "BIGINT"
	case "INT2", "SMALLSERIAL":
		return "SMALLINT"
	case "CHARACTER VARYING":
		return "VARCHAR"
	case "DECIMAL":
		return "NUMERIC"
	}
	return name
}

// expandingFunctions are the built-in table functions whose rows come from
// their arguments alone. Any other function can read tables.
var expandingFunctions = map[string]bool{
	"unnest": true, "generate_series": true, "generate_subscripts": true, "numbers": true, "flatten": true, "explode": true, "posexplode": true,
	"json_each": true, "json_each_text": true, "jsonb_each": true, "jsonb_each_text": true, "json_tree": true, "jsonb_tree": true,
	"json_array_elements": true, "json_array_elements_text": true, "jsonb_array_elements": true, "jsonb_array_elements_text": true,
	"json_object_keys": true, "jsonb_object_keys": true, "json_to_record": true, "json_to_recordset": true, "jsonb_to_record": true,
	"jsonb_to_recordset": true, "jsonb_path_query": true, "json_table": true, "openjson": true, "string_split": true, "split_to_table": true,
	"strtok_split_to_table": true, "string_to_table": true, "regexp_split_to_table": true, "regexp_matches": true,
}

func (t *columnTracer) tableFunction(ref *ast.TableReference, scope *lineageScope) *lineageRelation {
	f := ref.TableFunc
	if len(f.Arguments) > 1 && strings.EqualFold(f.Name, "unnest") {
		return t.unnestAll(ref, scope)
	}
	if strings.EqualFold(f.Name, "TABLE") && len(f.Arguments) == 1 {
		if call, ok := f.Arguments[0].(*ast.FunctionCall); ok && call != nil {
			f = call
		}
	}
	name := strings.ToLower(f.Name)
	if !expandingFunctions[name] {
		return unknownRelation(lineageIssue("the columns of table function %s are unknown", f.Name).at(f.Pos))
	}
	value := t.expression(f, scope, -1)
	if name == "generate_series" && !ref.WithOrdinality && (ref.ColumnAliases == nil || len(ref.ColumnAliases.Names) == 1) {
		column := f.Name
		if ref.ColumnAliases != nil {
			column = ref.ColumnAliases.Names[0]
		} else if ref.Alias != "" {
			column = ref.Alias
		}
		return &lineageRelation{cols: []lineageColumn{{name: column, value: value}}}
	}
	r := &lineageRelation{open: &value, star: lineageIssue("wildcard over table function %s", f.Name).at(f.Pos)}
	if ref.ColumnAliases != nil {
		for _, column := range ref.ColumnAliases.Names {
			r.cols = append(r.cols, lineageColumn{name: column, value: value})
		}
	}
	if m := ref.Modifiers; m != nil && m.WithOffset != nil {
		column := m.WithOffset.Alias
		if column == "" {
			column = "offset"
		}
		r.cols = append(r.cols, lineageColumn{name: column, value: value})
	}
	return r
}

// unnestAll handles UNNEST(a, b) AS t(x, y), whose columns come from one array
// each.
func (t *columnTracer) unnestAll(ref *ast.TableReference, scope *lineageScope) *lineageRelation {
	args := ref.TableFunc.Arguments
	names := 0
	if ref.ColumnAliases != nil {
		names = len(ref.ColumnAliases.Names)
	}
	if names != len(args) && !(ref.WithOrdinality && names == len(args)+1) {
		return unknownRelation(lineageIssue("the columns of UNNEST with several arrays are unknown").at(ref.TableFunc.Pos))
	}
	r := &lineageRelation{cols: make([]lineageColumn, names)}
	for i, arg := range args {
		r.cols[i].value = t.expression(arg, scope, -1)
	}
	return t.rename(r, ref.ColumnAliases.Names, ref.ColumnAliases.Quotes, "the alias "+ref.Alias)
}

// arrayJoin adds the aliases of a ClickHouse ARRAY JOIN. Without an alias the
// elements replace the array under its own name.
func (t *columnTracer) arrayJoin(scope *lineageScope, a *ast.ArrayJoinClause) {
	added := &lineageRelation{}
	for _, e := range a.Elements {
		if e.Alias != "" {
			added.cols = append(added.cols, lineageColumn{name: e.Alias, value: t.expression(e.Expr, scope, -1)})
		}
	}
	if len(added.cols) != 0 {
		added.star = lineageIssue("wildcard over ARRAY JOIN").at(a.Pos)
		scope.rows = t.concat(scope.rows, added)
	}
}
