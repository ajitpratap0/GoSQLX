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

package transpiler

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/internal/reflplan"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// ClickHouse select-list aliases (#1042).
//
// ClickHouse reads a name that is a select-list alias as that alias
// everywhere in the SELECT: in the select list, WHERE, JOIN ... ON, GROUP BY
// (bare keys and expressions), HAVING, QUALIFY, window specs and ORDER BY
// expressions. Only inside the alias's own expression (x % 2 AS x) is the
// name the column, and a subquery resolves its own names. PostgreSQL, MySQL,
// MariaDB, SQLite and SQL Server read such a name as the column, or report
// an unknown column (all checked on the live engines), so a reference is
// written as the aliased expression for every other target.
//
// A bare ORDER BY key stays as written: every target reads it as the alias
// too. A bare GROUP BY key does not: the other engines read a GROUP BY name
// as a column of the FROM tables first (SQL Server only so), and a table
// may have a column of that name that the SELECT does not mention
// (SELECT b AS a ... GROUP BY a groups by t.a there, live), so it is written
// as the expression too. A reference that cannot be written as its
// expression is refused: an aggregate, window function or subquery in
// GROUP BY, an aggregate or window function in WHERE or JOIN ... ON, a
// window function in HAVING, a constant as a bare GROUP BY key, and aliases
// that refer to each other. ClickHouse rejects most of them as well.

// aliasClause is the clause an alias reference is written in; it decides
// which expressions may replace it.
type aliasClause uint8

const (
	clauseAny     aliasClause = iota // select list, QUALIFY, ORDER BY, window specs
	clauseWhere                      // WHERE: no aggregate or window function
	clauseJoin                       // JOIN ... ON: no aggregate or window function
	clauseGroupBy                    // GROUP BY: no aggregate, window function or subquery
	clauseHaving                     // HAVING: no window function
)

const (
	aliasGroupByHint  = "group by the source columns of the expression instead"
	aliasFilterHint   = "filter on the aggregate in HAVING, or on the window function in an outer query"
	aliasHavingHint   = "filter on the window function in an outer query"
	aliasConstantHint = "a constant groups nothing; drop the key"
	aliasCycleHint    = "write each alias's expression in full, over the source columns"
	aliasSubqueryHint = "compute the alias in a subquery and read its column in the outer query"
)

// resolveClickHouseAliases writes the ClickHouse select-list alias
// references of every SELECT in stmt as the aliased expressions, for target
// to (not ClickHouse).
func (r *aliasResolver) resolveClickHouseAliases(stmt ast.Statement) error {
	if stmt == nil {
		return nil
	}
	v := reflect.ValueOf(stmt)
	return r.walk(v, reflplan.Of(v.Type()))
}

var selectPtrType = reflect.TypeFor[*ast.SelectStatement]()
var tableOptionType = reflect.TypeFor[ast.TableOption]()

var identPtrType = reflect.TypeFor[*ast.Identifier]()

// aliasResolver visits every SELECT of a statement, inner SELECTs first, so
// a copied subquery already holds its own resolved references. The walk is
// reflective (like hazardWalk) and allocates nothing for a statement
// without select-list aliases; done keeps a SELECT reachable twice from
// being resolved twice.
type aliasResolver struct {
	to     keywords.SQLDialect
	done   []*ast.SelectStatement
	found  []*UnsupportedConstructError
	scope  *ast.SelectStatement
	sql    string
	lines  []int
	lambda bool
	forms  bool // the source can need formNode
}

func (r *aliasResolver) walk(v reflect.Value, p *reflplan.Plan) error {
	if !p.Reach {
		return nil
	}
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return nil
		}
		e := v.Elem()
		t := e.Type()
		if t == identPtrType {
			id, _ := e.Interface().(*ast.Identifier)
			r.quoteColumn(id)
			return nil
		}
		return r.walk(e, reflplan.Of(t))
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		outer := r.scope
		if p.Type == selectPtrType {
			r.scope, _ = v.Interface().(*ast.SelectStatement)
		}
		if err := r.walk(v.Elem(), p.Elem); err != nil {
			return err
		}
		r.scope = outer
		if p.Type != selectPtrType {
			return nil
		}
		s, ok := v.Interface().(*ast.SelectStatement)
		if !ok || slices.Contains(r.done, s) {
			return nil
		}
		r.selectForms(s)
		if hasAliasedColumn(s) {
			r.done = append(r.done, s)
			if err := resolveSelectAliases(s, r.to); err != nil {
				return err
			}
		}
		return r.afterAliases(s)
	case reflect.Struct:
		if p.Type == tableOptionType {
			return nil // engine arguments: a word is a setting or a name, not a column
		}
		if r.forms {
			r.formNode(v, p.Type)
		}
		for _, f := range p.Fields {
			if err := r.walk(v.Field(f.Index), f.Plan); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if err := r.walk(v.Index(i), p.Elem); err != nil {
				return err
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if err := r.walk(iter.Value(), p.Elem); err != nil {
				return err
			}
		}
	}
	return nil
}

// aliasReferenced reports whether s may hold a reference that
// resolveSelectAliases rewrites: an unqualified name equal to a select-list
// alias, at any site it visits, other than a bare ORDER BY key and the
// alias's own expression. It visits the same slots without building the
// alias tables, so a SELECT whose aliases are only output names (or only
// bare ORDER BY keys) costs one walk.
func aliasReferenced(s *ast.SelectStatement) bool {
	found := false
	self := ""
	probe := func(_ any, _ reflect.Value, id *ast.Identifier) bool {
		if !found && id != nil && id.Table == "" && id.Name != "" && id.Name != "*" && id.Name != self &&
			isSelectAlias(s, id.Name) {
			found = true
		}
		return false
	}
	for i, c := range s.Columns {
		switch c := c.(type) {
		case *ast.AliasedExpression:
			if c != nil {
				self = c.Alias
				walkExpr(reflect.ValueOf(&c.Expr).Elem(), probe)
				self = ""
			}
		case *ast.Identifier:
			probe(nil, reflect.Value{}, c)
		default:
			walkExpr(reflect.ValueOf(&s.Columns[i]).Elem(), probe)
		}
		if found {
			return true
		}
	}
	walkExpr(reflect.ValueOf(&s.Where).Elem(), probe)
	for i := range s.Joins {
		walkExpr(reflect.ValueOf(&s.Joins[i].Condition).Elem(), probe)
	}
	walkExpr(reflect.ValueOf(s.GroupBy), probe)
	walkExpr(reflect.ValueOf(&s.Having).Elem(), probe)
	walkExpr(reflect.ValueOf(&s.Qualify).Elem(), probe)
	walkExpr(reflect.ValueOf(&s.Windows).Elem(), probe)
	for i := range s.OrderBy {
		if _, ok := s.OrderBy[i].Expression.(*ast.Identifier); ok {
			continue // a bare ORDER BY key stays
		}
		walkExpr(reflect.ValueOf(&s.OrderBy[i].Expression).Elem(), probe)
	}
	for i := range s.DistinctOnColumns {
		if _, ok := s.DistinctOnColumns[i].(*ast.Identifier); ok {
			continue // a bare DISTINCT ON key stays, as in ORDER BY
		}
		walkExpr(reflect.ValueOf(&s.DistinctOnColumns[i]).Elem(), probe)
	}
	return found
}

// isSelectAlias reports whether name is the alias of a select-list
// expression of s.
func isSelectAlias(s *ast.SelectStatement, name string) bool {
	for _, c := range s.Columns {
		if a, ok := c.(*ast.AliasedExpression); ok && a != nil && a.Alias == name && a.Expr != nil {
			return true
		}
	}
	return false
}

func hasAliasedColumn(s *ast.SelectStatement) bool {
	for _, c := range s.Columns {
		if a, ok := c.(*ast.AliasedExpression); ok && a != nil && a.Alias != "" && a.Expr != nil {
			return true
		}
	}
	return false
}

// chAliases resolves the alias references of one SELECT.
type chAliases struct {
	s  *ast.SelectStatement
	to keywords.SQLDialect
	// byName holds the aliases that name one select-list expression (or
	// the same expression twice); a name given to two different ones is
	// left alone (ClickHouse rejects it, Code 179).
	byName map[string]*ast.AliasedExpression
	// templates holds each alias's expression with the references to other
	// aliases expanded; expanded marks those that held one.
	templates map[string]ast.Expression
	expanded  map[string]bool
	// sizes holds the node count of each template, volatile the templates
	// with a nondeterministic call, and copied the nodes the SELECT's
	// references have copied so far (clickhouse_alias_guard.go).
	sizes    map[string]int
	volatile map[string]bool
	copied   int
}

func resolveSelectAliases(s *ast.SelectStatement, to keywords.SQLDialect) error {
	if !aliasReferenced(s) {
		return nil
	}
	r := &chAliases{s: s, to: to, byName: map[string]*ast.AliasedExpression{},
		templates: map[string]ast.Expression{}, expanded: map[string]bool{},
		sizes: map[string]int{}, volatile: map[string]bool{}}
	r.collect()
	if len(r.byName) == 0 {
		return nil
	}
	// Every template is built from the expressions as written, before any
	// of them is changed in place.
	names := make([]string, 0, len(r.byName))
	for name := range r.byName {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if _, err := r.template(name, nil); err != nil {
			return err
		}
	}
	for i, c := range s.Columns {
		switch c := c.(type) {
		case *ast.AliasedExpression:
			if c == nil {
				continue
			}
			if r.byName[c.Alias] == c {
				if r.expanded[c.Alias] {
					if err := r.spend(c.Alias, nil); err != nil {
						return err
					}
					c.Expr = r.copyOf(c.Alias)
				}
				continue
			}
			if err := r.replaceIn(reflect.ValueOf(&c.Expr).Elem(), c.Alias, clauseAny); err != nil {
				return err
			}
		case *ast.Identifier:
			// A bare reference keeps its output name.
			if name, ok := r.ref(c, ""); ok {
				if err := r.allowed(name, c, clauseAny); err != nil {
					return err
				}
				s.Columns[i] = &ast.AliasedExpression{Expr: r.copyOf(name), Alias: name}
			}
		default:
			if err := r.replaceIn(reflect.ValueOf(&s.Columns[i]).Elem(), "", clauseAny); err != nil {
				return err
			}
		}
	}
	if err := r.replaceIn(reflect.ValueOf(&s.Where).Elem(), "", clauseWhere); err != nil {
		return err
	}
	for i := range s.Joins {
		if err := r.replaceIn(reflect.ValueOf(&s.Joins[i].Condition).Elem(), "", clauseJoin); err != nil {
			return err
		}
	}
	if err := r.groupBy(s.GroupBy); err != nil {
		return err
	}
	if err := r.replaceIn(reflect.ValueOf(&s.Having).Elem(), "", clauseHaving); err != nil {
		return err
	}
	if err := r.replaceIn(reflect.ValueOf(&s.Qualify).Elem(), "", clauseAny); err != nil {
		return err
	}
	if err := r.replaceIn(reflect.ValueOf(&s.Windows).Elem(), "", clauseAny); err != nil {
		return err
	}
	for i := range s.OrderBy {
		// Every engine reads a bare ORDER BY key as the alias.
		if id, ok := s.OrderBy[i].Expression.(*ast.Identifier); ok {
			if _, ok := r.ref(id, ""); ok {
				continue
			}
		}
		if err := r.replaceIn(reflect.ValueOf(&s.OrderBy[i].Expression).Elem(), "", clauseAny); err != nil {
			return err
		}
	}
	return r.distinctOn(s.DistinctOnColumns)
}

// ref reports the alias an unqualified name refers to, outside the
// expression of alias self. ClickHouse names are case-sensitive.
func (r *chAliases) ref(id *ast.Identifier, self string) (string, bool) {
	if id == nil || id.Table != "" || id.Name == "" || id.Name == "*" || id.Name == self {
		return "", false
	}
	if _, ok := r.byName[id.Name]; !ok {
		return "", false
	}
	return id.Name, true
}

// template returns the expression of alias name with the references to
// other aliases expanded. stack holds the aliases being expanded.
func (r *chAliases) template(name string, stack []string) (ast.Expression, error) {
	if t, ok := r.templates[name]; ok {
		return t, nil
	}
	al := r.byName[name]
	if slices.Contains(stack, name) {
		cycle := slices.Clone(stack[slices.Index(stack, name):])
		slices.Sort(cycle)
		return nil, r.refuse(fmt.Sprintf("ClickHouse aliases that refer to each other (%s)", strings.Join(cycle, ", ")),
			"ClickHouse resolves such a cycle its own way (it rejects some and runs SELECT a AS b, b AS a with the columns swapped), so no translation keeps its meaning",
			aliasCycleHint, al)
	}
	c, ok := cloneExpression(al.Expr)
	if !ok {
		return nil, r.refuse(fmt.Sprintf("ClickHouse alias %s that cannot be copied", name),
			"ClickHouse reads its name as the alias, which other engines read as a column", aliasCycleHint, al)
	}
	stack = append(stack, name)
	changed := false
	size := countNodes(c)
	var walkErr error
	walkExpr(reflect.ValueOf(&c).Elem(), func(parent any, slot reflect.Value, id *ast.Identifier) bool {
		other, ok := r.ref(id, name)
		if !ok || walkErr != nil {
			return false
		}
		t, err := r.template(other, stack)
		if err == nil {
			err = r.expandable(name, other, size, al)
		}
		if err != nil {
			walkErr = err
			return false
		}
		size += r.sizes[other] - 1
		cp, ok := cloneExpression(t)
		if !ok || !setSlot(slot, groupUnder(parent, cp)) {
			return false
		}
		changed = true
		return true
	})
	if walkErr != nil {
		return nil, walkErr
	}
	r.templates[name] = c
	r.expanded[name] = changed
	r.sizes[name] = size
	r.volatile[name] = hasVolatileCall(c)
	return c, nil
}

// copyOf returns a fresh copy of the template of alias name.
func (r *chAliases) copyOf(name string) ast.Expression {
	c, ok := cloneExpression(r.templates[name])
	if !ok {
		// Templates are copies made by cloneExpression, so they copy again.
		return r.templates[name]
	}
	return c
}

// replaceIn writes each alias reference under v (outside the expression of
// alias self) as the aliased expression allowed in clause.
func (r *chAliases) replaceIn(v reflect.Value, self string, clause aliasClause) error {
	var err error
	walkExpr(v, func(parent any, slot reflect.Value, id *ast.Identifier) bool {
		name, ok := r.ref(id, self)
		if !ok || err != nil {
			return false
		}
		if err = r.allowed(name, id, clause); err != nil {
			return false
		}
		return setSlot(slot, groupUnder(parent, r.copyOf(name)))
	})
	return err
}

// allowed returns the refusal of a reference to alias name in clause, or nil.
func (r *chAliases) allowed(name string, id *ast.Identifier, clause aliasClause) error {
	if err := r.spend(name, id); err != nil {
		return err
	}
	agg, win, sub := exprKinds(r.templates[name])
	switch clause {
	case clauseGroupBy:
		if agg || win || sub {
			return r.refuseAt(fmt.Sprintf("ClickHouse alias %s of an aggregate, window function or subquery in GROUP BY", name),
				"GROUP BY cannot hold it", aliasGroupByHint, id)
		}
	case clauseWhere, clauseJoin:
		if agg || win {
			where := "WHERE"
			if clause == clauseJoin {
				where = "JOIN ... ON"
			}
			return r.refuseAt(fmt.Sprintf("ClickHouse alias %s of an aggregate or window function in %s", name, where),
				where+" cannot hold it", aliasFilterHint, id)
		}
	case clauseHaving:
		if win {
			return r.refuseAt(fmt.Sprintf("ClickHouse alias %s of a window function in HAVING", name),
				"HAVING cannot hold it", aliasHavingHint, id)
		}
	}
	return nil
}

// groupBy resolves the GROUP BY keys: bare keys at any depth of ROLLUP(),
// CUBE(), GROUPING SETS and row values, and the references inside other
// key expressions.
func (r *chAliases) groupBy(list []ast.Expression) error {
	for i, k := range list {
		switch k := k.(type) {
		case *ast.RollupExpression:
			if k != nil {
				if err := r.groupBy(k.Expressions); err != nil {
					return err
				}
			}
		case *ast.CubeExpression:
			if k != nil {
				if err := r.groupBy(k.Expressions); err != nil {
					return err
				}
			}
		case *ast.GroupingSetsExpression:
			if k != nil {
				for _, set := range k.Sets {
					if err := r.groupBy(set); err != nil {
						return err
					}
				}
			}
		case *ast.TupleExpression:
			if k != nil {
				if err := r.groupBy(k.Expressions); err != nil {
					return err
				}
			}
		case *ast.Identifier:
			name, ok := r.ref(k, "")
			if !ok {
				continue
			}
			if err := r.allowed(name, k, clauseGroupBy); err != nil {
				return err
			}
			t := r.templates[name]
			if x, ok := t.(*ast.Identifier); ok && x != nil && x.Table == "" && x.Name == name {
				continue // a AS a: the key already names the column
			}
			// The other engines read the name as a table column first, so
			// the key is the expression even when the SELECT shows no such
			// column.
			if constantGroupKey(t, r.to) {
				return r.refuseAt(fmt.Sprintf("ClickHouse alias %s of a constant as a GROUP BY key", name),
					"written as the constant it would be a select-list position or an invalid GROUP BY key", aliasConstantHint, k)
			}
			list[i] = r.copyOf(name)
		default:
			if err := r.replaceIn(reflect.ValueOf(&list[i]).Elem(), "", clauseGroupBy); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *chAliases) refuse(construct, why, hint string, al *ast.AliasedExpression) error {
	var id *ast.Identifier
	if al != nil {
		ast.Inspect(al.Expr, func(n ast.Node) bool {
			if x, ok := n.(*ast.Identifier); ok && x != nil && x.Pos.Line > 0 && id == nil {
				id = x
			}
			return id == nil
		})
	}
	return r.refuseAt(construct, why, hint, id)
}

func (r *chAliases) refuseAt(construct, why, hint string, id *ast.Identifier) error {
	e := &UnsupportedConstructError{Construct: construct, Target: r.to, Hint: hint}
	if id != nil {
		e.Pos = id.Pos
	}
	if e.Pos.Line == 0 {
		e.Pos = r.s.Pos
	}
	e.Reason = fmt.Sprintf("%s: ClickHouse reads the name as the alias, %s; written for %s the reference would name a column",
		construct, why, r.to)
	return e
}
