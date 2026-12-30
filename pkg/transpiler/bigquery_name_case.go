// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// BigQuery compares column names and aliases without regard to letter case,
// whether or not they are quoted. In PostgreSQL, Oracle and Snowflake a quoted
// name keeps its case, and in ClickHouse every name does, so "X" and x can be
// two names there and one in BigQuery, which then reads another column or
// table without an error:
//
//	SELECT -x AS "X" FROM t ORDER BY x   sorts by t.x; by the alias in BigQuery
//
// checkNameCase refuses such pairs. It sees the names the statement writes,
// not the schema: a quoted "X" that BigQuery matches to an unmentioned column x
// of another table is not found. Redshift compares quoted names without regard
// to case by default, and so do the other sources.

// nameCaseNeeded reports whether sql may hold two names that differ only in
// letter case in the source dialect and are one name in the target.
func nameCaseNeeded(sql string, from, to keywords.SQLDialect, prefilter bool) bool {
	if to != keywords.DialectBigQuery {
		return false
	}
	switch from {
	case dClickHouse:
		return true
	case dPostgres, dOracle, dSnowflake:
		return !prefilter || strings.IndexByte(sql, '"') >= 0
	}
	return false
}

// sourceName is a name as the source engine compares it.
type sourceName struct {
	text  string // as written, without delimiters
	canon string
	pos   models.Location
}

func (n sourceName) fold() string { return strings.ToLower(n.text) }

// nameCaseCheck walks one statement of the from dialect.
type nameCaseCheck struct {
	from   keywords.SQLDialect
	report func(a, b sourceName, what string)

	ranges []sourceName // table aliases and the names of unaliased tables
	tables []sourceName // unqualified names of aliased tables
	ctes   []sourceName
}

// checkNameCase calls report for each pair of names in stmt that differ only
// in letter case and that BigQuery could take for one another: table aliases
// and CTE names anywhere in the statement, and column names and column
// aliases within one SELECT. what says which kind of names they are.
func checkNameCase(stmt ast.Statement, from keywords.SQLDialect, report func(a, b sourceName, what string)) {
	if stmt == nil {
		return
	}
	c := &nameCaseCheck{from: from, report: report}
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectStatement:
			if x != nil {
				c.checkSelect(x)
			}
		case *ast.TableReference:
			if x != nil {
				c.addTable(x, models.Location{})
			}
		case ast.TableReference:
			c.addTable(&x, models.Location{})
		case *ast.CommonTableExpr:
			if x != nil {
				c.ctes = append(c.ctes, c.name(x.Name, x.NameQuote.Part(0), x.Pos))
			}
		}
		return true
	})
	// A table read under an alias is only looked up among the CTEs.
	c.pairs(append(c.ranges, c.ctes...), "table names or aliases")
	for _, t := range c.tables {
		for _, cte := range c.ctes {
			if c.clash(t, cte) {
				c.report(cte, t, "table names or aliases")
			}
		}
	}
}

func (c *nameCaseCheck) name(text string, quoted bool, pos models.Location) sourceName {
	n := sourceName{text: text, canon: text, pos: pos}
	switch {
	case quoted || c.from == dClickHouse:
	case c.from == dPostgres:
		n.canon = strings.ToLower(text)
	default:
		n.canon = strings.ToUpper(text)
	}
	return n
}

// clash reports whether a and b are two names in the source and one in
// BigQuery.
func (c *nameCaseCheck) clash(a, b sourceName) bool {
	return a.canon != b.canon && strings.EqualFold(a.text, b.text)
}

// pairs reports the first clash of each name with an earlier one.
func (c *nameCaseCheck) pairs(names []sourceName, what string) {
	first := make(map[string]sourceName, len(names))
	for _, n := range names {
		if prev, ok := first[n.fold()]; !ok {
			first[n.fold()] = n
		} else if c.clash(prev, n) {
			c.report(prev, n, what)
			return
		}
	}
}

// addTable records the names t brings into the statement. A TableReference
// has no position: pos is that of its SELECT, or zero. The walk meets the
// table of a SELECT a second time, without a position, which adds no pair.
func (c *nameCaseCheck) addTable(t *ast.TableReference, pos models.Location) {
	if t.Alias != "" {
		c.ranges = append(c.ranges, c.name(t.Alias, t.AliasQuote.Part(0), pos))
	}
	if t.Name == "" || t.TableFunc != nil || t.Stage {
		return
	}
	last := t.Name
	i := strings.LastIndexByte(last, '.')
	n := c.name(last[i+1:], t.NameQuote.Part(0), pos)
	switch {
	case t.Alias == "":
		c.ranges = append(c.ranges, n)
	case i < 0:
		c.tables = append(c.tables, n)
	}
}

// checkSelect compares the column names and aliases of one SELECT, without
// the queries nested in it, which have a scope of their own.
func (c *nameCaseCheck) checkSelect(s *ast.SelectStatement) {
	for i := range s.From {
		c.addTable(&s.From[i], s.Pos)
	}
	for i := range s.Joins {
		c.addTable(&s.Joins[i].Right, s.Pos)
	}
	type alias struct {
		sourceName
		column string // canonical name of the column it renames, if it does only that
	}
	var (
		aliases []alias
		outputs []sourceName
		refs    []sourceName // text and canon include the qualifier
	)
	for _, col := range s.Columns {
		switch x := col.(type) {
		case *ast.AliasedExpression:
			if x == nil || x.Alias == "" {
				continue
			}
			a := alias{sourceName: c.name(x.Alias, x.AliasQuote.Part(0), s.Pos)}
			if id, ok := x.Expr.(*ast.Identifier); ok && id != nil {
				a.column = c.name(id.Name, id.Quotes.Part(0), id.Pos).canon
				a.pos = id.Pos
			}
			aliases = append(aliases, a)
			outputs = append(outputs, a.sourceName)
		case *ast.Identifier:
			if x != nil && x.Name != "*" {
				outputs = append(outputs, c.name(x.Name, x.Quotes.Part(0), x.Pos))
			}
		}
	}

	// columns collects the column references under n. Where the select list's
	// aliases can be named, one that names an alias exactly is not a column,
	// and one that differs from an alias in letter case is read as the alias.
	columns := func(n ast.Node, seesAliases bool) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectStatement, *ast.SetOperation:
				return false
			case *ast.Identifier:
				if x == nil || x.Name == "*" {
					return true
				}
				ref := c.name(x.Name, x.Quotes.Part(0), x.Pos)
				if x.Table == "" && seesAliases {
					for _, a := range aliases {
						if a.canon == ref.canon {
							return true
						}
					}
					for _, a := range aliases {
						if c.clash(a.sourceName, ref) && a.column != ref.canon {
							c.report(a.sourceName, ref, "a column alias and a column name")
							return true
						}
					}
				}
				if x.Table != "" {
					// The qualifier's own case is compared among the tables.
					q := strings.ToLower(x.Table) + "."
					ref.text, ref.canon = q+ref.text, q+ref.canon
				}
				refs = append(refs, ref)
			}
			return true
		})
	}
	each := func(list []ast.Expression, seesAliases bool) {
		for _, e := range list {
			if e != nil {
				columns(e, seesAliases)
			}
		}
	}
	each(s.Columns, false)
	each(s.DistinctOnColumns, true)
	for i := range s.Joins {
		if s.Joins[i].Condition != nil {
			columns(s.Joins[i].Condition, false)
		}
		each(s.Joins[i].Using, false)
	}
	each([]ast.Expression{s.PrewhereClause, s.Where}, false)
	each(s.GroupBy, true)
	each([]ast.Expression{s.Having, s.Qualify}, true)
	for i := range s.OrderBy {
		if s.OrderBy[i].Expression != nil {
			columns(s.OrderBy[i].Expression, true)
		}
	}
	c.pairs(outputs, "column names or aliases")
	c.pairs(refs, "column names")
}

// nameCaseRefusal is the error for one pair that checkNameCase found.
func nameCaseRefusal(a, b sourceName, what string, to keywords.SQLDialect) *UnsupportedConstructError {
	pos := b.pos
	if pos.Line == 0 {
		pos = a.pos
	}
	name := func(n sourceName) string { return n.text[strings.LastIndexByte(n.text, '.')+1:] }
	x, y := name(a), name(b)
	if x == y {
		// Snowflake and Oracle read an unquoted id as ID, unlike "id".
		x, y = "quoted "+x, "unquoted "+y
	}
	return &UnsupportedConstructError{
		Construct: "names that differ only in letter case (" + x + " and " + y + ")",
		Pos:       pos, Target: to, Hint: "rename one of them",
		Reason: string(to) + " ignores letter case in names, so " + x + " and " + y + " (" + what + ") would be one name",
	}
}
