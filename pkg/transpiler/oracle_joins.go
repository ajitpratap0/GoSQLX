// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package transpiler

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/transpiler/rules"
)

func hasOuterMarker(sql string) bool {
	return strings.IndexByte(sql, '+') >= 0 && afterSpace(sql, '+', func(before string) bool {
		return strings.HasSuffix(before, "(") || len(before) > 0 && before[len(before)-1] >= 128
	})
}

func translateOracleJoins(stmt ast.Statement, to keywords.SQLDialect, index int, refused *refusals) {
	failed := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if m, ok := n.(*ast.OuterJoinMarker); ok && !failed {
			if id, ok := m.Expr.(*ast.Identifier); ok {
				refused.add(index, &UnsupportedConstructError{Construct: hzOuterJoin.name, Pos: id.Pos, Target: to, Hint: "put the marked column in a WHERE condition between comma tables"})
				failed = true
			}
		}
		if s, ok := n.(*ast.SelectStatement); ok && s.Where != nil {
			if why := oracleJoinBlock(s, to); why != "" {
				failed = true
				refused.add(index, &UnsupportedConstructError{Construct: hzOuterJoin.name, Pos: s.Pos, Target: to, Hint: why})
			}
		}
		return true
	})
	if failed {
		// Do not report the same markers again in the target syntax check.
		stripOuterMarkers(stmt)
	}
}

func stripOuterMarkers(stmt ast.Statement) {
	_ = rules.RewriteExpressions(stmt, func(e ast.Expression) (ast.Expression, error) {
		if m, ok := e.(*ast.OuterJoinMarker); ok {
			return m.Expr, nil
		}
		return nil, nil
	})
}

type oracleJoinTable struct {
	name   string
	quote  ast.NameQuote
	on     []ast.Expression
	needs  map[int]bool
	placed bool
}

// Oracle folds bare table names and aliases to upper case.
// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Database-Object-Names-and-Qualifiers.html
func oracleTableKey(name string, quoted bool) string {
	if quoted {
		return name
	}
	return strings.ToUpper(name)
}

// Oracle allows several preserved tables to supply one optional table.
// Only predicates carrying the marker participate in null extension.
// https://docs.oracle.com/en/database/oracle/oracle-database/23/sqlrf/Joins.html
func oracleJoinBlock(s *ast.SelectStatement, to keywords.SQLDialect) string {
	var marked bool
	ast.Inspect(s.Where, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.SelectStatement:
			return false
		case *ast.OuterJoinMarker:
			marked = true
		}
		return !marked
	})
	if !marked {
		return ""
	}
	if len(s.Joins) > 0 {
		return "use either ANSI joins or (+) throughout the query block"
	}
	tables := make([]oracleJoinTable, len(s.From))
	lookup := make(map[string]int)
	for i, r := range s.From {
		name, quote := r.Alias, r.AliasQuote
		if name == "" {
			parts, n := r.NameDots().Parts(r.Name, r.NameQuote)
			if n > len(parts) || r.Name == "" {
				return "give every table a distinct alias"
			}
			name, quote = parts[n-1], r.NameQuote&columnQuoteMask
		}
		key := oracleTableKey(name, quote.Part(0))
		if _, ok := lookup[key]; ok {
			return "give every table a distinct alias"
		}
		tables[i] = oracleJoinTable{name: name, quote: quote, needs: make(map[int]bool)}
		lookup[key] = i
	}
	var where []ast.Expression
	var collect func(ast.Expression) string
	collect = func(e ast.Expression) string {
		if b, ok := withoutParens(e).(*ast.BinaryExpression); ok && !b.Not && strings.EqualFold(b.Operator, "AND") {
			if hint := collect(b.Left); hint != "" {
				return hint
			}
			return collect(b.Right)
		}
		optional := -1
		marker, invalid := false, false
		var refs []int
		ast.Inspect(e, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.InExpression:
				invalid = true
			case *ast.SelectStatement:
				invalid = true
				return false
			case *ast.BinaryExpression:
				if strings.EqualFold(x.Operator, "OR") {
					invalid = true
				}
			case *ast.OuterJoinMarker:
				marker = true
				id, ok := x.Expr.(*ast.Identifier)
				if !ok {
					invalid = true
					return false
				}
				i, ok := lookup[oracleTableKey(id.Table, id.Quotes.Part(1))]
				if !ok || optional >= 0 && optional != i {
					invalid = true
				}
				optional = i
				return false
			case *ast.Identifier:
				i, ok := lookup[oracleTableKey(x.Table, x.Quotes.Part(1))]
				if !ok {
					invalid = true
				}
				refs = append(refs, i)
			}
			return true
		})
		if !marker {
			where = append(where, andOperand(e))
			return ""
		}
		if invalid || optional < 0 {
			return "qualify the columns and keep (+) on one table outside OR, IN and subqueries"
		}
		t := &tables[optional]
		for _, i := range refs {
			if i != optional {
				t.needs[i] = true
			}
		}
		t.on = append(t.on, e)
		return ""
	}
	if hint := collect(s.Where); hint != "" {
		return hint
	}
	// Choose the first available table to preserve the original order when possible.
	var order []int
	reordered := false
	for len(order) < len(tables) {
		next := -1
	candidate:
		for i, t := range tables {
			if t.placed {
				continue
			}
			if len(t.on) > 0 && len(t.needs) == 0 {
				return "join the marked table to a preserved table"
			}
			for dep := range t.needs {
				if !tables[dep].placed {
					continue candidate
				}
			}
			next = i
			break
		}
		if next < 0 {
			return "remove the cycle between the tables marked with (+)"
		}
		tables[next].placed = true
		reordered = reordered || next != len(order)
		order = append(order, next)
	}
	if reordered {
		var columns []ast.Expression
		for _, c := range s.Columns {
			if id, ok := c.(*ast.Identifier); ok && id.Name == "*" && id.Table == "" {
				for _, t := range tables {
					columns = append(columns, &ast.Identifier{Name: "*", Table: t.name, Quotes: t.quote.AppendPart(false)})
				}
			} else {
				columns = append(columns, c)
			}
		}
		s.Columns = columns
	}
	for _, i := range order[1:] {
		j := ast.JoinClause{Type: "CROSS", Right: s.From[i]}
		if on := tables[i].on; len(on) > 0 {
			// Rewrite just the predicates moving into this ON clause.
			stripOuterMarkers(&ast.SelectStatement{Columns: on})
			j.Type, j.Condition = "LEFT", joinAnd(on)
		}
		s.Joins = append(s.Joins, j)
	}
	s.From = []ast.TableReference{s.From[order[0]]}
	s.TableName = s.From[0].Name
	s.Where = joinAnd(where)
	if to == dClickHouse {
		// ClickHouse otherwise fills unmatched columns with type defaults.
		// https://clickhouse.com/docs/operations/settings/settings#join_use_nulls
		s.Settings = append(s.Settings, ast.QuerySetting{Name: "join_use_nulls", Value: rowInt(1)})
	}
	return ""
}
