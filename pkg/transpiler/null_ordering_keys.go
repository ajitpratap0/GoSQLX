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
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

type sqliteOrderAlias struct {
	position  int
	pgName    string
	duplicate bool
}

// SQLite uses the first explicit alias, even after a projected input of
// the same name. A preceding * has unknown width and may itself introduce
// a matching name, so leave the position unknown.
func sqliteAliasPositions(cols []ast.Expression) map[string]sqliteOrderAlias {
	var names map[string]sqliteOrderAlias
	star := false
	for i, col := range cols {
		expr, a, _ := unalias(col)
		if isStarItem(expr) {
			// t."*" is one column. Only the last part matters for "t".*.
			if id, ok := expr.(*ast.Identifier); !ok || !id.Quotes.Part(0) {
				star = true
				continue
			}
		}
		if a == nil {
			continue
		}
		if names == nil {
			names = make(map[string]sqliteOrderAlias)
		}
		name := foldOrderName(a.Alias)
		if first, exists := names[name]; exists {
			first.duplicate = true
			names[name] = first
			continue
		}
		entry := sqliteOrderAlias{pgName: name}
		if !star {
			entry.position = i + 1
		}
		if a.AliasQuote.Part(0) {
			entry.pgName = a.Alias
		}
		names[name] = entry
	}
	// An unaliased input can make the PostgreSQL output name ambiguous,
	// but it must never supply the alias position.
	if names == nil {
		return nil
	}
	if star {
		// A wildcard can introduce any output name, even one with the
		// same spelling as the alias. An alias before it still has a
		// known position. One after it may also lose to an expanded name.
		for name, a := range names {
			a.duplicate = true
			names[name] = a
		}
		return names
	}
	for _, col := range cols {
		id := caseOrderColumn(col, false)
		if id == nil {
			continue
		}
		name := foldOrderName(id.Name)
		if a, ok := names[name]; ok && a.pgName == pgOrderName(id) {
			a.duplicate = true
			names[name] = a
		}
	}
	return names
}

// SQLite's optional alias quotes can disappear while the sort key stays
// quoted. PostgreSQL folds AS A to a, so ORDER BY "A" could fail or sort
// an input column. Duplicate outputs can also make a bare key ambiguous.
// Use the output position without renaming or repeating the expression.
func sqliteOrderAliases(list []ast.OrderByExpression, cols []ast.Expression) error {
	var names map[string]sqliteOrderAlias
	for i, key := range list {
		id := caseOrderColumn(key.Expression, false)
		if id == nil || id.Table != "" {
			continue
		}
		if names == nil {
			names = sqliteAliasPositions(cols)
			if names == nil {
				return nil
			}
		}
		a, ok := names[foldOrderName(id.Name)]
		if !ok || (!a.duplicate && a.pgName == pgOrderName(id)) {
			continue
		}
		if a.position == 0 {
			return &UnsupportedConstructError{
				Construct: "ORDER BY alias after a wildcard", Target: dPostgres, Pos: id.Pos,
				Hint: "list the columns explicitly so the alias position is known",
			}
		}
		list[i].Expression = &ast.LiteralValue{Type: "int", Value: strconv.Itoa(a.position)}
	}
	return nil
}

// constantKey reports whether e is a sort key whose NULL placement cannot
// matter: NULL (ORDER BY NULL sorts nothing), any other literal in a window or
// aggregate ORDER BY, a non-integer literal in a statement ORDER BY (an
// integer there is a column position), and a call without arguments that
// never returns NULL (RANDOM(), NOW(), NEWID(), ...).
func constantKey(e ast.Expression, ctx *selectCtx) bool {
	switch x := e.(type) {
	case *ast.LiteralValue:
		if x == nil {
			return false
		}
		return strings.EqualFold(x.Type, "null") || ctx == nil || !strings.EqualFold(x.Type, "int")
	case *ast.FunctionCall:
		return x != nil && len(x.Arguments) == 0 && x.Over == nil && x.Filter == nil && nonNullCalls[strings.ToUpper(x.Name)]
	}
	return false
}

// nonNullCalls never return NULL when called without arguments.
var nonNullCalls = map[string]bool{
	"RANDOM": true, "RAND": true, "NEWID": true, "UUID": true, "GEN_RANDOM_UUID": true, "GENERATEUUIDV4": true,
	"NOW": true, "CURRENT_TIMESTAMP": true, "GETDATE": true, "SYSDATE": true, "SYSTIMESTAMP": true,
	"SYSDATETIME": true, "LOCALTIMESTAMP": true, "TODAY": true,
}

// sortKey returns the expression the CASE key tests for NULL: e itself for a
// window or aggregate key, the select-list expression a position or alias
// names in a statement ORDER BY, or the result column name where the ORDER BY
// sees only those (a set operation or a derived-table wrapper). It refuses a
// key it cannot resolve.
func (w *nullOrderWalk) sortKey(e ast.Expression, ctx *selectCtx) ast.Expression {
	if ctx == nil {
		return cloneExpr(e)
	}
	target, alias, resolved := resolveSelectItem(e, ctx.cols)
	if lit, ok := e.(*ast.LiteralValue); ok && lit != nil && !resolved {
		w.refuse("position " + literalText(lit) + ", which names no single select-list expression")
		return nil
	}
	if ctx.byName {
		switch {
		case alias != nil:
			return &ast.Identifier{Name: alias.Alias, Quotes: alias.AliasQuote}
		case resolved:
			if id, ok := target.(*ast.Identifier); ok && id != nil {
				return columnName(id)
			}
			w.refuse("position naming an unnamed result column")
			return nil
		}
		if id, ok := e.(*ast.Identifier); ok && id != nil {
			return columnName(id)
		}
		w.refuse("expression that is not a result column name")
		return nil
	}
	if !resolved {
		target = e
	}
	return cloneExpr(target)
}

// resultColumn returns the ORDER BY key e of a query sorted by its result
// column names (a set operation, or the derived table a query is wrapped in)
// as the name of the column it sorts: the alias it names, or the name of the
// select-list item it repeats (t.a for a select item t.a or a, an expression
// for the same expression AS name). In a derived-table wrapper a position is
// spelled as the name of the column it numbers too; elsewhere, and over *, it
// is kept. It refuses a key that names no column.
//
//	SELECT DISTINCT t.a AS x FROM t ORDER BY t.a, 1
//	SELECT * FROM (SELECT DISTINCT t.a AS x FROM t) ordered ORDER BY ..., x
func (w *nullOrderWalk) resultColumn(e ast.Expression, ctx *selectCtx) ast.Expression {
	if lit, ok := e.(*ast.LiteralValue); ok && lit != nil {
		if ctx.derived {
			if target, alias, ok := resolveSelectItem(lit, ctx.cols); ok {
				if alias != nil {
					return &ast.Identifier{Name: alias.Alias, Quotes: alias.AliasQuote}
				}
				if id, isID := target.(*ast.Identifier); isID && id != nil {
					return columnName(id)
				}
			}
		}
		return e // a position over * or an unnamed column, or a constant
	}
	id, _ := e.(*ast.Identifier)
	if id != nil && id.Table == "" {
		for _, c := range ctx.cols {
			if a, ok := c.(*ast.AliasedExpression); ok && a != nil && strings.EqualFold(a.Alias, id.Name) {
				return &ast.Identifier{Name: a.Alias, Quotes: a.AliasQuote}
			}
		}
	}
	star := false
	for _, c := range ctx.cols {
		if isStarItem(c) {
			star = true
			continue
		}
		expr, alias, ok := unalias(c)
		if !ok || !sameColumnRef(e, expr) {
			continue
		}
		if alias != nil {
			return &ast.Identifier{Name: alias.Alias, Quotes: alias.AliasQuote}
		}
		if cid, ok := expr.(*ast.Identifier); ok && cid != nil {
			return columnName(cid)
		}
	}
	if id != nil && star {
		// The column comes through a * of the select list under its own name.
		return columnName(id)
	}
	w.refuse("key " + exprText(e) + ", which names no result column the sorted derived table or set operation has")
	return nil
}

// derivedKeyName returns the lower-case result column name a key of a
// derived-table wrapper sorts (a name, or a position of a named item), or "".
func derivedKeyName(e ast.Expression, ctx *selectCtx) string {
	switch x := e.(type) {
	case *ast.Identifier:
		if x != nil && x.Table == "" {
			return strings.ToLower(x.Name)
		}
	case *ast.LiteralValue:
		target, alias, ok := resolveSelectItem(x, ctx.cols)
		if !ok {
			return ""
		}
		if alias != nil {
			return strings.ToLower(alias.Alias)
		}
		if id, isID := target.(*ast.Identifier); isID && id != nil {
			return strings.ToLower(id.Name)
		}
	}
	return ""
}

// sameColumnRef reports whether the ORDER BY key e repeats the select-list
// item c: the same column (a qualifier on only one side, or the same one on
// both), or the same expression.
func sameColumnRef(e, c ast.Expression) bool {
	if a, ok := e.(*ast.Identifier); ok && a != nil {
		b, ok := c.(*ast.Identifier)
		return ok && b != nil && strings.EqualFold(a.Name, b.Name) &&
			(a.Table == "" || b.Table == "" || strings.EqualFold(a.Table, b.Table))
	}
	t := exprText(e)
	return t != "" && t == exprText(c)
}

func exprText(e ast.Expression) string {
	if s, ok := e.(interface{ SQL() string }); ok && s != nil {
		return s.SQL()
	}
	return ""
}

// columnName returns the unqualified name of the column id, keeping the
// delimiters its name part needs.
func columnName(id *ast.Identifier) *ast.Identifier {
	out := &ast.Identifier{Name: id.Name, Quoted: id.Quoted, QuoteStyle: id.QuoteStyle}
	if id.Quotes.Part(0) {
		out.Quotes = ast.QuotedName(id.Quotes.Style())
	} else if id.Quotes.HasStyle() {
		out.Quotes = ast.NameQuoteOf(id.Quotes.Style())
	}
	return out
}

func isBareColumn(e ast.Expression) bool {
	id, ok := e.(*ast.Identifier)
	return ok && id != nil
}

func literalText(l *ast.LiteralValue) string {
	if s, ok := l.Value.(string); ok {
		return s
	}
	return ""
}

// resolveSelectItem returns the select-list expression a statement ORDER BY
// key names: the n-th item for the integer n, or the aliased item for a bare
// name equal to an alias (a select alias takes precedence over a column of
// the same name in every engine here). alias is the item's alias, if any.
func resolveSelectItem(e ast.Expression, cols []ast.Expression) (ast.Expression, *ast.AliasedExpression, bool) {
	switch x := e.(type) {
	case *ast.LiteralValue:
		if x == nil || !strings.EqualFold(x.Type, "int") {
			return nil, nil, false
		}
		n, err := strconv.Atoi(literalText(x))
		if err != nil || n < 1 || n > len(cols) {
			return nil, nil, false
		}
		for _, c := range cols[:n] {
			if isStarItem(c) {
				return nil, nil, false
			}
		}
		return unalias(cols[n-1])
	case *ast.Identifier:
		if x == nil || x.Table != "" {
			return nil, nil, false
		}
		for _, c := range cols {
			if a, ok := c.(*ast.AliasedExpression); ok && a != nil && strings.EqualFold(a.Alias, x.Name) {
				return a.Expr, a, a.Expr != nil
			}
		}
	}
	return nil, nil, false
}

func unalias(e ast.Expression) (ast.Expression, *ast.AliasedExpression, bool) {
	if a, ok := e.(*ast.AliasedExpression); ok && a != nil {
		return a.Expr, a, a.Expr != nil
	}
	return e, nil, e != nil
}

func isStarItem(e ast.Expression) bool {
	switch x := e.(type) {
	case *ast.Identifier:
		return x != nil && x.Name == "*"
	case *ast.StarExpression:
		return x != nil
	case *ast.AliasedExpression:
		return x != nil && isStarItem(x.Expr)
	}
	return false
}
