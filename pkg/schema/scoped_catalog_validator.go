// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ScopedCatalogValidator checks SELECT references against catalog tables in
// each query block. It reports incomplete checks for unsupported sources such
// as recursive CTEs and derived tables. DML keeps CatalogValidator's behavior.
type ScopedCatalogValidator struct {
	catalog *Catalog
}

// NewScopedCatalogValidator borrows cat. Calls can run concurrently while
// callers keep the catalog read-only.
func NewScopedCatalogValidator(cat *Catalog) *ScopedCatalogValidator {
	return &ScopedCatalogValidator{catalog: cat}
}

// Validate parses sql and returns semantic diagnostics separately from parse errors.
func (v *ScopedCatalogValidator) Validate(sql string) ([]ValidationError, error) {
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SQL: %w", err)
	}
	defer ast.ReleaseAST(tree)
	return v.ValidateAST(tree), nil
}

// ValidateAST checks tree without modifying it or taking ownership.
// A missing catalog or tree produces one error diagnostic.
func (v *ScopedCatalogValidator) ValidateAST(tree *ast.AST) []ValidationError {
	if v == nil || v.catalog == nil {
		return []ValidationError{{Severity: "error", Message: "catalog is nil"}}
	}
	if tree == nil {
		return []ValidationError{{Severity: "error", Message: "AST is nil"}}
	}
	check := scopeCheck{catalog: v.catalog}
	for _, stmt := range tree.Statements {
		switch s := stmt.(type) {
		case *ast.SelectStatement:
			check.query(s, nil)
		case *ast.SetOperation:
			check.incomplete("set operation")
		case *ast.PipeQuery:
			check.incomplete("pipe query")
		case *ast.InsertStatement, *ast.UpdateStatement, *ast.DeleteStatement:
			check.errs = append(check.errs, NewCatalogValidator(v.catalog).validateStatement(stmt)...)
		default:
			check.incomplete("unsupported statement")
		}
	}
	return check.errs
}

// ValidateQueryScoped checks an existing AST using the same rules as ScopedCatalogValidator.
func ValidateQueryScoped(tree *ast.AST, cat *Catalog) []ValidationError {
	return NewScopedCatalogValidator(cat).ValidateAST(tree)
}

type scopeCheck struct {
	catalog *Catalog
	errs    []ValidationError
}

type queryScope struct {
	outer           *queryScope
	sources         []scopeSource
	names           map[string]scopeName
	ctes            map[string]*Table
	merged          map[string]mergedKey
	coalesced       scopeSource // Local grouping identity for FULL JOIN outputs.
	skipSuggestions bool        // Lineage binds names without enumerating unrelated catalog entries.
}

// An incomplete source reserves its name but cannot establish a conflict
// or hide a conflict between two known sources.
type scopeName struct {
	known            int
	aliased, unknown bool
}

func (n scopeName) duplicate() bool { return n.known > 1 && n.aliased }

// Use the smallest rune in each simple-fold cycle to match strings.EqualFold.
func qualifierKey(name string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, name)
}

// Keep the exposed name separate from the physical name for alias hiding.
// A nil table reserves the local name after a failed or incomplete lookup.
type scopeSource struct {
	schema, name, physical string
	owner                  string // Canonical schema, retained when an alias hides the qualifier.
	table                  *Table
}

func (c *scopeCheck) incomplete(feature string) {
	c.errs = append(c.errs, ValidationError{Severity: "warning", Message: "catalog validation incomplete: " + feature})
}

func (c *scopeCheck) query(s *ast.SelectStatement, outer *queryScope) {
	if s.With != nil {
		if s.With.Recursive {
			c.incomplete("recursive WITH")
			return
		}
		if s.With.Declarations != "" || len(s.With.CTEs) == 0 {
			c.incomplete("WITH query")
			return
		}
		// Scalar WITH names can be used in expressions throughout the block.
		// Treating them as relations would invent missing-column errors.
		for _, def := range s.With.CTEs {
			if def != nil && def.ScalarExpr != nil {
				c.incomplete("scalar WITH")
				return
			}
		}
		outer = c.withScope(s.With, outer)
	}
	scope := &queryScope{outer: outer}
	for i := range s.From {
		c.bind(scope, &s.From[i])
	}
	// Commas split join operands, and a parenthesized right input has its
	// own join scope. Avoid checking these aliases against a flattened list.
	if unsupportedUsingChain(s) {
		c.incomplete("merged join columns")
		return
	}
	for i := range s.Joins {
		j := &s.Joins[i]
		// The parser also records the first FROM item as the left join input.
		if i == 0 && len(s.From) == 0 {
			c.bind(scope, &j.Left)
		}
		c.bind(scope, &j.Right)
		if strings.Contains(j.Type, "NATURAL") {
			c.incomplete("merged join columns")
			return
		}
		if len(j.Using) > 0 && !c.bindUsing(scope, j) {
			return
		}
		// Later join inputs are not visible to this predicate.
		c.expr(scope, j.Condition)
	}
	for _, e := range s.Columns {
		c.expr(scope, e)
	}
	c.expr(scope, s.Where)
	grouped, all := c.groupingExpressions(scope, s)
	for _, e := range grouped {
		c.expr(scope, e)
	}
	c.expr(scope, s.Having)
	for i := range s.Windows {
		c.expr(scope, &s.Windows[i])
	}
	if len(s.OrderBy) > 0 {
		aliases := collectSelectAliases(s.Columns)
		for _, ob := range s.OrderBy {
			if id, ok := ob.Expression.(*ast.Identifier); ok && id.Table == "" && aliases[strings.ToLower(id.Name)] {
				continue
			}
			c.expr(scope, ob.Expression)
		}
	}
	c.checkGrouping(scope, s, grouped, all)
}

// groupingExpressions returns the expressions the block groups by: the GROUP BY
// list with ordinals and SELECT aliases replaced by their select items, and
// ROLLUP, CUBE and GROUPING SETS flattened. all reports GROUP BY ALL, which
// groups by every select item that holds no aggregate.
func (c *scopeCheck) groupingExpressions(scope *queryScope, s *ast.SelectStatement) (grouped []ast.Expression, all bool) {
	items := make([]ast.Expression, len(s.Columns))
	aliases := make(map[string][]ast.Expression)
	wildcard := false
	for i, e := range s.Columns {
		if a, ok := e.(*ast.AliasedExpression); ok {
			e = a.Expr
			if a.Alias != "" {
				key := strings.ToLower(a.Alias)
				aliases[key] = append(aliases[key], e)
			}
		}
		if id, ok := e.(*ast.Identifier); ok && id.Name == "*" && !id.Quoted {
			wildcard = true
		}
		items[i] = e
	}

	if s.Extras != nil && s.Extras.GroupByModifiers.All {
		for _, e := range items {
			if !hasAggregate(e) {
				grouped = append(grouped, e)
			}
		}
		return grouped, true
	}

	var add func(e ast.Expression)
	add = func(e ast.Expression) {
		switch x := e.(type) {
		case *ast.RollupExpression:
			for _, sub := range x.Expressions {
				add(sub)
			}
			return
		case *ast.CubeExpression:
			for _, sub := range x.Expressions {
				add(sub)
			}
			return
		case *ast.GroupingSetsExpression:
			for _, set := range x.Sets {
				for _, sub := range set {
					add(sub)
				}
			}
			return
		case *ast.TupleExpression:
			for _, sub := range x.Expressions {
				add(sub)
			}
			return
		case *ast.LiteralValue:
			// An integer is the position of a select item. A wildcard
			// makes the positions unknown.
			n, err := strconv.Atoi(fmt.Sprint(x.Value))
			if err != nil || strings.EqualFold(x.Type, "string") || wildcard {
				break
			}
			if n < 1 || n > len(items) {
				c.errs = append(c.errs, ValidationError{
					Severity: "error",
					Message:  fmt.Sprintf("GROUP BY position %d is not in the select list", n),
				})
				return
			}
			grouped = append(grouped, items[n-1])
			return
		case *ast.Identifier:
			// An input column takes precedence over a select alias.
			if x.Table == "" {
				if named := aliases[strings.ToLower(x.Name)]; len(named) != 0 {
					if _, matches, known := scope.localMatches(x.Name, len(scope.sources)); len(matches) == 0 {
						grouped = append(grouped, named...)
						if known {
							return
						}
					}
				}
			}
		}
		grouped = append(grouped, e)
	}
	for _, e := range s.GroupBy {
		add(e)
	}
	return grouped, false
}

// hasAggregate reports whether e calls an aggregate function outside a window
// and outside a subquery.
func hasAggregate(e ast.Node) bool {
	found := false
	ast.Inspect(e, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.SelectStatement, *ast.SetOperation, *ast.PipeQuery:
			return false
		case *ast.FunctionCall:
			if x.Over == nil && aggregateFunctions[strings.ToLower(x.Name)] {
				found = true
			}
		}
		return !found
	})
	return found
}

// columnArguments returns the arguments of a call that can name columns: the
// date part of DATEDIFF(day, a, b), DATEADD(day, 1, a) or DATEPART(day, a) is a
// keyword.
func columnArguments(f *ast.FunctionCall) []ast.Expression {
	want := 0
	switch strings.ToLower(f.Name) {
	case "datediff", "dateadd", "datediff_big", "timestampdiff", "timestampadd":
		want = 3
	case "datepart", "datename":
		want = 2
	}
	if want == 0 || want != len(f.Arguments) {
		return nil
	}
	if id, ok := f.Arguments[0].(*ast.Identifier); ok && id.Table == "" && !id.Quoted && id.QuoteStyle == 0 && dateParts[strings.ToLower(id.Name)] {
		return f.Arguments[1:]
	}
	return nil
}

var dateParts = map[string]bool{
	"year": true, "quarter": true, "month": true, "dayofyear": true, "day": true,
	"week": true, "weekday": true, "hour": true, "minute": true, "second": true,
	"millisecond": true, "microsecond": true, "nanosecond": true,
	"yy": true, "yyyy": true, "qq": true, "q": true, "mm": true, "m": true, "dy": true,
	"y": true, "dd": true, "d": true, "wk": true, "ww": true, "dw": true, "hh": true,
	"mi": true, "n": true, "ss": true, "s": true, "ms": true, "mcs": true, "ns": true,
}

// Keep WITH declarations separate from FROM bindings. Each body can see
// earlier CTEs and enclosing queries, but not the consuming SELECT's aliases.
// A non-lateral derived query also inherits this frame without its siblings.
func (c *scopeCheck) withScope(with *ast.WithClause, outer *queryScope) *queryScope {
	scope := &queryScope{outer: outer, ctes: make(map[string]*Table, len(with.CTEs))}
	for _, def := range with.CTEs {
		if def == nil || def.Name == "" {
			c.incomplete("CTE declaration")
			continue
		}
		key := strings.ToLower(def.Name)
		if _, exists := scope.ctes[key]; exists {
			c.errs = append(c.errs, ValidationError{
				Severity: "error", Line: def.Pos.Line, Column: def.Pos.Column,
				Message: fmt.Sprintf("duplicate CTE name %q", def.Name),
			})
			scope.ctes[key] = nil
			continue
		}
		// Publish only after checking the body. A nil projection still
		// shadows any outer CTE or physical table with the same name.
		scope.ctes[key] = c.cteTable(def, scope)
	}
	return scope
}

func (c *scopeCheck) cteTable(def *ast.CommonTableExpr, scope *queryScope) *Table {
	body, ok := def.Statement.(*ast.SelectStatement)
	if !ok || body == nil || len(body.Columns) == 0 || def.Search != nil || def.Cycle != nil {
		c.incomplete("CTE body")
		return nil
	}
	c.query(body, scope)

	// A wildcard may stand for several columns, even with an explicit list.
	for _, expr := range body.Columns {
		if alias, ok := expr.(*ast.AliasedExpression); ok {
			expr = alias.Expr
		}
		var wildcard bool
		switch x := expr.(type) {
		case *ast.StarExpression:
			wildcard = true
		case *ast.Identifier:
			wildcard = x.Name == "*" && !x.Quoted
		case *ast.FieldAccessExpression:
			wildcard = x.Field == "*" && !x.Quoted
		}
		if wildcard {
			c.incomplete("CTE wildcard")
			return nil
		}
	}
	if n := len(def.Columns); n > len(body.Columns) {
		c.errs = append(c.errs, ValidationError{
			Severity: "error", Line: def.Pos.Line, Column: def.Pos.Column,
			Message: fmt.Sprintf("CTE %q declares %d columns but selects %d", def.Name, n, len(body.Columns)),
		})
		return nil
	} else if n > 0 && n < len(body.Columns) {
		// Dialects differ on whether a shorter list can rename a prefix.
		c.incomplete("partial CTE column list")
		return nil
	}

	table := NewTable(def.Name)
	for i, expr := range body.Columns {
		var name string
		if len(def.Columns) != 0 {
			name = def.Columns[i]
		} else {
			switch x := expr.(type) {
			case *ast.AliasedExpression:
				name = x.Alias
			case *ast.Identifier:
				if !isScopedPseudoColumn(x) {
					name = x.Name
				}
			}
		}
		if name == "" {
			c.incomplete("unnamed CTE output")
			return nil
		}
		if _, exists := table.GetColumn(name); exists {
			c.incomplete("duplicate CTE output")
			return nil
		}
		table.AddColumn(&Column{Name: name})
	}
	return table
}

func (scope *queryScope) cte(name string) (*Table, bool) {
	key := strings.ToLower(name)
	for s := scope; s != nil; s = s.outer {
		if table, found := s.ctes[key]; found {
			return table, true
		}
	}
	return nil, false
}

func (c *scopeCheck) bind(scope *queryScope, ref *ast.TableReference) {
	parts, n := ref.NameDots().Parts(ref.Name, ref.NameQuote)
	src := scopeSource{physical: ref.Name, name: ref.Name}
	var owner *Schema
	var err error
	switch {
	case ref.Subquery != nil:
		parent := scope.outer
		if ref.Lateral {
			parent = scope
		}
		c.query(ref.Subquery, parent)
		c.incomplete("derived table columns")
	case ref.Name == "" || ref.TableFunc != nil || ref.Stage || ref.IsFlowResult() || n > 2:
		c.incomplete("unsupported FROM source")
		// Keep the exposed name even when the catalog cannot resolve the
		// prefix. Parts returns at most three components, starting at the left.
		for n > len(parts) {
			src.name = src.name[len(parts[0])+1:]
			parts, n = ref.NameDots().Parts(src.name, ref.NameQuote)
		}
		if n >= 2 {
			src.schema, src.name = parts[n-2], parts[n-1]
		}
	default:
		if n == 1 {
			if table, found := scope.cte(parts[0]); found {
				src.table = table
				break
			}
			owner, src.table, err = c.catalog.ResolveTable(parts[0])
		} else {
			src.schema, src.name = parts[0], parts[1]
			if owner, _ = c.catalog.GetSchema(src.schema); owner != nil {
				src.table, _ = owner.GetTable(src.name)
			}
		}
		if err != nil {
			c.errs = append(c.errs, ValidationError{Severity: "error", Message: err.Error()})
		} else if src.table == nil {
			d := ValidationError{Severity: "error", Message: fmt.Sprintf("table %q does not exist in schema", ref.Name)}
			if owner != nil && !scope.skipSuggestions {
				d.Suggestion = NewValidator(owner).suggestTable(src.name)
			}
			c.errs = append(c.errs, d)
		} else {
			src.schema, src.owner = owner.Name, owner.Name
		}
	}
	if src.table != nil && ref.ColumnAliases != nil {
		// The source column names no longer describe the projection.
		c.incomplete("column alias list")
		src.table = nil
	}
	if ref.Alias != "" {
		src.name, src.schema = ref.Alias, ""
	}
	c.registerSource(scope, src, ref.Alias != "")
}

// registerSource applies the same alias rules to physical and derived inputs.
func (c *scopeCheck) registerSource(scope *queryScope, src scopeSource, aliased bool) {
	if scope.names == nil {
		scope.names = make(map[string]scopeName)
	}
	key := qualifierKey(src.name)
	name := scope.names[key]
	if src.table == nil {
		name.unknown = true
	} else {
		duplicate := name.duplicate()
		name.known++
		name.aliased = name.aliased || aliased
		if !duplicate && name.duplicate() {
			c.errs = append(c.errs, ValidationError{
				Severity:   "error",
				Message:    fmt.Sprintf("duplicate table alias %q", src.name),
				Suggestion: "use a distinct alias for each table in this SELECT",
			})
		}
	}
	scope.names[key] = name
	scope.sources = append(scope.sources, src)
}

// checkGrouping compares resolved columns within this query block. The
// normal expression walk already checks names inside aggregates and windows.
func (c *scopeCheck) checkGrouping(scope *queryScope, s *ast.SelectStatement, groupBy []ast.Expression, all bool) {
	type columnKey struct {
		source *scopeSource
		name   string
	}
	key := func(id *ast.Identifier) columnKey {
		src, _ := scope.column(id)
		if src == &scope.coalesced {
			return columnKey{src, strings.ToLower(id.Name)}
		}
		// A correlated column is constant for this invocation of the subquery.
		for i := range scope.sources {
			if src == &scope.sources[i] {
				return columnKey{src, strings.ToLower(id.Name)}
			}
		}
		return columnKey{}
	}
	grouped := make(map[columnKey]bool)
	var refs []*ast.Identifier
	aggregate := false
	visit := func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.SelectStatement, *ast.SetOperation, *ast.PipeQuery:
			return false
		case *ast.FunctionCall:
			if x.Over == nil && aggregateFunctions[strings.ToLower(x.Name)] {
				aggregate = true
				return false
			}
			if args := columnArguments(x); args != nil && x.Over == nil && x.Filter == nil {
				for _, a := range args {
					if id, ok := a.(*ast.Identifier); ok {
						refs = append(refs, id)
					}
				}
				return false
			}
		case *ast.Identifier:
			refs = append(refs, x)
		}
		return true
	}
	for _, e := range groupBy {
		ast.Inspect(e, visit)
	}
	for _, id := range refs {
		grouped[key(id)] = true
	}
	refs = nil
	aggregate = false
	for _, e := range s.Columns {
		if id, ok := e.(*ast.Identifier); ok && id.Name == "*" && !id.Quoted {
			return // Wildcard expansion is not available.
		}
		ast.Inspect(e, visit)
	}
	hasGroupBy := all || len(s.GroupBy) > 0
	if !aggregate && !hasGroupBy {
		return
	}
	var missing []string
	for _, id := range refs {
		k := key(id)
		if k.source == nil || grouped[k] {
			continue
		}
		name := strings.ToLower(id.SQL())
		if !hasGroupBy {
			missing = append(missing, name)
			continue
		}
		c.errs = append(c.errs, ValidationError{
			Severity: "error", Line: id.Pos.Line, Column: id.Pos.Column,
			Message:    fmt.Sprintf("column %q must appear in GROUP BY or be used in an aggregate function", name),
			Suggestion: fmt.Sprintf("add %q to the GROUP BY clause", name),
		})
	}
	if len(missing) != 0 {
		names := strings.Join(missing, ", ")
		c.errs = append(c.errs, ValidationError{
			Severity:   "error",
			Message:    fmt.Sprintf("non-aggregated column(s) (%s) mixed with aggregate functions in SELECT without GROUP BY", names),
			Suggestion: fmt.Sprintf("add GROUP BY %s or use aggregate functions for all columns", names),
		})
	}
}

// Inspect expression children (including EXISTS, IN and scalar subqueries).
// Prune each nested statement so its identifiers are visited in one scope only.
func (c *scopeCheck) expr(scope *queryScope, e ast.Node) {
	ast.Inspect(e, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.FunctionCall:
			if args := columnArguments(x); args != nil && x.Over == nil && x.Filter == nil {
				for _, a := range args {
					c.expr(scope, a)
				}
				return false
			}
		case *ast.SelectStatement:
			c.query(x, scope)
			return false
		case *ast.SetOperation:
			c.incomplete("set operation")
			return false
		case *ast.PipeQuery:
			c.incomplete("pipe query")
			return false
		case *ast.Identifier:
			if _, d := scope.column(x); d != nil {
				d.Line, d.Column = x.Pos.Line, x.Pos.Column
				c.errs = append(c.errs, *d)
			}
			return false
		}
		return true
	})
}

// The SQL functions that are written without parentheses.
var niladicFunctions = map[string]bool{
	"CURRENT_DATE": true, "CURRENT_TIME": true, "CURRENT_TIMESTAMP": true,
	"CURRENT_USER": true, "SESSION_USER": true, "SYSTEM_USER": true,
	"LOCALTIME": true, "LOCALTIMESTAMP": true,
}

// Pseudo-columns do not identify an input column or a portable output name.
func isScopedPseudoColumn(id *ast.Identifier) bool {
	return id.Pseudo != 0 || (id.Table == "" && !id.Quoted && id.Quotes == 0 && id.QuoteStyle == 0 &&
		niladicFunctions[strings.ToUpper(id.Name)])
}

// A successful lookup returns the binding, not just the physical table:
// two aliases of one table supply different columns for grouping purposes.
func (scope *queryScope) column(id *ast.Identifier) (*scopeSource, *ValidationError) {
	if isScopedPseudoColumn(id) {
		return nil, nil
	}
	if id.Table != "" {
		return scope.qualified(id)
	}
	if id.Name == "*" && !id.Quoted {
		return nil, nil
	}

	for s := scope; s != nil; s = s.outer {
		binding, matches, known := s.localMatches(id.Name, len(s.sources))
		if !known {
			return nil, nil
		}
		switch len(matches) {
		case 0:
			continue
		case 1:
			if binding < 0 {
				return &s.coalesced, nil
			}
			return &s.sources[binding], nil
		default:
			example := matches[0]
			if key, ok := s.merged[strings.ToLower(id.Name)]; ok && key.binding < 0 {
				example = matches[1]
			}
			for _, match := range matches {
				if s.names[qualifierKey(match)].duplicate() {
					return nil, nil // Already diagnosed. The qualifier would be invalid.
				}
			}
			suggestion := fmt.Sprintf("qualify the column with a table name, e.g. %s.%s", example, id.Name)
			if s.names[qualifierKey(example)].known > 1 {
				suggestion = "use a schema-qualified table name or distinct table aliases"
			}
			return nil, &ValidationError{
				Severity:   "warning",
				Message:    fmt.Sprintf("column %q is ambiguous, exists in multiple tables: %s", id.Name, strings.Join(matches, ", ")),
				Suggestion: suggestion,
			}
		}
	}
	return nil, &ValidationError{Severity: "error", Message: fmt.Sprintf("column %q does not exist in any referenced table", id.Name)}
}

func (scope *queryScope) qualified(id *ast.Identifier) (*scopeSource, *ValidationError) {
	// The dot and quote metadata covers the entire identifier, including the
	// column. Splitting Table alone would shift the recorded part boundaries.
	parts, n := id.NameDots().Parts(id.Table+"."+id.Name, id.Quotes)
	var key string
	if n == 2 {
		key = qualifierKey(parts[0])
	}
	for s := scope; s != nil; s = s.outer {
		if n == 2 {
			name := s.names[key]
			if name.duplicate() || (name.unknown && name.known < 2) {
				return nil, nil // Still shadows outer scopes.
			}
			// Different schemas can expose the same short name.
			if name.known > 1 {
				return nil, &ValidationError{
					Severity:   "error",
					Message:    fmt.Sprintf("table qualifier %q is ambiguous", parts[0]),
					Suggestion: "use a schema-qualified table name or distinct table aliases",
				}
			}
		}
		for i := range s.sources {
			src := &s.sources[i]
			short := n == 2 && strings.EqualFold(src.name, parts[0])
			full := n == 3 && src.schema != "" && strings.EqualFold(src.schema, parts[0]) && strings.EqualFold(src.name, parts[1])
			opaque := n > 3 && src.table == nil && src.schema != "" && strings.EqualFold(src.physical, id.Table)
			if !short && !full && !opaque {
				continue
			}
			// A local alias shadows its parent even when the column is absent.
			if src.table == nil || (id.Name == "*" && !id.Quoted) {
				return nil, nil
			}
			if _, ok := src.table.GetColumn(id.Name); !ok {
				d := &ValidationError{
					Severity: "error",
					Message:  fmt.Sprintf("column %q does not exist in table %q", id.Name, src.physical),
				}
				if !s.skipSuggestions {
					d.Suggestion = suggestColumn(src.table, id.Name)
				}
				return nil, d
			}
			return src, nil
		}
	}
	return nil, &ValidationError{Severity: "error", Message: fmt.Sprintf("table or alias %q is not referenced in FROM clause", id.Table)}
}
