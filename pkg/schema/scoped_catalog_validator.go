// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ScopedCatalogValidator checks SELECT references against catalog tables in
// each query block. It reports incomplete checks for unsupported sources such
// as CTEs and derived tables. DML keeps CatalogValidator's behavior.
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
	outer   *queryScope
	sources []scopeSource
}

// Keep the exposed name separate from the physical name for alias hiding.
// A nil table reserves the local name after a failed or incomplete lookup.
type scopeSource struct {
	schema, name, physical string
	table                  *Table
}

func (c *scopeCheck) incomplete(feature string) {
	c.errs = append(c.errs, ValidationError{Severity: "warning", Message: "catalog validation incomplete: " + feature})
}

func (c *scopeCheck) query(s *ast.SelectStatement, outer *queryScope) {
	if s.With != nil {
		// Never silently bind a CTE to a physical table of the same name.
		c.incomplete("WITH query")
		return
	}
	scope := &queryScope{outer: outer}
	for i := range s.From {
		c.bind(scope, &s.From[i])
	}
	for i := range s.Joins {
		j := &s.Joins[i]
		// The parser also records the first FROM item as the left join input.
		if i == 0 && len(s.From) == 0 {
			c.bind(scope, &j.Left)
		}
		c.bind(scope, &j.Right)
		if len(j.Using) > 0 || strings.Contains(j.Type, "NATURAL") {
			c.incomplete("merged join columns")
			return
		}
		// Later join inputs are not visible to this predicate.
		c.expr(scope, j.Condition)
	}
	for _, e := range s.Columns {
		c.expr(scope, e)
	}
	c.expr(scope, s.Where)
	for _, e := range s.GroupBy {
		c.expr(scope, e)
	}
	c.expr(scope, s.Having)
	if len(s.OrderBy) > 0 {
		aliases := collectSelectAliases(s.Columns)
		for _, ob := range s.OrderBy {
			if id, ok := ob.Expression.(*ast.Identifier); ok && id.Table == "" && aliases[strings.ToLower(id.Name)] {
				continue
			}
			c.expr(scope, ob.Expression)
		}
	}
	c.errs = append(c.errs, validateGroupByAggregates(s)...)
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
	case ref.Name == "" || ref.TableFunc != nil || ref.Stage || n > 2:
		c.incomplete("unsupported FROM source")
	default:
		if n == 1 {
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
			if owner != nil {
				d.Suggestion = NewValidator(owner).suggestTable(src.name)
			}
			c.errs = append(c.errs, d)
		} else {
			src.schema = owner.Name
		}
	}
	if ref.Alias != "" {
		src.name, src.schema = ref.Alias, ""
	}
	scope.sources = append(scope.sources, src)
}

// Inspect expression children (including EXISTS, IN and scalar subqueries).
// Prune each nested statement so its identifiers are visited in one scope only.
func (c *scopeCheck) expr(scope *queryScope, e ast.Expression) {
	ast.Inspect(e, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.SelectStatement:
			c.query(x, scope)
			return false
		case *ast.SetOperation:
			c.incomplete("set operation")
			return false
		case *ast.Identifier:
			if d := scope.column(x); d != nil {
				d.Line, d.Column = x.Pos.Line, x.Pos.Column
				c.errs = append(c.errs, *d)
			}
			return false
		}
		return true
	})
}

func (scope *queryScope) column(id *ast.Identifier) *ValidationError {
	if id.Pseudo != 0 {
		return nil
	}
	if id.Table != "" {
		return scope.qualified(id)
	}
	if id.Name == "*" && !id.Quoted {
		return nil
	}

	for s := scope; s != nil; s = s.outer {
		var matches []string
		for _, src := range s.sources {
			// An unresolved input could supply this column. Avoid a cascade.
			if src.table == nil {
				return nil
			}
			if _, ok := src.table.GetColumn(id.Name); ok {
				matches = append(matches, src.name)
			}
		}
		switch len(matches) {
		case 0:
			continue
		case 1:
			return nil
		default:
			return &ValidationError{
				Severity:   "warning",
				Message:    fmt.Sprintf("column %q is ambiguous, exists in multiple tables: %s", id.Name, strings.Join(matches, ", ")),
				Suggestion: fmt.Sprintf("qualify the column with a table name, e.g. %s.%s", matches[0], id.Name),
			}
		}
	}
	return &ValidationError{Severity: "error", Message: fmt.Sprintf("column %q does not exist in any referenced table", id.Name)}
}

func (scope *queryScope) qualified(id *ast.Identifier) *ValidationError {
	// The dot and quote metadata covers the entire identifier, including the
	// column. Splitting Table alone would shift the recorded part boundaries.
	parts, n := id.NameDots().Parts(id.Table+"."+id.Name, id.Quotes)
	for s := scope; s != nil; s = s.outer {
		for _, src := range s.sources {
			short := n == 2 && strings.EqualFold(src.name, parts[0])
			full := n == 3 && src.schema != "" && strings.EqualFold(src.schema, parts[0]) && strings.EqualFold(src.name, parts[1])
			if !short && !full {
				continue
			}
			// A local alias shadows its parent even when the column is absent.
			if src.table == nil || (id.Name == "*" && !id.Quoted) {
				return nil
			}
			if _, ok := src.table.GetColumn(id.Name); !ok {
				return &ValidationError{
					Severity:   "error",
					Message:    fmt.Sprintf("column %q does not exist in table %q", id.Name, src.physical),
					Suggestion: suggestColumn(src.table, id.Name),
				}
			}
			return nil
		}
	}
	return &ValidationError{Severity: "error", Message: fmt.Sprintf("table or alias %q is not referenced in FROM clause", id.Table)}
}
