// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"go/types"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/review/internal/sqlshape"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

type column struct {
	name     string
	dataType string
	nullable bool
}

func project(sql string, cat *schema.Catalog) []column {
	tree, err := gosqlx.Parse(sql)
	if err != nil {
		return nil
	}
	defer ast.ReleaseAST(tree)
	if cat == nil || len(tree.Statements) != 1 {
		return nil
	}
	s, ok := tree.Statements[0].(*ast.SelectStatement)
	if !ok {
		return nil
	}
	for i := range s.From {
		if sourceTable(&s.From[i], cat) == nil {
			return nil
		}
	}
	for i := range s.Joins {
		if sourceTable(&s.Joins[i].Right, cat) == nil {
			return nil
		}
	}
	deps := schema.TraceSelectDependencies(tree, cat)
	if !deps.Complete {
		return nil
	}
	if sqlshape.UncertainReference(s) {
		return nil
	}
	cols := make([]column, len(deps.Outputs))
	for i, out := range deps.Outputs {
		expr := s.Columns[i]
		if a, ok := expr.(*ast.AliasedExpression); ok {
			expr = a.Expr
		}
		id, ok := sqlshape.Unparen(expr).(*ast.Identifier)
		if !ok || len(out.Inputs) != 1 {
			return nil
		}
		src := out.Inputs[0]
		owner, ok := cat.GetSchema(src.Schema)
		if !ok || owner == nil {
			return nil
		}
		table, ok := owner.GetTable(src.Table)
		if !ok || table == nil {
			return nil
		}
		col, ok := table.GetColumn(src.Name)
		if !ok || col == nil {
			return nil
		}
		extended, known := nullExtended(s, id, table, cat)
		if !known {
			return nil
		}
		cols[i] = column{name: out.Name, dataType: col.DataType, nullable: (col.Nullable || extended) && !guarded(s.Where, id)}
	}
	return cols
}

// Resolve unqualified names only in the configured default schema. The
// general catalog resolver can fall back to an unrelated schema on a miss.
func sourceTable(ref *ast.TableReference, cat *schema.Catalog) *schema.Table {
	if ref.NameQuote != 0 || ref.AliasQuote != 0 {
		return nil
	}
	parts, n := ref.NameDots().Parts(ref.Name, ref.NameQuote)
	owner, name := cat.DefaultSchema, parts[0]
	switch n {
	case 1:
	case 2:
		owner, name = parts[0], parts[1]
	default:
		return nil
	}
	s, ok := cat.GetSchema(owner)
	if !ok || s == nil {
		return nil
	}
	t, _ := s.GetTable(name)
	return t
}

// nullExtended reports whether a LEFT JOIN can synthesize NULL for id.
// Qualified references distinguish aliases even for repeated physical tables.
// An unqualified reference was already proven unique by the dependency trace.
func nullExtended(s *ast.SelectStatement, id *ast.Identifier, table *schema.Table, cat *schema.Catalog) (bool, bool) {
	extended := false
	for j := range s.Joins {
		join := &s.Joins[j]
		if join.Type == "INNER" {
			continue
		}
		if join.Type != "LEFT" || strings.Contains(id.Table, ".") {
			return false, false
		}
		ref := &join.Right
		parts, n := ref.NameDots().Parts(ref.Name, ref.NameQuote)
		name := parts[n-1]
		if id.Table != "" {
			qualifier := ref.Alias
			if qualifier == "" {
				qualifier = name
			}
			extended = extended || strings.EqualFold(qualifier, id.Table)
			continue
		}
		extended = extended || sourceTable(ref, cat) == table
	}
	return extended, true
}

// Binding already succeeded, so an unqualified name is unambiguous.
// Keep qualifiers distinct for self joins. OR does not prove either side.
func guarded(where ast.Expression, id *ast.Identifier) bool {
	b, ok := sqlshape.Unparen(where).(*ast.BinaryExpression)
	if !ok {
		return false
	}
	if b.Operator == "AND" {
		return guarded(b.Left, id) || guarded(b.Right, id)
	}
	x, ok := sqlshape.Unparen(b.Left).(*ast.Identifier)
	return ok && b.Operator == "IS NULL" && b.Not && strings.EqualFold(id.Name, x.Name) &&
		(id.Table == "" || x.Table == "" || strings.EqualFold(id.Table, x.Table))
}

func checkDest(t types.Type, col column, i int, add func(int, string, string)) {
	p, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		add(i, "incomplete", "Expected a known destination pointer")
		return
	}
	elem := types.Unalias(p.Elem())
	nullable := false
	if inner, ok := elem.(*types.Pointer); ok {
		nullable = true
		elem = types.Unalias(inner.Elem())
	}
	var numeric bool
	switch sqlName(elem) {
	case "NullString", "NullBool":
		return
	case "NullTime":
		// NullTime accepts NULL, but non-NULL values still need to scan
		// into time.Time. database/sql does not infer epochs from numbers.
		typ := strings.ToUpper(strings.TrimSpace(col.dataType))
		if strings.HasSuffix(typ, ")") {
			typ, _, _ = strings.Cut(typ, "(")
		}
		switch strings.TrimSpace(typ) {
		case "INT", "INTEGER", "SMALLINT", "BIGINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "INT8",
			"NUMERIC", "DECIMAL", "DEC", "NUMBER", "REAL", "FLOAT", "FLOAT4", "FLOAT8", "DOUBLE", "DOUBLE PRECISION":
			add(i, "type", "Numeric column may not convert to sql.NullTime")
		}
		return
	case "NullInt16", "NullInt32", "NullInt64", "NullFloat64", "NullByte":
		nullable, numeric = true, true
	default:
		b, ok := elem.(*types.Basic)
		if !ok || b.Info()&(types.IsBoolean|types.IsString|types.IsInteger|types.IsFloat) == 0 {
			add(i, "incomplete", "Unsupported destination or custom scanner")
			return
		}
		numeric = b.Info()&(types.IsInteger|types.IsFloat) != 0
	}
	if col.nullable && !nullable {
		add(i, "nullable", "NULL cannot scan into a non-nullable scalar")
	}
	// database/sql accepts numeric text and formats numbers as strings.
	// Restrict type warnings to sources without a normal numeric encoding.
	if numeric {
		switch strings.ToUpper(strings.TrimSpace(col.dataType)) {
		case "BOOLEAN", "BOOL", "DATE", "TIMESTAMP", "TIMESTAMPTZ", "DATETIME":
			add(i, "type", "Boolean or temporal column may not convert to a number")
		}
	}
}
