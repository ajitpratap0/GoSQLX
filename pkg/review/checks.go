// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package review

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/review/internal/sqlshape"
	"github.com/ajitpratap0/GoSQLX/pkg/schema"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func incomplete(reason string) Check { return Check{State: "incomplete", Detail: reason} }
func broken(reason string) Check     { return Check{State: "broken", Detail: reason} }

func columnNames(inputs []gosqlx.QualifiedName) []string {
	out := make([]string, 0, len(inputs))
	for _, input := range inputs {
		out = append(out, input.String())
	}
	return out
}

func readCheck(tree *ast.AST, s *ast.SelectStatement, cat *schema.Catalog) Check {
	if sqlshape.UncertainReference(s) {
		return incomplete("quoted identifier or SQL value function")
	}
	if len(s.GroupBy) > 0 || s.Having != nil {
		return incomplete("grouped SELECT requires aggregate analysis")
	}
	if s.With != nil || len(s.From) > 1 {
		return incomplete("requires nested or multiple source analysis")
	}
	out := Check{State: "ok"}
	tables := make([]ast.TableReference, 0, len(s.From)+len(s.Joins))
	tables = append(tables, s.From...)
	for _, j := range s.Joins {
		tables = append(tables, j.Right)
	}
	for _, ref := range tables {
		if ref.Subquery != nil || ref.TableFunc != nil || ref.Name == "" || ref.NameQuote != 0 || ref.AliasQuote != 0 || strings.Count(ref.Name, ".") > 1 {
			return incomplete("unsupported table reference")
		}
		name, tbl := lookup(cat, ref.Name)
		if tbl == nil {
			return broken("table " + ref.Name + " is absent from the selected schema")
		}
		out.Tables = append(out.Tables, name)
	}
	issues := schema.ValidateQueryScoped(tree, cat)
	for _, issue := range issues {
		// The scoped validator currently represents an ambiguous bare
		// column as a warning. Here the query has no unique binding.
		if issue.Severity == "warning" && issue.Suggestion != "" && strings.HasPrefix(issue.Message, "column ") && strings.Contains(issue.Message, " is ambiguous, exists in multiple tables: ") {
			return broken(issue.Message)
		}
		if issue.Severity != "error" {
			return incomplete(issue.Message)
		}
	}
	if len(issues) > 0 {
		return Check{State: "broken", Detail: issues[0].Message, Line: issues[0].Line}
	}
	deps := schema.TraceSelectDependencies(tree, cat)
	if !deps.Complete {
		if len(deps.Diagnostics) > 0 {
			return incomplete(deps.Diagnostics[0].Message)
		}
		return incomplete("unsupported SELECT dependency")
	}
	for i, o := range deps.Outputs {
		out.Outputs = append(out.Outputs, columnNames(o.Inputs))
		e := s.Columns[i]
		if a, ok := e.(*ast.AliasedExpression); ok {
			e = a.Expr
		}
		if _, ok := sqlshape.Unparen(e).(*ast.Identifier); ok && len(o.Inputs) == 1 {
			src := o.Inputs[0]
			_, table := lookup(cat, src.Schema+"."+src.Table)
			if table == nil {
				return incomplete("missing output source")
			}
			col, ok := table.GetColumn(src.Name)
			if !ok || col == nil {
				return incomplete("missing output column")
			}
			out.Columns = append(out.Columns, Column{Ordinal: i + 1, Label: o.Name, Type: strings.ToUpper(col.DataType), Nullable: col.Nullable})
		}
	}
	for _, j := range deps.JoinOn {
		out.JoinOn = append(out.JoinOn, columnNames(j.Inputs))
	}
	if deps.Where != nil {
		out.Where = columnNames(deps.Where.Inputs)
	}
	return out
}

// insertCheck only verifies explicit column lists, scalar literal arity and
// required fields. No value coercion, keys, triggers or checks are inferred.
func insertCheck(s *ast.InsertStatement, cat *schema.Catalog) Check {
	if s.Query != nil || len(s.Values) == 0 || len(s.Columns) == 0 || s.With != nil || s.OnConflict != nil || s.OnDuplicateKey != nil || len(s.Output) != 0 || len(s.Returning) != 0 || s.Extras != nil || s.SetSyntax {
		return incomplete("expected INSERT with explicit columns and literal VALUES")
	}
	name, table := lookup(cat, s.TableName)
	if table == nil {
		return broken("missing insert target " + s.TableName)
	}
	cols := make([]*schema.Column, 0, len(s.Columns))
	seen := map[string]bool{}
	for _, expr := range s.Columns {
		id, ok := expr.(*ast.Identifier)
		if !ok || id.Table != "" || id.Quoted || id.Quotes != 0 {
			return incomplete("unsupported insert column")
		}
		col, ok := table.GetColumn(id.Name)
		if !ok || col == nil {
			return broken("missing insert column " + id.Name)
		}
		if seen[col.Name] {
			return broken("duplicate insert column " + id.Name)
		}
		seen[col.Name] = true
		cols = append(cols, col)
	}
	for _, key := range table.ColumnNames() {
		col, ok := table.GetColumn(key)
		if !ok || col == nil {
			return incomplete("invalid catalog column")
		}
		switch strings.ToUpper(col.DataType) {
		case "SERIAL", "SMALLSERIAL", "BIGSERIAL", "SERIAL2", "SERIAL4", "SERIAL8":
			return incomplete("implicit sequence default and nullability")
		}
		if !seen[col.Name] && !col.Nullable && col.Default == "" {
			return broken(fmt.Sprintf("missing required column %s.%s", name, col.Name))
		}
	}
	for _, row := range s.Values {
		if len(row) != len(cols) {
			return broken("insert value count does not match columns")
		}
		for i, e := range row {
			lit, ok := e.(*ast.LiteralValue)
			if !ok {
				return incomplete("unsupported insert expression")
			}
			switch strings.ToUpper(lit.Type) {
			case "INT", "FLOAT", "STRING", "BOOL", "NULL":
			default:
				return incomplete("unsupported insert literal")
			}
			if strings.EqualFold(lit.Type, "NULL") && !cols[i].Nullable {
				return broken("NULL for required column " + cols[i].Name)
			}
		}
	}
	return Check{State: "ok", Tables: []string{name}}
}
