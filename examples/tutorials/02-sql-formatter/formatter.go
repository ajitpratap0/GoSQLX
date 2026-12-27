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

package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/formatter"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Formatter handles SQL formatting with custom rules
type Formatter struct {
	config FormatterConfig
}

// NewFormatter creates a new formatter with the given configuration
func NewFormatter(config FormatterConfig) *Formatter {
	return &Formatter{config: config}
}

// Format formats SQL according to the configuration
func (f *Formatter) Format(sql string) (string, error) {
	parsed, err := gosqlx.ParseTree(context.Background(), sql, gosqlx.WithComments())
	if err != nil {
		return "", fmt.Errorf("parse error: %w", err)
	}
	defer parsed.Release()
	tree := parsed.Raw()

	// The custom layout below does not place comments, so leave them to the
	// GoSQLX formatter, which keeps them.
	if len(tree.Comments) > 0 {
		return formatter.FormatAST(tree, f.options()) + "\n", nil
	}

	var out strings.Builder
	for _, stmt := range tree.Statements {
		out.WriteString(f.formatStatement(stmt))
		out.WriteString(";\n")
	}
	return out.String(), nil
}

// formatStatement uses the custom layout for the SELECT statements it can
// write completely, and the GoSQLX formatter for everything else.
func (f *Formatter) formatStatement(stmt ast.Statement) string {
	if sel, ok := stmt.(*ast.SelectStatement); ok {
		if text := f.formatSelect(sel); sameStatement(sel, text) {
			return text
		}
	}
	return formatter.FormatStatement(stmt, f.options())
}

// sameStatement reports whether text still means what sel meant: it parses,
// and both give the same SQL when GoSQLX writes them (ignoring keyword case).
// A clause formatSelect does not know about would be missing from text and
// fail this check.
func sameStatement(sel *ast.SelectStatement, text string) bool {
	tree, err := gosqlx.Parse(text)
	if err != nil || len(tree.Statements) != 1 {
		return false
	}
	again, ok := tree.Statements[0].(*ast.SelectStatement)
	return ok && strings.EqualFold(again.SQL(), sel.SQL())
}

// formatSelect writes the common SELECT clauses in the team's layout
func (f *Formatter) formatSelect(stmt *ast.SelectStatement) string {
	lines := []string{f.keyword("SELECT")}
	lines = append(lines, f.columnLines(stmt.Columns)...)

	if len(stmt.From) > 0 {
		tables := make([]string, len(stmt.From))
		for i, table := range stmt.From {
			tables[i] = f.tableName(table)
		}
		lines = append(lines, f.keyword("FROM")+" "+strings.Join(tables, ", "))
	}

	for _, join := range stmt.Joins {
		line := f.keyword(join.Type+" JOIN") + " " + f.tableName(join.Right)
		if join.Condition != nil {
			line += " " + f.keyword("ON") + " " + f.expression(join.Condition)
		}
		lines = append(lines, line)
	}

	if stmt.Where != nil {
		lines = append(lines, f.keyword("WHERE"))
		for i, condition := range splitAnd(stmt.Where) {
			prefix := ""
			if i > 0 {
				prefix = f.keyword("AND") + " "
			}
			lines = append(lines, f.indent()+prefix+f.expression(condition))
		}
	}

	if len(stmt.GroupBy) > 0 {
		lines = append(lines, f.keyword("GROUP BY")+" "+f.expressionList(stmt.GroupBy))
	}

	if stmt.Having != nil {
		lines = append(lines, f.keyword("HAVING")+" "+f.expression(stmt.Having))
	}

	if len(stmt.OrderBy) > 0 {
		items := make([]string, len(stmt.OrderBy))
		for i, item := range stmt.OrderBy {
			items[i] = f.expression(item.Expression)
			if !item.Ascending {
				items[i] += " " + f.keyword("DESC")
			}
		}
		lines = append(lines, f.keyword("ORDER BY")+" "+strings.Join(items, ", "))
	}

	if stmt.Limit != nil {
		lines = append(lines, f.keyword("LIMIT")+" "+strconv.Itoa(*stmt.Limit))
	}

	return strings.Join(lines, "\n")
}

// columnLines puts each column on its own line with the configured commas
func (f *Formatter) columnLines(columns []ast.Expression) []string {
	lines := make([]string, len(columns))
	for i, column := range columns {
		text := f.expression(column)
		switch {
		case f.config.CommaStyle == "leading" && i > 0:
			text = ", " + text
		case f.config.CommaStyle == "trailing" && i < len(columns)-1:
			text += ","
		}
		lines[i] = f.indent() + text
	}
	return lines
}

// splitAnd returns the conditions joined by top-level ANDs, left to right
func splitAnd(expr ast.Expression) []ast.Expression {
	if and, ok := expr.(*ast.BinaryExpression); ok && strings.EqualFold(and.Operator, "AND") {
		return append(splitAnd(and.Left), splitAnd(and.Right)...)
	}
	return []ast.Expression{expr}
}

// tableName writes a table and its alias
func (f *Formatter) tableName(table ast.TableReference) string {
	if table.Alias == "" {
		return table.Name
	}
	return table.Name + " " + table.Alias
}

// expression lets GoSQLX write an expression, so every operator, function and
// subquery it can parse is covered.
func (f *Formatter) expression(expr ast.Expression) string {
	options := f.options()
	options.NewlinePerClause = false
	return formatter.FormatExpression(expr, options)
}

func (f *Formatter) expressionList(list []ast.Expression) string {
	items := make([]string, len(list))
	for i, expr := range list {
		items[i] = f.expression(expr)
	}
	return strings.Join(items, ", ")
}

// options translates the configuration for the GoSQLX formatter
func (f *Formatter) options() ast.FormatOptions {
	options := ast.ReadableStyle()
	options.AddSemicolon = false
	options.IndentWidth = f.config.IndentSpaces
	if f.config.IndentSpaces == 0 {
		options.IndentStyle = ast.IndentTabs
		options.IndentWidth = 1
	}
	options.KeywordCase = ast.KeywordUpper
	if f.config.KeywordCase == "lower" {
		options.KeywordCase = ast.KeywordLower
	}
	return options
}

// keyword writes a keyword with the configured casing
func (f *Formatter) keyword(word string) string {
	if f.config.KeywordCase == "lower" {
		return strings.ToLower(word)
	}
	return strings.ToUpper(word)
}

// indent returns one level of indentation
func (f *Formatter) indent() string {
	if f.config.IndentSpaces == 0 {
		return "\t"
	}
	return strings.Repeat(" ", f.config.IndentSpaces)
}
