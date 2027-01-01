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

// render_ddl_objects.go - formatter render handlers for CREATE TABLE,
// CREATE INDEX, CREATE [MATERIALIZED] VIEW, DROP and TRUNCATE. The clause
// writers are shared with the AST SQL() methods (ast.DDLStyle); this file
// supplies keyword casing, nested formatting and the CREATE TABLE column
// layout.

package formatter

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// ddlStyle returns the shared-writer style for this formatter: keyword
// casing, formatted nested expressions and queries, and the clause
// separator.
func (f *nodeFormatter) ddlStyle() ast.DDLStyle {
	// The closures keep their own formatter. Binding f here would move every
	// formatter that may reach this call, such as a SELECT's, to the heap.
	g := &nodeFormatter{opts: f.opts}
	return ast.DDLStyle{
		Keyword:   g.kw,
		Expr:      func(e ast.Expression) string { return formatExpression(e, g.opts) },
		Stmt:      func(s ast.Statement) string { return formatStatement(s, nestedOpts(g.opts)) },
		ClauseSep: f.clauseSep(),
		NameQuote: g.nq,
	}
}

// finishDDL appends the optional semicolon and returns the result.
func (f *nodeFormatter) finishDDL() string {
	if f.opts.AddSemicolon {
		f.sb.WriteString(";")
	}
	return f.result()
}

func renderCreateTableStmt(c *ast.CreateTableStatement, opts ast.FormatOptions) string {
	if c == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb
	st := f.ddlStyle()

	sb.WriteString(ast.CreateTableHeadSQL(c, st))

	if c.HasColumnList() {
		parts := make([]string, 0, len(c.Columns)+len(c.PeriodDefinitions)+len(c.Constraints))
		ast.CreateTableElements(c,
			func(i int) { parts = append(parts, columnDefSQL(&c.Columns[i])) },
			func(i int) {
				parts = append(parts, f.kw("PERIOD FOR")+strings.TrimPrefix(c.PeriodDefinitions[i].SQL(), "PERIOD FOR"))
			},
			func(i int) { parts = append(parts, tableConstraintSQL(&c.Constraints[i])) })
		if len(parts) == 0 && c.EmptyColumns {
			sb.WriteString(" ()")
		} else if opts.NewlinePerClause {
			sb.WriteString(" (\n")
			f.depth++
			for i := range parts {
				parts[i] = f.indentStr() + parts[i]
			}
			sb.WriteString(strings.Join(parts, ",\n"))
			if c.ClickHouse != nil && c.ClickHouse.TrailingComma {
				sb.WriteByte(',')
			}
			f.depth--
			sb.WriteString("\n")
			sb.WriteString(f.indentStr())
			sb.WriteString(")")
		} else {
			sb.WriteString(" (")
			sb.WriteString(strings.Join(parts, ", "))
			if c.ClickHouse != nil && c.ClickHouse.TrailingComma {
				sb.WriteByte(',')
			}
			sb.WriteString(")")
		}
	}

	sb.WriteString(ast.CreateTableTailSQL(c, st))
	return f.finishDDL()
}

func renderCreateIndexStmt(c *ast.CreateIndexStatement, opts ast.FormatOptions) string {
	if c == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	f.sb.WriteString(ast.CreateIndexSQL(c, f.ddlStyle()))
	return f.finishDDL()
}

// styledStatement is a typed statement that renders itself in a DDLStyle:
// COPY INTO, CREATE TRIGGER, CREATE TASK, materialized view logs and
// ALTER ... COMPILE (#1047).
type styledStatement interface {
	RenderSQL(ast.DDLStyle) string
}

// renderStyled renders a styledStatement with the formatter's keyword case,
// nested rendering and name delimiters.
func renderStyled(s styledStatement, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	f.sb.WriteString(s.RenderSQL(f.ddlStyle()))
	return f.finishDDL()
}

func renderCreateViewStmt(c *ast.CreateViewStatement, opts ast.FormatOptions) string {
	if c == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	f.sb.WriteString(ast.CreateViewSQL(c, f.ddlStyle()))
	return f.finishDDL()
}

func renderCreateMaterializedViewStmt(c *ast.CreateMaterializedViewStatement, opts ast.FormatOptions) string {
	if c == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	f.sb.WriteString(ast.CreateMaterializedViewSQL(c, f.ddlStyle()))
	return f.finishDDL()
}

func renderDropStmt(d *ast.DropStatement, opts ast.FormatOptions) string {
	if d == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	f.sb.WriteString(ast.DropSQL(d, f.ddlStyle()))
	return f.finishDDL()
}

func renderTruncateStmt(t *ast.TruncateStatement, opts ast.FormatOptions) string {
	if t == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	f.sb.WriteString(ast.TruncateSQL(t, f.ddlStyle()))
	return f.finishDDL()
}
