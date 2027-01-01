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

// render_ddl.go - formatter render handlers for DDL statements that have
// dedicated AST nodes but previously fell through to the stmtSQL() fallback.
// Covered: CREATE/ALTER/DROP SEQUENCE, SHOW, DESCRIBE.

package formatter

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// renderCreateSequence renders a CREATE [OR REPLACE] SEQUENCE [IF NOT EXISTS] statement.
func renderCreateSequence(s *ast.CreateSequenceStatement, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	return ast.CreateSequenceSQL(s, f.ddlStyle())
}

// renderAlterSequence renders an ALTER SEQUENCE [IF EXISTS] statement.
func renderAlterSequence(s *ast.AlterSequenceStatement, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	return ast.AlterSequenceSQL(s, f.ddlStyle())
}

// renderDropSequence renders a DROP SEQUENCE [IF EXISTS] statement.
func renderDropSequence(s *ast.DropSequenceStatement, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	return ast.DropSequenceSQL(s, f.ddlStyle())
}

// renderShow renders a SHOW statement (e.g., SHOW TABLES, SHOW DATABASES, SHOW CREATE TABLE x).
func renderShow(s *ast.ShowStatement, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	sb := f.sb

	if s.ShowType != "" && !ast.IsShowTypeText(s.ShowType) {
		// A quoted kind (SHOW "x"): SQL() quotes it; keyword casing does
		// not apply to it.
		return s.SQL()
	}

	sb.WriteString(f.kw("SHOW"))
	if s.ShowType != "" {
		sb.WriteString(" ")
		sb.WriteString(f.kw(strings.ToUpper(s.ShowType)))
	}
	if s.ObjectName != "" {
		sb.WriteString(" ")
		if ast.ShowTakesFrom(s.ShowType) {
			sb.WriteString(f.kw("FROM"))
			sb.WriteString(" ")
		}
		sb.WriteString(ast.QuoteQualifiedNameDots(s.ObjectName, f.nq(s.ObjectQuote), s.ObjectDots))
	}
	if s.From != "" {
		sb.WriteString(" ")
		sb.WriteString(f.kw("FROM"))
		sb.WriteString(" ")
		sb.WriteString(ast.QuoteNameWith(s.From, f.nq(s.FromQuote)))
	}
	return sb.String()
}

// renderDescribe renders a DESCRIBE/DESC statement.
func renderDescribe(s *ast.DescribeStatement, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(f.kw(s.Prefix()))
	if s.Details != nil {
		sb.WriteByte(' ')
		sb.WriteString(s.Details.RenderSQL(f.ddlStyle()))
	}
	if s.Source != nil {
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(s.Source))
	}
	if s.TableName != "" {
		sb.WriteString(" ")
		sb.WriteString(ast.QuoteQualifiedNameDots(s.TableName, f.nq(s.TableQuote), s.TableDots))
	}
	if s.Filter != "" {
		sb.WriteString(" ")
		sb.WriteString(s.Filter)
	}
	if len(s.Settings) > 0 || s.OutputFormat != nil {
		writeClickHouseStatementTail(f, s.Settings, s.OutputFormat)
	}
	return sb.String()
}

// renderExplain renders EXPLAIN / DESCRIBE <options> <statement>.
func renderExplain(s *ast.ExplainStatement, opts ast.FormatOptions) string {
	f := newNodeFormatter(opts)
	sb := f.sb

	sb.WriteString(strings.Repeat("(", int(s.Parens)))
	sb.WriteString(f.kw(s.Keyword))
	if s.ConnectionID != nil {
		sb.WriteByte(' ')
		sb.WriteString(s.ConnectionSQL(f.ddlStyle()))
	}
	if mode := s.Mode.String(); mode != "" {
		sb.WriteByte(' ')
		sb.WriteString(f.kw(mode))
	}
	for i := range s.Settings {
		if i == 0 {
			sb.WriteString(" ")
		} else {
			sb.WriteString(", ")
		}
		sb.WriteString(s.Settings[i].SQL())
	}
	if s.StructuredOptions != nil {
		if options := s.StructuredOptions.SQL(f.kw); options != "" {
			sb.WriteByte(' ')
			sb.WriteString(options)
		}
	} else if s.Options != "" {
		sb.WriteString(" ")
		sb.WriteString(s.Options)
	}
	if s.Statement != nil {
		sb.WriteString(" ")
		sb.WriteString(formatStatement(s.Statement, opts))
	}
	sb.WriteString(strings.Repeat(")", int(s.Parens)))
	return sb.String()
}

// renderUnsupported renders an UnsupportedStatement as a SQL comment
// preserving the original SQL fragment. This prevents silently producing
// corrupt SQL for statement types the formatter cannot handle. The fragment
// is rebuilt from token values, so a string literal or quoted identifier may
// contribute a line break; every following line is commented too so no text
// escapes the comment.
func renderUnsupported(s *ast.UnsupportedStatement, _ ast.FormatOptions) string {
	text := s.RawSQL
	if text == "" {
		text = s.Kind
	}
	return "-- UNSUPPORTED: " + commentLineBreaks.Replace(text)
}

// commentLineBreaks continues a line comment across the line breaks in its
// text.
var commentLineBreaks = strings.NewReplacer("\r\n", "\n-- ", "\n", "\n-- ", "\r", "\n-- ")
