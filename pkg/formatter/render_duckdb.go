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

package formatter

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// renderPivot renders a DuckDB PIVOT or UNPIVOT statement.
func renderPivot(s *ast.PivotStatement, opts ast.FormatOptions) string {
	if s == nil {
		return ""
	}
	f := newNodeFormatter(opts)
	sb := f.sb
	if !s.WithBeforeParens {
		for range s.Parens + s.OuterParens {
			sb.WriteByte('(')
		}
	}
	if s.With != nil {
		sb.WriteString(renderWith(s.With, f))
		sb.WriteString(f.clauseSep())
	}
	if s.WithBeforeParens {
		for range s.Parens + s.OuterParens {
			sb.WriteByte('(')
		}
	}
	sb.WriteString(f.kw(s.Keyword()))
	sb.WriteString(" ")
	for range ast.JoinOpenParens(s.Joins) {
		sb.WriteString("(")
	}
	sb.WriteString(tableRefSQL(&s.Source, f))
	for i := range s.Joins {
		if !s.Joins[i].Comma {
			sb.WriteString(f.clauseSep())
		}
		sb.WriteString(joinSQL(&s.Joins[i], f))
	}
	clause := func(keyword string, list []ast.Expression) {
		if len(list) > 0 {
			sb.WriteString(f.clauseSep())
			sb.WriteString(f.kw(keyword))
			sb.WriteString(" ")
			sb.WriteString(f.exprListSQL(list))
		}
	}
	clause("ON", s.On)
	clause("USING", s.Using)
	clause("GROUP BY", s.GroupBy)
	if s.NameColumn != nil {
		sb.WriteString(f.clauseSep())
		sb.WriteString(f.kw("INTO NAME"))
		sb.WriteString(" ")
		sb.WriteString(f.exprSQL(s.NameColumn))
		sb.WriteString(" ")
		sb.WriteString(f.kw("VALUE"))
		for i, c := range s.ValueColumns {
			if i > 0 {
				sb.WriteString(",")
			}
			sb.WriteString(" ")
			sb.WriteString(f.exprSQL(c))
		}
	}
	for range s.Parens {
		sb.WriteByte(')')
	}
	writeSetOperationTail(f, s.Tail, opts)
	for range s.OuterParens {
		sb.WriteByte(')')
	}
	return f.finishDDL()
}
