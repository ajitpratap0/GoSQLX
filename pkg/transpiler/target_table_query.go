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

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

// tableQuerySelect returns the SELECT * that the MySQL statement TABLE name
// [ORDER BY ...] [LIMIT ...] stands for, or nil for a TABLE query that is an
// operand or a subquery.
func tableQuerySelect(q *ast.TableQuery) *ast.SelectStatement {
	if !q.Standalone {
		return nil
	}
	s := q.Tail.Select()
	if s == nil {
		s = &ast.SelectStatement{}
	}
	if s.Limit != nil && *s.Limit == 0 {
		s.Offset = nil // no rows either way, and SQL Server can't FETCH NEXT 0
	}
	s.Columns = []ast.Expression{&ast.Identifier{Name: "*"}}
	from := ast.TableReference{Name: q.Table.Name, NameQuote: q.Table.Quote}
	from.SetNameDots(q.Table.NameDots())
	s.From = []ast.TableReference{from}
	return s
}
