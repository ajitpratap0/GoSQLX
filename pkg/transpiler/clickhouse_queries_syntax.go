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

// Existing top-level query settings retain their translation rules. Settings
// at a newly supported query boundary have no corresponding target clause.
func clickHouseSelectQuerySyntax(s *ast.SelectStatement) string {
	if x := s.Extras; x != nil {
		if len(x.ArrayJoins) != 0 {
			return "ClickHouse interleaved ARRAY JOIN"
		}
		if len(s.GroupBy) == 0 && !x.GroupByModifiers.All && x.GroupByModifiers.WithTotals {
			return "ClickHouse WITH TOTALS"
		}
		if x.LocalSettings {
			return "ClickHouse query SETTINGS"
		}
	}
	return clickHouseMapSettingsSyntax(s.Settings)
}

func clickHouseMapSettingsSyntax(settings []ast.QuerySetting) string {
	for _, setting := range settings {
		if _, ok := setting.Value.(*ast.ObjectLiteral); ok {
			return "ClickHouse SETTINGS map literal"
		}
	}
	return ""
}

// A close after an opener or comma can end a JSON [] step or a tuple.
// Let the syntax walk decide when a comment intervenes.
func clickHouseEmptyListSuffix(sql string) bool {
	for i := 0; i < len(sql); i++ {
		switch sql[i] {
		case ' ', '\t', '\r', '\n', '\f', '\v':
			continue
		case ')', ']', '/', '-', '#':
			return true
		default:
			return false
		}
	}
	return false
}

// clickHouseAliasInList screens out ordinary SELECT aliases. Quotes with
// escapes and comments are left for the syntax walk.
func clickHouseAliasInList(prefix string) bool {
	depth := 0
	for i := len(prefix) - 1; i >= 0; i-- {
		switch c := prefix[i]; c {
		case ')', ']':
			depth++
		case '(', '[':
			if depth == 0 {
				return true
			}
			depth--
		case '\'', '"', '`':
			for i--; i >= 0 && prefix[i] != c; i-- {
				if prefix[i] == '\\' {
					return true
				}
			}
			if i > 0 && prefix[i-1] == '\\' {
				return true
			}
		case '#':
			return true
		case '-', '*', '/':
			if i > 0 && (prefix[i-1] == '/' && c == '*' || prefix[i-1] == '*' && c == '/' ||
				prefix[i-1] == '-' && c == '-') {
				return true
			}
		}
	}
	return false
}
