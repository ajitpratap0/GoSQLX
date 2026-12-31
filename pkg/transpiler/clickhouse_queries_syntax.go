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
func clickHouseSelectSettingsSyntax(s *ast.SelectStatement) string {
	if s.Extras != nil && s.Extras.LocalSettings {
		return "ClickHouse query SETTINGS"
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
