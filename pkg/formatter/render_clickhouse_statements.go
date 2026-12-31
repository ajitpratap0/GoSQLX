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

// render.go - visitor-based SQL rendering for AST nodes.
// All formatting logic lives here; AST nodes are pure data (no Format methods).
// This follows the go/ast + go/printer separation pattern.

package formatter

import "github.com/ajitpratap0/GoSQLX/pkg/sql/ast"

func writeStatementSettings(f *nodeFormatter, settings []ast.QuerySetting) {
	f.sb.WriteString(f.clauseSep())
	f.sb.WriteString(f.kw("SETTINGS"))
	f.sb.WriteByte(' ')
	for i, setting := range settings {
		if i > 0 {
			f.sb.WriteString(", ")
		}
		f.sb.WriteString(setting.SQL())
	}
}
