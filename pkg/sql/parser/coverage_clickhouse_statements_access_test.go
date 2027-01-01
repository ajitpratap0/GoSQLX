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

package parser_test

import (
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func TestClickHouseAccessAndSchedulingStatements(t *testing.T) {
	for _, tc := range []struct {
		sql   string
		check func(ast.Statement) bool
	}{
		{"ALTER ROLE r SETTINGS max_threads = 1", func(stmt ast.Statement) bool {
			op := stmt.(*ast.AlterStatement).Operation.(*ast.AlterRoleOperation)
			change := op.ClickHouse.Changes[0]
			return op.Type == ast.AlterClickHouseRole && op.ClickHouse.Names[0].TokenLiteral() == "r" &&
				change.Kind == "SETTINGS" && len(change.Entries) == 1 &&
				change.Entries[0].Name.Name == "max_threads" && change.Entries[0].Value != nil
		}},
		{"CREATE WORKLOAD w IN all SETTINGS max_concurrent_threads = 1 FOR r", func(stmt ast.Statement) bool {
			s := stmt.(*ast.CreateWorkloadStatement)
			return s.Name.Name == "w" && s.Parent.Name == "all" && len(s.Settings) == 1 &&
				s.Settings[0].Name.Name == "max_concurrent_threads" && s.Settings[0].Value != nil &&
				s.Settings[0].Resource.Name == "r"
		}},
		{"CREATE RESOURCE r (READ DISK d, WRITE DISK d)", func(stmt ast.Statement) bool {
			s := stmt.(*ast.CreateResourceStatement)
			return s.Name.Name == "r" && len(s.Operations) == 2 &&
				s.Operations[0].Kind == "READ" && s.Operations[0].Disk.Name == "d" &&
				s.Operations[1].Kind == "WRITE" && s.Operations[1].Disk.Name == "d"
		}},
		{"EXECUTE AS u SELECT 1", func(stmt ast.Statement) bool {
			s := stmt.(*ast.ClickHouseExecuteAsStatement)
			_, ok := s.Body.(*ast.SelectStatement)
			return ok && s.User.TokenLiteral() == "u" && !s.Pos.IsZero()
		}},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			tree := parseClickHouseSelect(t, tc.sql)
			defer ast.ReleaseAST(tree)
			if len(tree.Statements) != 1 || !tc.check(tree.Statements[0]) {
				t.Fatalf("unexpected tree: %#v", tree.Statements)
			}
			if !strings.HasPrefix(tc.sql, "EXECUTE") { // kept as text elsewhere
				rejectClickHouseStatementElsewhere(t, tc.sql)
			}
		})
	}
}
