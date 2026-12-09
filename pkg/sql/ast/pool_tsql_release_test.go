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

package ast

import "testing"

// Both modes must reach queries through the unpooled containers. releaseAll
// returns SELECT to its pool; releaseDrawn keeps the existing policy of resetting
// SELECT without pooling it (the parser does not draw it).
func TestReleaseTSQLPoolingPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode releaseMode
	}{{"all", releaseAll}, {"drawn", releaseDrawn}} {
		t.Run(tc.name, func(t *testing.T) {
			q := GetSelectStatement()
			q.Columns = []Expression{&Identifier{Name: "id"}}
			q.TableName = "t"
			cursor := &CursorDecl{Query: q}
			branch := &IfBranch{Then: &DeclareStatement{Cursor: cursor}}
			stmt := &BlockStatement{Body: []Statement{&IfStatement{Branches: []*IfBranch{branch}}}}
			releaseStatement(stmt, tc.mode)
			if q.TableName != "" || len(q.Columns) != 0 {
				t.Fatal("pooled SELECT was not reset")
			}
			if cursor.Query != nil || branch.Then != nil || len(stmt.Body) != 0 {
				t.Fatal("container links retained after release")
			}
			releaseStatement(stmt, tc.mode)
		})
	}
}
