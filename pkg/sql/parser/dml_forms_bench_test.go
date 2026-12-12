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

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func benchDMLSQL(b *testing.B, sql string) {
	b.Helper()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tree, err := gosqlx.Parse(sql)
		if err != nil {
			b.Fatal(err)
		}
		ast.ReleaseAST(tree)
	}
}

// BenchmarkParseInsertMultiRow parses a 200-row INSERT ... VALUES, which
// checks every row separator for a dangling comma.
func BenchmarkParseInsertMultiRow(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("INSERT INTO users (id, name, email) VALUES ")
	for i := 0; i < 200; i++ {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString("(1, 'name', 'name@example.com')")
	}
	benchDMLSQL(b, sb.String())
}

// BenchmarkParseUpdateDelete parses the UPDATE and DELETE target paths that
// look for a FOR PORTION OF clause.
func BenchmarkParseUpdateDelete(b *testing.B) {
	benchDMLSQL(b, "UPDATE users u SET name = 'x', email = 'y' WHERE id = 1; DELETE FROM users WHERE id = 2")
}

// BenchmarkParseMerge parses a MERGE with a tuple-free SET list.
func BenchmarkParseMerge(b *testing.B) {
	benchDMLSQL(b, "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a, b = s.b WHEN NOT MATCHED THEN INSERT (id, a) VALUES (s.id, s.a)")
}
