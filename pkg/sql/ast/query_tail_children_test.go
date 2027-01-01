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

import (
	"slices"
	"testing"
)

// QueryTail.Children lists its own clauses; it must return what the same
// clauses on a SELECT return, and allocate only the slice.
func TestQueryTailChildren(t *testing.T) {
	expr := func() Expression { return &LiteralValue{Value: 1, Type: "int"} }
	tail := &QueryTail{
		OrderBy:   []OrderByExpression{{Expression: expr()}},
		LimitExpr: expr(), OffsetExpr: expr(),
		LimitBy: &LimitByClause{Count: expr()},
		MySQL:   &MySQLSelect{RowsExamined: expr()},
		Fetch:   &FetchClause{},
	}
	got := tail.Children()
	want := []Node{&tail.OrderBy[0]}
	want = tail.Select().appendSelectExtChildren(want)
	want = append(want, tail.Fetch)
	if !slices.Equal(got, want) {
		t.Errorf("Children() = %v, want %v", got, want)
	}

	plain := &QueryTail{OrderBy: tail.OrderBy}
	if n := testing.AllocsPerRun(100, func() { plain.Children() }); n > 1 {
		t.Errorf("Children allocates %v times, want 1", n)
	}
}
