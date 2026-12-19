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
	"reflect"
	"sync"
	"testing"
)

// TestReleasedStatementMatchesFresh checks that a released SELECT or DML statement leaves
// every slice field nil exactly where its pool's New leaves it nil. A field
// reset to an empty non-nil slice makes a reused statement differ from a
// fresh one (for example "Returning": [] versus null in JSON) depending on
// pool reuse, which TestLintPoolDifferential caught for REPLACE RETURNING.
func TestReleasedStatementMatchesFresh(t *testing.T) {
	cases := []struct {
		name    string
		pool    *sync.Pool
		release func(any)
	}{
		{"select", &selectStmtPool, func(s any) { releaseSelectStatement(s.(*SelectStatement), releaseAll) }},
		{"insert", &insertStmtPool, func(s any) { releaseInsertStatement(s.(*InsertStatement), releaseAll) }},
		{"update", &updateStmtPool, func(s any) { releaseUpdateStatement(s.(*UpdateStatement), releaseAll) }},
		{"delete", &deleteStmtPool, func(s any) { releaseDeleteStatement(s.(*DeleteStatement), releaseAll) }},
		{"merge", &mergeStmtPool, func(s any) { releaseMergeStatement(s.(*MergeStatement), releaseAll) }},
		{"replace", &replaceStmtPool, func(s any) { releaseReplaceStatement(s.(*ReplaceStatement), releaseAll) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fresh := reflect.ValueOf(c.pool.New()).Elem()
			used := c.pool.New()
			v := reflect.ValueOf(used).Elem()
			// Fill every slice field with one zero element, as a parse would
			// leave it, then release.
			for i := 0; i < v.NumField(); i++ {
				if f := v.Field(i); f.Kind() == reflect.Slice && f.CanSet() {
					f.Set(reflect.MakeSlice(f.Type(), 1, 1))
				}
			}
			c.release(used)
			for i := 0; i < v.NumField(); i++ {
				f := v.Field(i)
				if f.Kind() != reflect.Slice || !f.CanSet() {
					continue
				}
				name := v.Type().Field(i).Name
				if f.Len() != 0 {
					t.Errorf("%s: %d elements left after release", name, f.Len())
				}
				if f.IsNil() != fresh.Field(i).IsNil() {
					t.Errorf("%s: nil=%v after release, nil=%v from New", name, f.IsNil(), fresh.Field(i).IsNil())
				}
			}
		})
	}
}
