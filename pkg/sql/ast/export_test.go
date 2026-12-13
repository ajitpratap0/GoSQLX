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
	"maps"
	"reflect"
)

// ReservedNameWordsForTest returns a copy of reservedNameWords for the
// external guard test in package ast_test.
func ReservedNameWordsForTest() map[string]bool {
	m := make(map[string]bool, len(reservedNameWords))
	maps.Copy(m, reservedNameWords)
	return m
}

// KeywordFunctionNamesForTest returns a copy of keywordFunctionNames for the
// external guard test in package ast_test.
func KeywordFunctionNamesForTest() map[string]bool {
	m := make(map[string]bool, len(keywordFunctionNames))
	maps.Copy(m, keywordFunctionNames)
	return m
}

// ConstraintNameWordsForTest returns a copy of constraintNameWords for the
// external guard test in package ast_test.
func ConstraintNameWordsForTest() map[string]bool {
	m := make(map[string]bool, len(constraintNameWords))
	maps.Copy(m, constraintNameWords)
	return m
}

// MutatedZeroExtras names every shared zero value behind the read-only
// extras views (extras_ro.go) that no longer equals its type's zero value,
// for the guard test in package ast_test. A write through a view of a node
// without metadata lands in one of them.
func MutatedZeroExtras() []string {
	var bad []string
	check := func(name string, ok bool) {
		if !ok {
			bad = append(bad, name)
		}
	}
	check("zeroLiteralExtras", reflect.DeepEqual(zeroLiteralExtras, LiteralExtras{}))
	check("zeroFunctionExtras", reflect.DeepEqual(zeroFunctionExtras, FunctionExtras{}))
	check("zeroBinaryExtras", reflect.DeepEqual(zeroBinaryExtras, BinaryExtras{}))
	check("zeroInsertExtras", reflect.DeepEqual(zeroInsertExtras, InsertDialectFields{}))
	check("zeroSelectExtras", reflect.DeepEqual(zeroSelectExtras, SelectExtras{}))
	check("zeroDMLExtras", reflect.DeepEqual(zeroDMLExtras, DMLTargetFields{}))
	check("zeroTableModifiers", reflect.DeepEqual(zeroTableModifiers, TableModifiers{}))
	return bad
}
