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

// Read-only views of the optional dialect metadata.
//
// The exported DialectExtras accessors return a copy, which keeps callers
// from mutating a node by accident but costs a struct copy per call. The
// writers and walkers in this package read several fields per node on hot
// paths (SQL(), Children(), pool release), so they use these accessors
// instead: each returns the node's own metadata, or a pointer to a shared
// zero value when the node has none. Callers MUST NOT write through the
// returned pointer; use EnsureExtras to modify metadata.
var (
	zeroLiteralExtras  LiteralExtras
	zeroFunctionExtras FunctionExtras
	zeroBinaryExtras   BinaryExtras
	zeroInsertExtras   InsertDialectFields
	zeroSelectExtras   SelectExtras
	zeroDMLExtras      DMLTargetFields
	zeroTableModifiers TableModifiers
)

func (n *LiteralValue) extrasRO() *LiteralExtras {
	if n.extras != nil {
		return n.extras
	}
	return &zeroLiteralExtras
}

func (n *FunctionCall) extrasRO() *FunctionExtras {
	if n.Extras != nil {
		return n.Extras
	}
	return &zeroFunctionExtras
}

func (n *BinaryExpression) extrasRO() *BinaryExtras {
	if n.Extras != nil {
		return n.Extras
	}
	return &zeroBinaryExtras
}

func (n *InsertStatement) extrasRO() *InsertDialectFields {
	if n.Extras != nil {
		return n.Extras
	}
	return &zeroInsertExtras
}

func (s *SelectStatement) extrasRO() *SelectExtras {
	if s.Extras != nil {
		return s.Extras
	}
	return &zeroSelectExtras
}

func dmlExtrasRO(x *DMLTargetFields) *DMLTargetFields {
	if x != nil {
		return x
	}
	return &zeroDMLExtras
}

func (t *TableReference) modifiersRO() *TableModifiers {
	if t.Modifiers != nil {
		return t.Modifiers
	}
	return &zeroTableModifiers
}
