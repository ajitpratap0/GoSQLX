// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ast

// MarkSourceForms records that the parser read a form that only the engines
// of its dialect have, so translation has to check the tree for it.
func (a *AST) MarkSourceForms() { a.writableTail().sourceForms = true }

// HasSourceForms reports the mark of MarkSourceForms.
func (a *AST) HasSourceForms() bool { return a.tail != nil && a.tail.sourceForms }
