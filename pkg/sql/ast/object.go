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

// ObjectName represents a qualified or unqualified object name
type ObjectName struct {
	Name string
	// Quote records the delimiters of Name's parts when they must be kept
	// (see NameQuote).
	Quote    NameQuote
	nameDots NameDots
}

// TokenLiteral implements Node and returns the object name string.
func (o ObjectName) TokenLiteral() string { return o.Name }

// Children implements Node and returns nil - ObjectName has no child nodes.
func (o ObjectName) Children() []Node { return nil }

// String returns the object name as a plain string.
func (o ObjectName) String() string { return o.Name }
