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
package models

// HostSyntax is the set of notations that the program or tool around the SQL
// adds to it: they are replaced before the text reaches a database, so no SQL
// dialect accepts them. The zero value reads plain SQL.
type HostSyntax uint8

const (
	// HostParameters reads the parameter styles that applications write, in
	// every dialect: ? and ?1, :name and :1, %s (also %b and %t), %(name)s.
	// Each becomes one TokenTypePlaceholder token holding the source text. In
	// the same mode %% is the modulo operator, as the drivers that use %s
	// require.
	HostParameters HostSyntax = 1 << iota
)

// Has reports whether every notation of f is in h.
func (h HostSyntax) Has(f HostSyntax) bool { return h&f == f }
