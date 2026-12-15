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

package transpiler

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// Limits of the ClickHouse alias expansion (clickhouse_alias.go, #1042).

// maxAliasNodes bounds the alias expansion of one SELECT: the nodes of one
// alias's expanded expression, and the nodes all of its references copy.
// Each alias of a chain that reads the previous one twice (a1 + a1 AS a2)
// doubles the expression, so a few dozen aliases would expand to billions
// of nodes; such a SELECT is refused before the copy is made.
const maxAliasNodes = 10000

// collect fills byName from the select list. ClickHouse reads one name
// given twice to the same expression as that alias (live, ClickHouse
// 26.11) and rejects it for two different ones (Code 179,
// MULTIPLE_EXPRESSIONS_FOR_ALIAS), so only the latter is left alone.
func (r *chAliases) collect() {
	var dup []string
	for _, c := range r.s.Columns {
		a, ok := c.(*ast.AliasedExpression)
		if !ok || a == nil || a.Alias == "" || a.Expr == nil {
			continue
		}
		prev, seen := r.byName[a.Alias]
		if !seen {
			r.byName[a.Alias] = a
			continue
		}
		if t := exprText(a.Expr); t == "" || t != exprText(prev.Expr) {
			dup = append(dup, a.Alias)
		}
	}
	for _, name := range dup {
		delete(r.byName, name)
	}
}

// distinctOn resolves the DISTINCT ON keys. PostgreSQL reads a bare key
// as the output column, as in ORDER BY, and a name inside an expression as
// the input column (live, PostgreSQL 17).
func (r *chAliases) distinctOn(list []ast.Expression) error {
	for i := range list {
		if id, ok := list[i].(*ast.Identifier); ok {
			if _, ok := r.ref(id, ""); ok {
				continue
			}
		}
		if err := r.replaceIn(reflect.ValueOf(&list[i]).Elem(), "", clauseAny); err != nil {
			return err
		}
	}
	return nil
}

// expandable returns the refusal of writing alias other into the
// expression of alias name, which has size nodes so far, or nil.
func (r *chAliases) expandable(name, other string, size int, al *ast.AliasedExpression) error {
	if r.volatile[other] {
		return r.refuse(volatileConstruct(other), volatileWhy, aliasSubqueryHint, al)
	}
	if size+r.sizes[other]-1 > maxAliasNodes {
		return r.refuse(sizeConstruct(name), sizeWhy, aliasSubqueryHint, al)
	}
	return nil
}

// spend accounts for one copy of alias name written for a reference at id
// (nil: the alias's own expanded expression) and returns its refusal, or
// nil.
func (r *chAliases) spend(name string, id *ast.Identifier) error {
	if id != nil && r.volatile[name] {
		return r.refuseAt(volatileConstruct(name), volatileWhy, aliasSubqueryHint, id)
	}
	r.copied += r.sizes[name]
	if r.copied <= maxAliasNodes {
		return nil
	}
	if id == nil {
		return r.refuse(sizeConstruct(name), sizeWhy, aliasSubqueryHint, r.byName[name])
	}
	return r.refuseAt(sizeConstruct(name), sizeWhy, aliasSubqueryHint, id)
}

const (
	volatileWhy = "which computes a nondeterministic call once per row; written out, each copy of the call returns its own value"
	sizeWhy     = "written out, the references would repeat the expression past the limit"
)

func volatileConstruct(name string) string {
	return fmt.Sprintf("ClickHouse alias %s of a nondeterministic function read elsewhere in the SELECT", name)
}

func sizeConstruct(name string) string {
	return fmt.Sprintf("ClickHouse alias %s that expands to more than %d nodes", name, maxAliasNodes)
}

// countNodes returns the number of nodes of e.
func countNodes(e ast.Expression) int {
	n := 0
	ast.Inspect(e, func(x ast.Node) bool {
		if x != nil {
			n++
		}
		return true
	})
	return n
}

// hasVolatileCall reports whether e calls a function that returns a new
// value on each call (rand(), generateUUIDv4(), ...), outside subqueries.
func hasVolatileCall(e ast.Expression) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectStatement, *ast.SetOperation:
			return false
		case *ast.FunctionCall:
			if x != nil && isVolatileName(x.Name) {
				found = true
			}
		}
		return !found
	})
	return found
}

// volatileNames are the nondeterministic functions without a common
// prefix; every rand* / random* and generateUUID* function is one too.
var volatileNames = map[string]struct{}{
	"generateulid": {}, "generatesnowflakeid": {}, "uuid": {}, "newid": {},
	"gen_random_uuid": {}, "uuid_generate_v4": {}, "sys_guid": {}, "nowinblock": {},
	"fuzzbits": {},
}

func isVolatileName(name string) bool {
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "rand") || strings.HasPrefix(n, "generateuuid") {
		return true
	}
	_, ok := volatileNames[n]
	return ok
}
