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
	"fmt"
	"strings"
)

// checkEngineForm refuses engine-specific expression forms (typed time-zone
// literals, INTERVAL <expr> <unit>, member access on call results, SQL/JSON
// function clauses, AT LOCAL, TREAT, PREVIOUS VALUE FOR, SQL Server
// static member calls) when the target dialect does not have them. Copying the
// spelling would emit SQL the target rejects or reads differently. from and to
// are normalised dialect names (the generic dialect is ""). It returns nil for
// every other expression.
func (r *operatorRetargeter) checkEngineForm(e Expression) error {
	form, targets := "", ""
	switch x := e.(type) {
	case *TypedLiteral:
		if x != nil && strings.Contains(strings.ToUpper(x.TypeName), "TIME ZONE") {
			form, targets = "TIME/TIMESTAMP WITH|WITHOUT TIME ZONE literal", " postgresql "
		}
	case *IntervalExpression:
		if x != nil {
			if _, ok := x.ValueExpr.(*BinaryExpression); ok {
				form, targets = "INTERVAL <expression> <unit>", " mysql mariadb clickhouse "
			}
		}
	case *FieldAccessExpression:
		switch {
		case x == nil:
		case x.Bare && !x.IsCall && continuesField(x):
			// The first field determines which targets can read the chain.
			return nil
		case x.Bare && x.AfterSubscript():
			form, targets = "field after array subscript", " postgresql bigquery snowflake clickhouse redshift duckdb "
		case x.Bare && x.AfterPosition():
			form, targets = "Snowflake positional column field", " snowflake "
		case x.Bare:
			if r.to == "redshift" && redshiftSubscriptedField(x) {
				return nil
			}
			form, targets = "member access on a call result", " "
		case x.IsCall:
			// (subquery).value(..) keeps its existing handling.
		case r.from == "sqlserver":
			// SQL Server reads (expr).name as a CLR property of the value,
			// which no other target has.
			form, targets = "SQL Server CLR property access (expr).name", " sqlserver "
		case r.to == "sqlserver":
			// ... and so a composite field selection cannot be copied there.
			form, targets = "composite field access (expr).field", " "
		}
	case *StaticMemberExpression:
		if x != nil {
			form, targets = "type::member static call", " sqlserver "
		}
	case *AtTimeZoneExpression:
		if x != nil && x.Local {
			form, targets = "AT LOCAL", " oracle postgresql "
		}
	case *NextValueForExpression:
		if x != nil && x.Previous {
			form, targets = "PREVIOUS VALUE FOR", " mariadb "
		}
	case *FunctionCall:
		form, targets = functionFormTargets(x)
	}
	if form == "" || strings.Contains(targets, " "+r.to+" ") && r.to != "" {
		return nil
	}
	if r.to == "" && strings.Contains(targets, " postgresql ") {
		return nil
	}
	return fmt.Errorf("the %s has no equivalent in %s", form, r.target())
}

// functionFormTargets names the engine-specific form of a function call and
// the targets that have it, or returns "" for an ordinary call.
func functionFormTargets(x *FunctionCall) (form, targets string) {
	if x == nil {
		return "", ""
	}
	if strings.EqualFold(x.Name, "TREAT") {
		return "TREAT(x AS type) function", " oracle "
	}
	if x.Extras != nil && len(x.Extras.Tail) > 0 {
		if strings.EqualFold(x.Name, "CHAR") {
			return "CHAR(n USING charset) function", " mysql mariadb "
		}
		if strings.EqualFold(x.Name, "JSON_OBJECT") || strings.EqualFold(x.Name, "JSON_ARRAY") || strings.EqualFold(x.Name, "JSON") {
			return x.Name + " constructor clause", " postgresql "
		}
		return "SQL/JSON function clause (RETURNING, ON EMPTY/ERROR, WRAPPER, PRETTY)", " "
	}
	for _, a := range x.Arguments {
		k, ok := a.(*KeywordArgument)
		if !ok || k == nil {
			continue
		}
		if k.Keyword == "VARIADIC" {
			return "VARIADIC argument", " postgresql "
		}
		if k.Comma && strings.EqualFold(x.Name, "JSON_TRANSFORM") {
			return "JSON_TRANSFORM operation", " "
		}
		if k.Keyword == "SIMILAR" {
			return "SUBSTRING ... SIMILAR ... ESCAPE", " postgresql "
		}
	}
	return "", ""
}

func continuesField(f *FieldAccessExpression) bool {
	_, ok := f.Expr.(*FieldAccessExpression)
	return ok
}
