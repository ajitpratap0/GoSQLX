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
	"bytes"
	"strings"
)

// SQL returns the composite-field selection, preserving quoted field names
// and the parentheses that distinguish it from a qualified column reference.
func (f *FieldAccessExpression) SQL() string {
	if f == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	f.writeSQL(buf)
	return buf.String()
}

func (f *FieldAccessExpression) writeSQL(buf *bytes.Buffer) {
	if f == nil {
		return
	}
	if f.DynamicType || f.Subobject || f.AtPath || f.Bare && IsBareAccessBase(f.Expr) {
		writeExpr(buf, f.Expr)
	} else {
		f.writeBase(buf)
	}
	f.writeMember(buf)
}

// IsBareAccessBase reports whether e may be written without parentheses before
// the '.' of a call-result member access: a call, a cast call or a static
// member call.
func IsBareAccessBase(e Expression) bool {
	switch x := e.(type) {
	case *FunctionCall, *CastExpression, *StaticMemberExpression, *FieldAccessExpression:
		return true
	case *ListComprehension, *ArrayConstructorExpression, *ObjectLiteral, *ArraySubscriptExpression, *ArraySliceExpression,
		*PositionalReference, *CaseExpression, *Identifier, *JSONArrayPathExpression:
		return true // DuckDB: [1, 2].len(), a.b.c.d.e
	case *LiteralValue:
		return x != nil && (x.Type == "placeholder" || strings.EqualFold(x.Type, "string"))
	}
	return false
}

func (f *FieldAccessExpression) writeBase(buf *bytes.Buffer) {
	switch f.Expr.(type) {
	case *ParenthesizedExpression, *SubqueryExpression, *TupleExpression,
		*FieldAccessExpression, *ArraySubscriptExpression, *ArraySliceExpression:
		writeExpr(buf, f.Expr)
	default:
		// Also keep manually constructed nodes valid: f(x).a needs to be
		// written as (f(x)).a, and an operator must bind inside the base.
		buf.WriteByte('(')
		writeExpr(buf, f.Expr)
		buf.WriteByte(')')
	}
}

func (f *FieldAccessExpression) writeMember(buf *bytes.Buffer) {
	buf.WriteByte('.')
	if f.DynamicType {
		buf.WriteByte(':')
		writeDataType(buf, f.Field)
		return
	}
	if f.Subobject {
		buf.WriteByte('^')
	} else if f.AtPath {
		buf.WriteByte('@')
	}
	// Any keyword, reserved or not, is a valid field label after the dot
	// ((a).order), so an unquoted field is quoted only when its characters
	// could not form a bare word; quoting a reserved word here would turn
	// Quoted false into true on a re-parse.
	if f.Quoted || (f.Field != "*" && !isBareNameChars(f.Field, false) && !isTupleElementNumber(f.Field)) {
		writeDelimitedIdentifier(buf, f.Field, f.QuoteStyle)
	} else {
		buf.WriteString(f.Field)
	}
	if f.IsCall {
		buf.WriteByte('(')
		writeExprList(buf, f.Args)
		buf.WriteByte(')')
	}
}

// isTupleElementNumber reports whether field is a ClickHouse tuple element
// position (all ASCII digits), as in (1, 'a').1.
func isTupleElementNumber(field string) bool {
	if field == "" {
		return false
	}
	for i := 0; i < len(field); i++ {
		if field[i] < '0' || field[i] > '9' {
			return false
		}
	}
	return true
}

// AfterSubscript reports a field of an indexed or sliced value.
func (f *FieldAccessExpression) AfterSubscript() bool {
	switch f.Expr.(type) {
	case *ArraySubscriptExpression, *ArraySliceExpression:
		return true
	}
	return false
}

// AfterPosition reports the first field of a Snowflake stage column.
func (f *FieldAccessExpression) AfterPosition() bool {
	lit, ok := f.Expr.(*LiteralValue)
	if !ok || lit.Type != "placeholder" {
		return false
	}
	name, _ := lit.Value.(string)
	return isPositionalColumnName(name)
}
