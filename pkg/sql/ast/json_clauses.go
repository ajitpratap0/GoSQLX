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

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// JSONClauses is shared by SQL/JSON calls and JSON_TABLE. Passing contains
// AS-bound expressions. Tail keeps KeywordArgument (including RETURNING's
// TypeName) and JSONBehavior nodes in source order. Oracle and PostgreSQL
// place ON ERROR and ON EMPTY in different orders.
type JSONClauses struct {
	Passing []Expression
	Tail    []Expression
}

// Keep the entries as direct children of the function. Giving this
// embedded group the Node methods would also turn FunctionExtras into
// a Node and hide the other fields it owns from visitors.
func (c *JSONClauses) appendChildren(dst []Node) []Node {
	return appendExprChildren(appendExprChildren(dst, c.Passing), c.Tail)
}

func (c *JSONClauses) writeSQL(buf *bytes.Buffer) {
	if len(c.Passing) > 0 {
		buf.WriteString(" PASSING ")
		writeExprList(buf, c.Passing)
	}
	for _, t := range c.Tail {
		buf.WriteByte(' ')
		writeExpr(buf, t)
	}
}

// JSONBehavior associates an action with ON EMPTY, ON ERROR or ON NULL.
// A DEFAULT action owns the expression to evaluate.
type JSONBehavior struct {
	Action, Target string
	Default        Expression
	Pos            models.Location
}

func (*JSONBehavior) expressionNode()        {}
func (b *JSONBehavior) TokenLiteral() string { return b.Action }
func (b *JSONBehavior) Children() []Node {
	if b.Default != nil {
		return []Node{b.Default}
	}
	return nil
}
func (b *JSONBehavior) SQL() string {
	if b == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	b.writeSQL(buf)
	return buf.String()
}
func (b *JSONBehavior) writeSQL(buf *bytes.Buffer) {
	switch b.Action {
	case "DEFAULT", "ERROR", "NULL", "ABSENT", "EMPTY", "EMPTY ARRAY", "EMPTY OBJECT", "TRUE", "FALSE", "UNKNOWN":
	default:
		return
	}
	switch b.Target {
	case "NULL", "ERROR", "EMPTY":
	default:
		return
	}
	buf.WriteString(b.Action)
	if b.Default != nil {
		buf.WriteByte(' ')
		writeExpr(buf, b.Default)
	}
	buf.WriteString(" ON ")
	buf.WriteString(b.Target)
}

// JSONFormat qualifies one input value, or the output type when Value is nil.
type JSONFormat struct {
	Value    Expression
	Encoding string
	Pos      models.Location
}

func (*JSONFormat) expressionNode()      {}
func (*JSONFormat) TokenLiteral() string { return "FORMAT JSON" }
func (f *JSONFormat) Children() []Node {
	if f.Value != nil {
		return []Node{f.Value}
	}
	return nil
}
func (f *JSONFormat) SQL() string {
	if f == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	f.writeSQL(buf)
	return buf.String()
}
func (f *JSONFormat) writeSQL(buf *bytes.Buffer) {
	if f.Value != nil {
		writeExpr(buf, f.Value)
		buf.WriteByte(' ')
	}
	buf.WriteString("FORMAT JSON")
	switch f.Encoding {
	case "UTF8", "UTF16", "UTF32":
		buf.WriteString(" ENCODING ")
		buf.WriteString(f.Encoding)
	}
}
