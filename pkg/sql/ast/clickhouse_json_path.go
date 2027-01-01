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

// JSONArrayPathExpression is the [] step over all elements of a ClickHouse
// JSON array path, as in document.items[].name.
type JSONArrayPathExpression struct {
	Expr Expression
	Pos  models.Location
}

func (*JSONArrayPathExpression) expressionNode()      {}
func (*JSONArrayPathExpression) TokenLiteral() string { return "[]" }
func (a *JSONArrayPathExpression) Children() []Node   { return appendExprChild(nil, a.Expr) }

func (a *JSONArrayPathExpression) SQL() string {
	if a == nil {
		return ""
	}
	buf := getBuf()
	defer putBuf(buf)
	a.writeSQL(buf)
	return buf.String()
}

func (a *JSONArrayPathExpression) writeSQL(buf *bytes.Buffer) {
	writeExpr(buf, a.Expr)
	buf.WriteString("[]")
}
