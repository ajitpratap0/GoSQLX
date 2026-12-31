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

import "bytes"

// PrivacyMode selects the BigQuery SELECT WITH modifier. Its name/value
// pairs share the query's Settings slice with ClickHouse SETTINGS.
type PrivacyMode uint8

const (
	NoPrivacyMode PrivacyMode = iota
	DifferentialPrivacy
	AggregationThreshold
)

func (m PrivacyMode) String() string {
	switch m {
	case DifferentialPrivacy:
		return "DIFFERENTIAL_PRIVACY"
	case AggregationThreshold:
		return "AGGREGATION_THRESHOLD"
	}
	return ""
}

// WithExpression evaluates bindings in order, then the final expression.
type WithExpression struct {
	Bindings []WithBinding
	Result   Expression
}
type WithBinding struct {
	Name  *Identifier
	Value Expression
}

func (*WithExpression) expressionNode()      {}
func (*WithExpression) TokenLiteral() string { return "WITH" }
func (e *WithExpression) Children() []Node {
	nodes := make([]Node, 0, 2*len(e.Bindings)+1)
	for _, b := range e.Bindings {
		nodes = append(nodes, b.Name, b.Value)
	}
	return appendExprChild(nodes, e.Result)
}
func (e *WithExpression) SQL() string {
	buf := getBuf()
	defer putBuf(buf)
	e.writeSQL(buf)
	return buf.String()
}
func (e *WithExpression) writeSQL(buf *bytes.Buffer) {
	buf.WriteString("WITH(")
	for _, b := range e.Bindings {
		writeExpr(buf, b.Name)
		buf.WriteString(" AS ")
		writeExpr(buf, b.Value)
		buf.WriteString(", ")
	}
	writeExpr(buf, e.Result)
	buf.WriteByte(')')
}
