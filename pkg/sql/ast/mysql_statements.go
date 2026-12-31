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

// DiagnosticItem pairs a condition or statement item name with its value
// (SIGNAL) or the variable that receives it (GET DIAGNOSTICS).
type DiagnosticItem struct {
	Name  string
	Value Expression
}

// ValidDiagnosticItem checks the item vocabulary for SIGNAL, GET DIAGNOSTICS
// and GET DIAGNOSTICS CONDITION.
func ValidDiagnosticItem(name string, signal, condition bool) bool {
	if !condition {
		return name == "NUMBER" || name == "ROW_COUNT"
	}
	switch name {
	case "RETURNED_SQLSTATE":
		return !signal
	case "CLASS_ORIGIN", "SUBCLASS_ORIGIN", "MESSAGE_TEXT", "MYSQL_ERRNO", "CONSTRAINT_CATALOG", "CONSTRAINT_SCHEMA", "CONSTRAINT_NAME", "CATALOG_NAME", "SCHEMA_NAME", "TABLE_NAME", "COLUMN_NAME", "CURSOR_NAME":
		return true
	}
	return false
}

func writeDiagnosticItems(b *bytes.Buffer, r DDLStyle, items []DiagnosticItem, signal, condition bool) {
	for i, item := range items {
		if !ValidDiagnosticItem(item.Name, signal, condition) {
			continue
		}
		if i > 0 {
			b.WriteString(", ")
		}
		if signal {
			r.writeKw(b, item.Name)
			b.WriteString(" = ")
			r.writeExpr(b, item.Value)
		} else {
			r.writeExpr(b, item.Value)
			b.WriteString(" = ")
			r.writeKw(b, item.Name)
		}
	}
}

func diagnosticChildren(cond Expression, items []DiagnosticItem) []Node {
	var children []Node
	if cond != nil {
		children = append(children, cond)
	}
	for _, item := range items {
		if item.Value != nil {
			children = append(children, item.Value)
		}
	}
	return children
}

// SignalStatement raises or re-raises a condition with optional diagnostics.
type SignalStatement struct {
	SQLState     string
	ValueKeyword bool
	Resignal     bool
	Condition    ObjectName // optional named condition in RESIGNAL
	Items        []DiagnosticItem
}

func (s *SignalStatement) statementNode() {}

func (s *SignalStatement) TokenLiteral() string {
	if s.Resignal {
		return "RESIGNAL"
	}
	return "SIGNAL"
}

func (s *SignalStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *SignalStatement) Children() []Node {
	nodes := diagnosticChildren(nil, s.Items)
	if s.Condition.Name != "" {
		nodes = append(nodes, &s.Condition)
	}
	return nodes
}

func (s *SignalStatement) RenderSQL(r DDLStyle) string {
	var b bytes.Buffer
	r.writeKw(&b, s.TokenLiteral())
	if s.SQLState != "" || !s.Resignal {
		r.writeKw(&b, " SQLSTATE ")
		if s.ValueKeyword {
			r.writeKw(&b, "VALUE ")
		}
		writeStringLiteral(&b, s.SQLState)
	} else if s.Condition.Name != "" {
		b.WriteByte(' ')
		writeQualifiedNameDots(&b, s.Condition.Name, r.nq(s.Condition.Quote), s.Condition.NameDots())
	}
	if len(s.Items) > 0 {
		r.writeKw(&b, " SET ")
		writeDiagnosticItems(&b, r, s.Items, true, true)
	}
	return b.String()
}

// GetDiagnosticsStatement reads statement information or a single condition.
type GetDiagnosticsStatement struct {
	Current   bool
	Condition Expression
	Items     []DiagnosticItem
}

func (s *GetDiagnosticsStatement) statementNode() {}

func (s *GetDiagnosticsStatement) TokenLiteral() string { return "GET DIAGNOSTICS" }

func (s *GetDiagnosticsStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *GetDiagnosticsStatement) Children() []Node { return diagnosticChildren(s.Condition, s.Items) }

func (s *GetDiagnosticsStatement) RenderSQL(r DDLStyle) string {
	var b bytes.Buffer
	r.writeKw(&b, "GET ")
	if s.Current {
		r.writeKw(&b, "CURRENT ")
	}
	r.writeKw(&b, "DIAGNOSTICS ")
	if s.Condition != nil {
		r.writeKw(&b, "CONDITION ")
		r.writeExpr(&b, s.Condition)
		b.WriteByte(' ')
	}
	writeDiagnosticItems(&b, r, s.Items, false, s.Condition != nil)
	return b.String()
}

// ImportTableStatement imports table metadata from SDI files.
type ImportTableStatement struct{ Files []Expression }

func (s *ImportTableStatement) statementNode() {}

func (s *ImportTableStatement) TokenLiteral() string { return "IMPORT TABLE" }

func (s *ImportTableStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *ImportTableStatement) Children() []Node { return nodifyExpressions(s.Files) }

func (s *ImportTableStatement) RenderSQL(r DDLStyle) string {
	var b bytes.Buffer
	r.writeKw(&b, "IMPORT TABLE FROM ")
	r.writeExprList(&b, s.Files)
	return b.String()
}

// CloneStatement represents a local MySQL data directory clone.
type CloneStatement struct{ LocalDirectory Expression }

func (s *CloneStatement) statementNode() {}

func (s *CloneStatement) TokenLiteral() string { return "CLONE" }

func (s *CloneStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *CloneStatement) Children() []Node {
	if s.LocalDirectory == nil {
		return nil
	}
	return []Node{s.LocalDirectory}
}

func (s *CloneStatement) RenderSQL(r DDLStyle) string {
	var b bytes.Buffer
	r.writeKw(&b, "CLONE LOCAL DATA DIRECTORY = ")
	r.writeExpr(&b, s.LocalDirectory)
	return b.String()
}

// AlterInstanceStatement describes TLS reload or master key rotation.
type AlterInstanceStatement struct{ Action, KeyType string }

func (s *AlterInstanceStatement) statementNode() {}

func (s *AlterInstanceStatement) TokenLiteral() string { return "ALTER INSTANCE" }

func (s *AlterInstanceStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *AlterInstanceStatement) Children() []Node { return nil }

func (s *AlterInstanceStatement) RenderSQL(r DDLStyle) string {
	if s.Action == "RELOAD TLS" {
		return r.kw("ALTER INSTANCE RELOAD TLS")
	}
	if s.Action == "ROTATE" && (s.KeyType == "INNODB" || s.KeyType == "BINLOG") {
		return r.kw("ALTER INSTANCE ROTATE " + s.KeyType + " MASTER KEY")
	}
	return ""
}

// ConnectionSQL renders the options and target of a formatted EXPLAIN FOR CONNECTION.
func (s *ExplainStatement) ConnectionSQL(st DDLStyle) string {
	return st.kw("FORMAT") + " = " + st.kw(s.ConnectionFormat) +
		st.kw(" FOR CONNECTION ") + st.exprText(s.ConnectionID)
}
