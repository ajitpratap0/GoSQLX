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

// sql_alter.go - shared SQL writer for ALTER TABLE, ALTER ROLE, ALTER POLICY
// and ALTER CONNECTOR. AlterStatement.SQL() and the formatter both use it;
// DDLStyle carries the formatter's keyword casing and clause separator.

package ast

import (
	"bytes"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
)

// ClickHouseSchedulerObject is the shared name and creation mode of a
// scheduler workload or resource.
type ClickHouseSchedulerObject struct {
	Name        *Identifier
	Cluster     Expression
	IfNotExists bool
	OrReplace   bool
}

type CreateWorkloadStatement struct {
	ClickHouseSchedulerObject
	Parent   *Identifier
	Settings []WorkloadSetting
}

type WorkloadSetting struct {
	Name     ObjectName
	Value    Expression
	Resource *Identifier // FOR resource, nil when unscoped
}

func (*CreateWorkloadStatement) statementNode()       {}
func (*CreateWorkloadStatement) TokenLiteral() string { return "CREATE WORKLOAD" }
func (s *CreateWorkloadStatement) Children() []Node {
	children := s.ClickHouseSchedulerObject.children()
	if s.Parent != nil {
		children = append(children, s.Parent)
	}
	for i := range s.Settings {
		setting := &s.Settings[i]
		children = append(children, &setting.Name)
		children = appendExprChild(children, setting.Value)
		if setting.Resource != nil {
			children = append(children, setting.Resource)
		}
	}
	return children
}

func (s *CreateWorkloadStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *CreateWorkloadStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	s.ClickHouseSchedulerObject.writeSQL(buf, st, "WORKLOAD ")
	if s.Parent != nil {
		st.writeKw(buf, " IN ")
		st.writeExpr(buf, s.Parent)
	}
	if len(s.Settings) > 0 {
		st.writeKw(buf, " SETTINGS ")
		for i, setting := range s.Settings {
			if i > 0 {
				buf.WriteString(", ")
			}
			writeQualifiedNameDots(buf, setting.Name.Name, st.nq(setting.Name.Quote), setting.Name.NameDots())
			buf.WriteString(" = ")
			st.writeExpr(buf, setting.Value)
			if setting.Resource != nil {
				st.writeKw(buf, " FOR ")
				st.writeExpr(buf, setting.Resource)
			}
		}
	}
	return buf.String()
}

type CreateResourceStatement struct {
	ClickHouseSchedulerObject
	Operations []ClickHouseResourceOperation
}

type ClickHouseResourceOperation struct {
	Kind    string // READ, WRITE, MASTER THREAD or WORKER THREAD
	Disk    *Identifier
	AnyDisk bool
}

func (*CreateResourceStatement) statementNode()       {}
func (*CreateResourceStatement) TokenLiteral() string { return "CREATE RESOURCE" }
func (s *CreateResourceStatement) Children() []Node {
	children := s.ClickHouseSchedulerObject.children()
	for _, operation := range s.Operations {
		if operation.Disk != nil {
			children = append(children, operation.Disk)
		}
	}
	return children
}

func (s *CreateResourceStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *CreateResourceStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	s.ClickHouseSchedulerObject.writeSQL(buf, st, "RESOURCE ")
	buf.WriteString(" (")
	for i, op := range s.Operations {
		if i > 0 {
			buf.WriteString(", ")
		}
		switch op.Kind {
		case "MASTER THREAD", "WORKER THREAD":
			st.writeKw(buf, op.Kind)
		case "READ", "WRITE":
			st.writeKw(buf, op.Kind)
			if op.AnyDisk {
				st.writeKw(buf, " ANY DISK")
			} else if op.Disk != nil {
				st.writeKw(buf, " DISK ")
				st.writeExpr(buf, op.Disk)
			}
		}
	}
	buf.WriteByte(')')
	return buf.String()
}

func (o *ClickHouseSchedulerObject) writeSQL(buf *bytes.Buffer, st DDLStyle, kind string) {
	st.writeKw(buf, "CREATE ")
	if o.OrReplace {
		st.writeKw(buf, "OR REPLACE ")
	}
	st.writeKw(buf, kind)
	if o.IfNotExists {
		st.writeKw(buf, "IF NOT EXISTS ")
	}
	if o.Name != nil {
		st.writeExpr(buf, o.Name)
	}
	if o.Cluster != nil {
		st.writeKw(buf, " ON CLUSTER ")
		st.writeExpr(buf, o.Cluster)
	}
}

func (o *ClickHouseSchedulerObject) children() []Node {
	var children []Node
	if o.Name != nil {
		children = append(children, o.Name)
	}
	return appendExprChild(children, o.Cluster)
}

// ClickHouseExecuteAsStatement executes a statement as a user. Without a
// body it changes the session's user.
type ClickHouseExecuteAsStatement struct {
	User Expression
	Body Statement
	Pos  models.Location
}

func (*ClickHouseExecuteAsStatement) statementNode()       {}
func (*ClickHouseExecuteAsStatement) TokenLiteral() string { return "EXECUTE AS" }
func (s *ClickHouseExecuteAsStatement) Children() []Node {
	children := appendExprChild(nil, s.User)
	if s.Body != nil {
		children = append(children, s.Body)
	}
	return children
}

func (s *ClickHouseExecuteAsStatement) SQL() string { return s.RenderSQL(DDLStyle{}) }

func (s *ClickHouseExecuteAsStatement) RenderSQL(st DDLStyle) string {
	buf := getBuf()
	defer putBuf(buf)
	st.writeKw(buf, "EXECUTE AS ")
	st.writeExpr(buf, s.User)
	if s.Body != nil {
		buf.WriteString(st.sep())
		st.writeStmt(buf, s.Body)
	}
	return buf.String()
}
