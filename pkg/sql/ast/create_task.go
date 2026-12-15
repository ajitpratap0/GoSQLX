// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "strings"

// CreateTaskStatement is Snowflake CREATE TASK:
//
//	CREATE [OR REPLACE] TASK [IF NOT EXISTS] name
//	  [WAREHOUSE = wh | USER_TASK_MANAGED_INITIAL_WAREHOUSE_SIZE = size]
//	  [SCHEDULE = '...'] [other options ...]
//	  [AFTER task [, ...]] [WHEN condition]
//	AS statement
//
// Its StatementKind is "CREATE TASK", as before. The statement after AS is
// in Body: a typed statement where the parser parses it, otherwise (a
// Snowflake Scripting block, for example) a verbatim UtilityStatement leaf.
type CreateTaskStatement struct {
	StmtSpan
	OrReplace   bool
	IfNotExists bool
	Name        ObjectName
	// Options are the task properties in source order (WAREHOUSE, SCHEDULE,
	// ALLOW_OVERLAPPING_EXECUTION, session parameters, COMMENT, ...).
	Options []StatementOption
	// After lists the predecessor tasks of AFTER.
	After []ObjectName
	// When is the WHEN condition.
	When Expression
	// Body is the statement after AS.
	Body Statement
	// Text is the statement's source text, as the verbatim UtilityStatement
	// held it; empty in hand-built trees. SQL() does not use it.
	Text string
	// sourceSQL is SQL() when SetSourceText recorded Text (see
	// CurrentSourceText).
	sourceSQL string
}

func (c *CreateTaskStatement) statementNode()      {}
func (c CreateTaskStatement) TokenLiteral() string { return "CREATE TASK" }

// Children returns the option expressions, the WHEN condition and the body.
func (c CreateTaskStatement) Children() []Node {
	children := optionsChildren(nil, c.Options)
	if c.When != nil {
		children = append(children, c.When)
	}
	if c.Body != nil {
		children = append(children, c.Body)
	}
	return children
}

// Option returns the first option named name (case-insensitive), or nil.
func (c *CreateTaskStatement) Option(name string) *StatementOption {
	if c == nil {
		return nil
	}
	return FindOption(c.Options, name)
}

// Warehouse returns the WAREHOUSE option value, or "".
func (c *CreateTaskStatement) Warehouse() string {
	if o := c.Option("WAREHOUSE"); o != nil {
		return o.Value
	}
	return ""
}

// Schedule returns the SCHEDULE option value as written (a string literal
// with its quotes), or "".
func (c *CreateTaskStatement) Schedule() string {
	if o := c.Option("SCHEDULE"); o != nil {
		return o.Value
	}
	return ""
}

// SQL returns the statement as dialect-neutral source text.
func (c *CreateTaskStatement) SQL() string { return c.RenderSQL(DDLStyle{}) }

// RenderSQL renders the statement in style r (keyword case, nested
// expressions and statements, name delimiters); the formatter uses it.
func (c *CreateTaskStatement) RenderSQL(r DDLStyle) string {
	if c == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(r.kw("CREATE"))
	if c.OrReplace {
		sb.WriteByte(' ')
		sb.WriteString(r.kw("OR REPLACE"))
	}
	sb.WriteByte(' ')
	sb.WriteString(r.kw("TASK"))
	if c.IfNotExists {
		sb.WriteByte(' ')
		sb.WriteString(r.kw("IF NOT EXISTS"))
	}
	sb.WriteByte(' ')
	writeObjectName(&sb, c.Name, r)
	if len(c.Options) > 0 {
		sb.WriteByte(' ')
		writeOptions(&sb, c.Options, false, r)
	}
	if len(c.After) > 0 {
		sb.WriteByte(' ')
		sb.WriteString(r.kw("AFTER"))
		sb.WriteByte(' ')
		writeObjectNames(&sb, c.After, r)
	}
	if c.When != nil {
		sb.WriteByte(' ')
		sb.WriteString(r.kw("WHEN"))
		sb.WriteByte(' ')
		sb.WriteString(r.exprText(c.When))
	}
	if c.Body != nil {
		sb.WriteByte(' ')
		sb.WriteString(r.kw("AS"))
		sb.WriteByte(' ')
		sb.WriteString(r.stmtText(c.Body))
	}
	return sb.String()
}
