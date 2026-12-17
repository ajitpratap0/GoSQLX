// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "strings"

// CopyIntoStatement is Snowflake COPY INTO, in both directions:
//
//	COPY INTO [ns.]table [(col, ...)] FROM { location | (query) } [options]
//	COPY INTO location FROM { [ns.]table | (query) } [options]
//
// A location is a stage (@stage/path, @%table, @~) or a quoted external
// URL ('s3://bucket/path/'). Options are kept in source order as typed
// key/value pairs: FILE_FORMAT = (...), PATTERN = '...', FILES = (...),
// ON_ERROR = ..., PARTITION BY expr, and any other copy option.
//
// The parser builds it in the Snowflake dialect; other dialects keep COPY as
// a verbatim UtilityStatement. Its StatementKind is "COPY", as before.
type CopyIntoStatement struct {
	StmtSpan
	// Into is the target table, when the target is not a location.
	Into ObjectName
	// IntoLocation is the target stage or external location as written,
	// when the target is a location (unload).
	IntoLocation string
	// Columns is the target column list of a load.
	Columns []ObjectName
	// From is the source table, when the source is a table (unload).
	From ObjectName
	// FromLocation is the source stage or external location as written.
	FromLocation string
	// FromQuery is the source query of COPY INTO ... FROM (SELECT ...).
	FromQuery Statement
	// Options are the options after the source, in source order.
	Options []StatementOption
	// Text is the statement's source text, as the verbatim UtilityStatement
	// held it; empty in hand-built trees. SQL() does not use it.
	Text string
	// sourceSQL is SQL() when SetSourceText recorded Text (see
	// CurrentSourceText).
	sourceSQL string
}

func (c *CopyIntoStatement) statementNode()      {}
func (c CopyIntoStatement) TokenLiteral() string { return "COPY" }

// Children returns the source query and the expression values of options.
func (c CopyIntoStatement) Children() []Node {
	var children []Node
	if c.FromQuery != nil {
		children = append(children, c.FromQuery)
	}
	return optionsChildren(children, c.Options)
}

// Option returns the first option named name (case-insensitive), or nil.
func (c *CopyIntoStatement) Option(name string) *StatementOption {
	if c == nil {
		return nil
	}
	return FindOption(c.Options, name)
}

// SQL returns the statement as dialect-neutral source text.
func (c *CopyIntoStatement) SQL() string { return c.RenderSQL(DDLStyle{}) }

// RenderSQL renders the statement in style r (keyword case, nested
// expressions and statements, name delimiters); the formatter uses it.
func (c *CopyIntoStatement) RenderSQL(r DDLStyle) string {
	if c == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(r.kw("COPY INTO"))
	sb.WriteByte(' ')
	if c.IntoLocation != "" {
		sb.WriteString(c.IntoLocation)
	} else {
		writeObjectName(&sb, c.Into, r)
	}
	if len(c.Columns) > 0 {
		sb.WriteString(" (")
		writeObjectNames(&sb, c.Columns, r)
		sb.WriteByte(')')
	}
	sb.WriteByte(' ')
	sb.WriteString(r.kw("FROM"))
	sb.WriteByte(' ')
	switch {
	case c.FromQuery != nil:
		sb.WriteByte('(')
		sb.WriteString(r.stmtText(c.FromQuery))
		sb.WriteByte(')')
	case c.FromLocation != "":
		sb.WriteString(c.FromLocation)
	default:
		writeObjectName(&sb, c.From, r)
	}
	if len(c.Options) > 0 {
		sb.WriteByte(' ')
		writeOptions(&sb, c.Options, false, r)
	}
	return sb.String()
}
