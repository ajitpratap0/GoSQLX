// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "strings"

// MaterializedViewLogStatement is Oracle CREATE or DROP MATERIALIZED VIEW
// LOG ON table:
//
//	CREATE MATERIALIZED VIEW LOG ON [schema.]table
//	  [physical attributes] [WITH {PRIMARY KEY | ROWID | SEQUENCE |
//	  OBJECT ID | COMMIT SCN} [, ...] [(col, ...)]]
//	  [{INCLUDING | EXCLUDING} NEW VALUES] [PURGE ...]
//	DROP MATERIALIZED VIEW LOG ON [schema.]table
//
// Its StatementKind is "CREATE MATERIALIZED VIEW LOG" (as before) or
// "DROP MATERIALIZED VIEW LOG".
type MaterializedViewLogStatement struct {
	StmtSpan
	// Drop is DROP MATERIALIZED VIEW LOG; only Table is set then.
	Drop  bool
	Table ObjectName
	// Attributes are the physical attributes in source order: TABLESPACE
	// name, PCTFREE n, LOGGING, NOCACHE, PARALLEL [n], ...
	Attributes []StatementOption
	// With reports a WITH clause; WithItems are its items, upper-cased
	// (PRIMARY KEY, ROWID, SEQUENCE, OBJECT ID, COMMIT SCN), and
	// WithColumns its column list.
	With        bool
	WithItems   []string
	WithColumns []ObjectName
	// WithItemsAfterColumns is how many of WithItems are written after the
	// column list (WITH SEQUENCE (a), PRIMARY KEY has 1); 0 writes the list
	// last (WITH ROWID, SEQUENCE (a)).
	WithItemsAfterColumns int
	// NewValues is INCLUDING or EXCLUDING (NEW VALUES).
	NewValues string
	// Purge is the PURGE clause.
	Purge *MaterializedViewLogPurge
	// ForRefresh is FAST (FOR FAST REFRESH) or SYNCHRONOUS (FOR SYNCHRONOUS
	// REFRESH USING StagingLog); empty when omitted.
	ForRefresh string
	StagingLog ObjectName
	// Text is the statement's source text, as the verbatim UtilityStatement
	// held it; empty in hand-built trees. SQL() does not use it.
	Text string
	// sourceSQL is SQL() when SetSourceText recorded Text (see
	// CurrentSourceText).
	sourceSQL string
}

// MaterializedViewLogPurge is the PURGE clause of a materialized view log:
// PURGE IMMEDIATE [SYNCHRONOUS | ASYNCHRONOUS], or a scheduled purge with
// START WITH, NEXT and REPEAT INTERVAL.
type MaterializedViewLogPurge struct {
	Immediate bool
	// Mode is SYNCHRONOUS or ASYNCHRONOUS after IMMEDIATE.
	Mode           string
	StartWith      Expression
	Next           Expression
	RepeatInterval Expression
}

func (m *MaterializedViewLogStatement) statementNode() {}

// TokenLiteral returns the statement kind.
func (m MaterializedViewLogStatement) TokenLiteral() string {
	if m.Drop {
		return "DROP MATERIALIZED VIEW LOG"
	}
	return "CREATE MATERIALIZED VIEW LOG"
}

// Children returns the expressions of the attributes and the PURGE clause.
func (m MaterializedViewLogStatement) Children() []Node {
	children := optionsChildren(nil, m.Attributes)
	if p := m.Purge; p != nil {
		for _, e := range []Expression{p.StartWith, p.Next, p.RepeatInterval} {
			if e != nil {
				children = append(children, e)
			}
		}
	}
	return children
}

// SQL returns the statement as dialect-neutral source text.
func (m *MaterializedViewLogStatement) SQL() string { return m.RenderSQL(DDLStyle{}) }

// RenderSQL renders the statement in style r (keyword case, nested
// expressions and statements, name delimiters); the formatter uses it.
func (m *MaterializedViewLogStatement) RenderSQL(r DDLStyle) string {
	if m == nil {
		return ""
	}
	var sb strings.Builder
	word := func(s string) {
		sb.WriteByte(' ')
		sb.WriteString(r.kw(s))
	}
	if m.Drop {
		sb.WriteString(r.kw("DROP"))
	} else {
		sb.WriteString(r.kw("CREATE"))
	}
	word("MATERIALIZED VIEW LOG ON")
	sb.WriteByte(' ')
	writeObjectName(&sb, m.Table, r)
	if len(m.Attributes) > 0 {
		sb.WriteByte(' ')
		writeOptions(&sb, m.Attributes, false, r)
	}
	if m.With {
		word("WITH")
		split := len(m.WithItems)
		if len(m.WithColumns) > 0 && m.WithItemsAfterColumns > 0 && m.WithItemsAfterColumns <= split {
			split -= m.WithItemsAfterColumns
		}
		for i, item := range m.WithItems[:split] {
			if i > 0 {
				sb.WriteByte(',')
			}
			word(item)
		}
		if len(m.WithColumns) > 0 {
			sb.WriteString(" (")
			writeObjectNames(&sb, m.WithColumns, r)
			sb.WriteByte(')')
		}
		for _, item := range m.WithItems[split:] {
			sb.WriteByte(',')
			word(item)
		}
	}
	if m.NewValues != "" {
		word(m.NewValues + " NEW VALUES")
	}
	if p := m.Purge; p != nil {
		word("PURGE")
		if p.Immediate {
			word("IMMEDIATE")
			if p.Mode != "" {
				word(p.Mode)
			}
		}
		for _, part := range []struct {
			kw string
			e  Expression
		}{{"START WITH", p.StartWith}, {"NEXT", p.Next}, {"REPEAT INTERVAL", p.RepeatInterval}} {
			if part.e != nil {
				word(part.kw)
				sb.WriteByte(' ')
				sb.WriteString(r.exprText(part.e))
			}
		}
	}
	switch m.ForRefresh {
	case "":
	case "SYNCHRONOUS":
		word("FOR SYNCHRONOUS REFRESH USING")
		sb.WriteByte(' ')
		writeObjectName(&sb, m.StagingLog, r)
	default:
		word("FOR " + m.ForRefresh + " REFRESH")
	}
	return sb.String()
}

// AlterCompileStatement is Oracle ALTER {PACKAGE | PROCEDURE | FUNCTION |
// TRIGGER | TYPE} name COMPILE:
//
//	ALTER PACKAGE [schema.]name COMPILE [DEBUG]
//	  [PACKAGE | SPECIFICATION | BODY] [param = value ...] [REUSE SETTINGS]
//
// Its StatementKind is "ALTER " + ObjectType ("ALTER PACKAGE", ...), as
// before.
type AlterCompileStatement struct {
	StmtSpan
	// ObjectType is PACKAGE, PROCEDURE, FUNCTION, TRIGGER or TYPE.
	ObjectType string
	Name       ObjectName
	Debug      bool
	// Unit is PACKAGE, SPECIFICATION or BODY (packages and types); empty
	// when omitted.
	Unit string
	// Parameters are the compiler parameters (PLSQL_OPTIMIZE_LEVEL = 2).
	Parameters    []StatementOption
	ReuseSettings bool
	// Text is the statement's source text, as the verbatim UtilityStatement
	// held it; empty in hand-built trees. SQL() does not use it.
	Text string
	// sourceSQL is SQL() when SetSourceText recorded Text (see
	// CurrentSourceText).
	sourceSQL string
}

func (a *AlterCompileStatement) statementNode() {}

// TokenLiteral returns the statement kind, "ALTER " + ObjectType.
func (a AlterCompileStatement) TokenLiteral() string { return "ALTER " + a.ObjectType }

// Children returns nil: the statement holds no expressions.
func (a AlterCompileStatement) Children() []Node { return nil }

// SQL returns the statement as dialect-neutral source text.
func (a *AlterCompileStatement) SQL() string { return a.RenderSQL(DDLStyle{}) }

// RenderSQL renders the statement in style r (keyword case, name
// delimiters); the formatter uses it.
func (a *AlterCompileStatement) RenderSQL(r DDLStyle) string {
	if a == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(r.kw("ALTER " + a.ObjectType))
	sb.WriteByte(' ')
	writeObjectName(&sb, a.Name, r)
	sb.WriteByte(' ')
	sb.WriteString(r.kw("COMPILE"))
	if a.Debug {
		sb.WriteByte(' ')
		sb.WriteString(r.kw("DEBUG"))
	}
	if a.Unit != "" {
		sb.WriteByte(' ')
		sb.WriteString(r.kw(a.Unit))
	}
	if len(a.Parameters) > 0 {
		sb.WriteByte(' ')
		writeOptions(&sb, a.Parameters, false, r)
	}
	if a.ReuseSettings {
		sb.WriteByte(' ')
		sb.WriteString(r.kw("REUSE SETTINGS"))
	}
	return sb.String()
}
