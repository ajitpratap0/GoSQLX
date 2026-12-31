// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

// This file holds what the typed forms of formerly verbatim statements share
// (#1047): Snowflake COPY INTO and CREATE TASK, CREATE TRIGGER, Oracle
// MATERIALIZED VIEW LOG and ALTER ... COMPILE.
//
// SQL() of these nodes, like SQL() of every node, is dialect-neutral source
// text: it writes the statement as it was parsed, in its own dialect's
// spelling, with upper-case keywords. Rendering for a dialect (keyword case,
// layout, a target dialect's spelling) is the formatter's job, and
// translating between dialects is the transpiler's, through the formatter,
// which calls RenderSQL with its DDLStyle. There is no second, dialect-aware writer in the AST.
//
// Each node keeps the statement's source text in Text, as the verbatim
// UtilityStatement it replaces did, for text-based analysis (the security
// scanner). SQL() does not use Text, so a modified node renders its fields.

package ast

import (
	"strings"
)

// exprText renders a nested expression with the style, or as SQL().
func (s DDLStyle) exprText(e Expression) string {
	if s.Expr == nil {
		return exprSQL(e)
	}
	return s.Expr(e)
}

// stmtText renders a nested statement with the style, or as SQL().
func (s DDLStyle) stmtText(st Statement) string {
	if s.Stmt == nil {
		return stmtSQL(st)
	}
	return s.Stmt(st)
}

// StatementOptionForm is how a StatementOption is written.
type StatementOptionForm uint8

const (
	// OptionEquals is NAME = value (Snowflake options, Oracle compiler
	// parameters).
	OptionEquals StatementOptionForm = iota
	// OptionSpaced is NAME value, without "=" (Oracle physical attributes
	// such as PCTFREE 10, Snowflake PARTITION BY expr).
	OptionSpaced
	// OptionFlag is a bare NAME (Oracle LOGGING, NOCACHE).
	OptionFlag
)

// StatementOption is one option of a typed utility statement: a Snowflake
// COPY INTO or CREATE TASK option (FILE_FORMAT = (TYPE = CSV), PATTERN =
// '.*', FILES = ('a.csv'), ON_ERROR = CONTINUE, WAREHOUSE = wh), an Oracle
// compiler parameter (PLSQL_OPTIMIZE_LEVEL = 2) or physical attribute
// (TABLESPACE users). Exactly one of Value, Values, Options and Expr holds
// the value, unless Form is OptionFlag.
type StatementOption struct {
	// Name is the option name as written, upper-cased when it was an
	// unquoted word: FILE_FORMAT, PARTITION BY, PCTFREE.
	Name string
	// Form tells whether "=" separates name and value, or whether there is
	// no value.
	Form StatementOptionForm
	// Value is a single value as written: a word (CSV, TRUE), a string
	// literal with its quotes ('.*[.]csv'), a number, or a stage location
	// (@stage/path).
	Value string
	// Values is a parenthesized value list, FILES = ('a.csv', 'b.csv');
	// each value is written as in Value. An empty list () is a non-nil
	// empty slice.
	Values []string
	// Options is a parenthesized nested option list,
	// FILE_FORMAT = (TYPE = CSV SKIP_HEADER = 1).
	Options []StatementOption
	// CommaSeparated reports that the nested Options were separated by
	// commas.
	CommaSeparated bool
	// Expr is an expression value, as in Snowflake PARTITION BY expr.
	Expr Expression
}

// FindOption returns the first option named name (case-insensitive), or nil.
func FindOption(options []StatementOption, name string) *StatementOption {
	for i := range options {
		if strings.EqualFold(options[i].Name, name) {
			return &options[i]
		}
	}
	return nil
}

// optionsChildren returns the expression values of options, nested ones
// included, in order.
func optionsChildren(children []Node, options []StatementOption) []Node {
	for i := range options {
		if options[i].Expr != nil {
			children = append(children, options[i].Expr)
		}
		children = optionsChildren(children, options[i].Options)
	}
	return children
}

// writeOption writes one option.
func writeOption(sb *strings.Builder, o *StatementOption, r DDLStyle) {
	sb.WriteString(r.kw(o.Name))
	switch o.Form {
	case OptionFlag:
		return
	case OptionSpaced:
		sb.WriteByte(' ')
	default:
		sb.WriteString(" = ")
	}
	switch {
	case o.Expr != nil:
		sb.WriteString(r.exprText(o.Expr))
	case o.Options != nil:
		sb.WriteByte('(')
		writeOptions(sb, o.Options, o.CommaSeparated, r)
		sb.WriteByte(')')
	case o.Values != nil:
		sb.WriteByte('(')
		sb.WriteString(strings.Join(o.Values, ", "))
		sb.WriteByte(')')
	default:
		sb.WriteString(o.Value)
	}
}

// writeOptions writes options separated by spaces, or by commas when comma
// is set.
func writeOptions(sb *strings.Builder, options []StatementOption, comma bool, r DDLStyle) {
	for i := range options {
		if i > 0 {
			if comma {
				sb.WriteByte(',')
			}
			sb.WriteByte(' ')
		}
		writeOption(sb, &options[i], r)
	}
}

// writeObjectName writes a possibly qualified name with its recorded quotes.
func writeObjectName(sb *strings.Builder, o ObjectName, r DDLStyle) {
	sb.WriteString(QuoteQualifiedNameDots(o.Name, r.nq(o.Quote), o.NameDots()))
}

// writeObjectNames writes a comma-separated list of names.
func writeObjectNames(sb *strings.Builder, names []ObjectName, r DDLStyle) {
	for i, n := range names {
		if i > 0 {
			sb.WriteString(", ")
		}
		writeObjectName(sb, n, r)
	}
}

// releaseTypedUtility releases the children of the unpooled typed utility
// statements. Like releaseTSQLNode, it clears the node first so a repeated
// release is harmless; nested statements and expressions keep their own
// pooling policy.
func releaseTypedUtility(stmt Statement, mode releaseMode) {
	var children []Node
	switch s := stmt.(type) {
	case *CreateTableFunctionStatement:
		if s == nil {
			return
		}
		releaseStatement(s.Query, mode)
		resetTableOptions(s.Options, mode)
		*s = CreateTableFunctionStatement{}
	case *ModelOptionsStatement:
		if s == nil {
			return
		}
		resetTableOptions(s.Options, mode)
		*s = ModelOptionsStatement{}
	case *UndropSchemaStatement:
		if s != nil {
			*s = UndropSchemaStatement{}
		}
	case *CopyIntoStatement:
		if s == nil {
			return
		}
		children = s.Children()
		*s = CopyIntoStatement{}
	case *CreateTriggerStatement:
		if s == nil {
			return
		}
		children = s.Children()
		*s = CreateTriggerStatement{}
	case *CreateTaskStatement:
		if s == nil {
			return
		}
		children = s.Children()
		*s = CreateTaskStatement{}
	case *MaterializedViewLogStatement:
		if s == nil {
			return
		}
		children = s.Children()
		*s = MaterializedViewLogStatement{}
	case *AlterCompileStatement:
		if s == nil {
			return
		}
		*s = AlterCompileStatement{}
	}
	for _, child := range children {
		switch c := child.(type) {
		case Statement:
			releaseStatement(c, mode)
		case Expression:
			releaseExpression(c, mode)
		}
	}
}

// PseudoColumn identifies a dialect pseudo-column reference (Identifier.Pseudo).
type PseudoColumn uint8

const (
	// PseudoColumnNone is an ordinary name.
	PseudoColumnNone PseudoColumn = iota
	// PseudoColumnRownum is Oracle ROWNUM, the number of a row in the order
	// rows are produced, before ORDER BY.
	PseudoColumnRownum
)

// String returns the pseudo-column's name, or "" for PseudoColumnNone.
func (p PseudoColumn) String() string {
	if p == PseudoColumnRownum {
		return "ROWNUM"
	}
	return ""
}
