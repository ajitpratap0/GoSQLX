// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package ast

import "strings"

// CreateTriggerStatement is CREATE TRIGGER in PostgreSQL, MySQL, MariaDB,
// SQL Server, Oracle and SQLite. Its StatementKind is "CREATE TRIGGER", as
// it was when the statement was kept as a verbatim UtilityStatement.
//
// The trigger body is held as statements where the parser already parses
// them, and as a verbatim UtilityStatement where it does not:
//
//   - PostgreSQL: EXECUTE FUNCTION | PROCEDURE f(args), in Exec; Body is
//     empty.
//   - MySQL / MariaDB: one statement; a BEGIN ... END compound statement is
//     kept verbatim with an optional analysis tree in UtilityStatement.Body.
//   - SQLite: BEGIN stmt; ... END, with BodyBlock set and each statement
//     in Body.
//   - SQL Server: the statements after AS, typed as in a T-SQL batch
//     (statements the T-SQL parser cannot type are verbatim leaves).
//   - Oracle: the PL/SQL block (DECLARE / BEGIN ... END), CALL routine or
//     COMPOUND TRIGGER section as one verbatim leaf.
type CreateTriggerStatement struct {
	StmtSpan
	// OrReplace is CREATE OR REPLACE (PostgreSQL, MariaDB, Oracle).
	OrReplace bool
	// OrAlter is SQL Server CREATE OR ALTER.
	OrAlter bool
	// Definer is the MySQL / MariaDB DEFINER = user value as written.
	Definer string
	// Editioning is Oracle EDITIONABLE or NONEDITIONABLE.
	Editioning string
	// Temporary is SQLite TEMP or TEMPORARY as written.
	Temporary string
	// Constraint is PostgreSQL CREATE CONSTRAINT TRIGGER.
	Constraint bool
	// IfNotExists is IF NOT EXISTS (MySQL, MariaDB, SQLite).
	IfNotExists bool
	Name        ObjectName
	// TableFirst records the SQL Server order: ON table (and WITH options)
	// before the timing.
	TableFirst bool
	// Period is the timing: BEFORE, AFTER, INSTEAD OF, FOR, or
	// TriggerPeriodUnspecified when omitted (SQLite).
	Period TriggerPeriod
	// Events are the triggering events in order. Columns of UPDATE OF are
	// unqualified identifiers.
	Events []TriggerEvent
	// EventsComma records that the events were separated by commas (SQL
	// Server) rather than OR.
	EventsComma bool
	// Table is the table or view the trigger is on; empty when Scope is
	// set.
	Table ObjectName
	// Scope is the non-table target of a DDL or database trigger, upper-
	// cased: DATABASE or ALL SERVER (SQL Server), SCHEMA or PLUGGABLE
	// DATABASE (Oracle).
	Scope string
	// With holds the SQL Server WITH options (ENCRYPTION, EXECUTE AS ...)
	// as written.
	With []string
	// WithAppend and NotForReplication are SQL Server options.
	WithAppend        bool
	NotForReplication bool
	// FromTable is the PostgreSQL constraint trigger FROM table.
	FromTable ObjectName
	// Deferrable is the PostgreSQL constraint trigger timing, upper-cased:
	// NOT DEFERRABLE, DEFERRABLE INITIALLY DEFERRED, ...
	Deferrable string
	// Referencing is the REFERENCING clause: PostgreSQL transition tables
	// (OLD TABLE AS name) and Oracle correlation names (OLD AS o).
	Referencing []TriggerReferencing
	// ForEach reports FOR [EACH] ROW | STATEMENT, ForEachObject which one,
	// and OmitEach that EACH was not written (PostgreSQL FOR ROW).
	ForEach       bool
	ForEachObject TriggerObject
	OmitEach      bool
	// Order is FOLLOWS or PRECEDES (MySQL, MariaDB, Oracle) and OrderTriggers
	// the triggers it names.
	Order         string
	OrderTriggers []ObjectName
	// Enable is Oracle ENABLE or DISABLE.
	Enable string
	// When is the WHEN condition, parentheses included when written: a
	// ParenthesizedExpression for PostgreSQL and Oracle, which require them,
	// a bare condition for SQLite. SQL() writes it as held.
	When Expression
	// Exec is the PostgreSQL EXECUTE FUNCTION | PROCEDURE call. FuncDesc
	// holds the function name and its arguments as written.
	Exec *TriggerExecBody
	// Body holds the trigger body statements (see the type comment).
	Body []Statement
	// BodyUnterminated marks, for the SQL Server table-first form (AS
	// stmt ...), the Body statements that no ';' follows in the source,
	// as BlockStatement.Unterminated does; SQL() writes none after them.
	BodyUnterminated StatementMarks
	// BodyBlock reports that Body is written as BEGIN stmt; ... END
	// (SQLite).
	BodyBlock bool
	// Text is the statement's source text, as the verbatim UtilityStatement
	// held it; empty in hand-built trees. SQL() does not use it.
	Text string
	// sourceSQL is SQL() when SetSourceText recorded Text (see
	// CurrentSourceText).
	sourceSQL string
}

func (c *CreateTriggerStatement) statementNode()      {}
func (c CreateTriggerStatement) TokenLiteral() string { return "CREATE TRIGGER" }

// Children returns the WHEN condition and the body statements.
func (c CreateTriggerStatement) Children() []Node {
	children := make([]Node, 0, len(c.Body)+1)
	if c.When != nil {
		children = append(children, c.When)
	}
	for _, s := range c.Body {
		if s != nil {
			children = append(children, s)
		}
	}
	return children
}

// SQL returns the statement as dialect-neutral source text.
func (c *CreateTriggerStatement) SQL() string { return c.RenderSQL(DDLStyle{}) }

// RenderSQL renders the statement in style r (keyword case, nested
// expressions and statements, name delimiters); the formatter uses it.
func (c *CreateTriggerStatement) RenderSQL(r DDLStyle) string {
	if c == nil {
		return ""
	}
	var sb strings.Builder
	word := func(s string) {
		if s == "" {
			return
		}
		sb.WriteByte(' ')
		sb.WriteString(r.kw(s))
	}
	sb.WriteString(r.kw("CREATE"))
	if c.OrReplace {
		word("OR REPLACE")
	}
	if c.OrAlter {
		word("OR ALTER")
	}
	if c.Definer != "" {
		word("DEFINER")
		sb.WriteString(" = ")
		sb.WriteString(c.Definer)
	}
	word(c.Editioning)
	word(c.Temporary)
	if c.Constraint {
		word("CONSTRAINT")
	}
	word("TRIGGER")
	if c.IfNotExists {
		word("IF NOT EXISTS")
	}
	sb.WriteByte(' ')
	writeObjectName(&sb, c.Name, r)
	if c.TableFirst {
		c.writeTarget(&sb, r)
		if len(c.With) > 0 {
			word("WITH")
			sb.WriteByte(' ')
			sb.WriteString(strings.Join(c.With, ", "))
		}
	}
	word(c.Period.String())
	c.writeEvents(&sb, r)
	if !c.TableFirst {
		c.writeTarget(&sb, r)
	}
	if c.WithAppend {
		word("WITH APPEND")
	}
	if c.NotForReplication {
		word("NOT FOR REPLICATION")
	}
	if c.FromTable.Name != "" {
		word("FROM")
		sb.WriteByte(' ')
		writeObjectName(&sb, c.FromTable, r)
	}
	word(c.Deferrable)
	if len(c.Referencing) > 0 {
		word("REFERENCING")
		for _, ref := range c.Referencing {
			word(ref.ReferType.String())
			if ref.IsAs {
				word("AS")
			}
			sb.WriteByte(' ')
			writeObjectName(&sb, ref.TransitionRelationName, r)
		}
	}
	if c.ForEach {
		word("FOR")
		if !c.OmitEach {
			word("EACH")
		}
		word(c.ForEachObject.String())
	}
	if c.Order != "" {
		word(c.Order)
		sb.WriteByte(' ')
		writeObjectNames(&sb, c.OrderTriggers, r)
	}
	word(c.Enable)
	if c.When != nil {
		word("WHEN")
		sb.WriteByte(' ')
		sb.WriteString(r.exprText(c.When))
	}
	if c.Exec != nil {
		word("EXECUTE " + c.Exec.ExecType.String())
		sb.WriteByte(' ')
		writeObjectName(&sb, c.Exec.FuncDesc.Name, r)
		sb.WriteByte('(')
		sb.WriteString(strings.Join(c.Exec.FuncDesc.Arguments, ", "))
		sb.WriteByte(')')
	}
	c.writeBody(&sb, r)
	return sb.String()
}

func (c *CreateTriggerStatement) writeTarget(sb *strings.Builder, r DDLStyle) {
	sb.WriteByte(' ')
	sb.WriteString(r.kw("ON"))
	sb.WriteByte(' ')
	if c.Scope != "" {
		sb.WriteString(r.kw(c.Scope))
		return
	}
	writeObjectName(sb, c.Table, r)
}

func (c *CreateTriggerStatement) writeEvents(sb *strings.Builder, r DDLStyle) {
	for i := range c.Events {
		ev := &c.Events[i]
		switch {
		case i == 0:
			sb.WriteByte(' ')
		case c.EventsComma:
			sb.WriteString(", ")
		default:
			sb.WriteByte(' ')
			sb.WriteString(r.kw("OR"))
			sb.WriteByte(' ')
		}
		if ev.Type == TriggerEventUpdate && len(ev.Columns) > 0 {
			sb.WriteString(r.kw("UPDATE OF"))
			for j := range ev.Columns {
				if j > 0 {
					sb.WriteByte(',')
				}
				sb.WriteByte(' ')
				sb.WriteString(r.exprText(&ev.Columns[j]))
			}
			continue
		}
		sb.WriteString(r.kw(ev.String()))
	}
}

// writeBody writes the body: AS and the statements for SQL Server (the
// table-first form), BEGIN ... END for a block body, and the statement or
// verbatim leaf otherwise. Each body statement (and END) starts after the
// style's clause separator, so the formatter puts each on its own line and
// SQL() keeps one line.
func (c *CreateTriggerStatement) writeBody(sb *strings.Builder, r DDLStyle) {
	if len(c.Body) == 0 {
		return
	}
	sep := r.sep()
	switch {
	case c.TableFirst:
		sb.WriteByte(' ')
		sb.WriteString(r.kw("AS"))
		if tsqlBodyRunsPastBlock(c.Body, &c.BodyUnterminated) {
			sb.WriteByte(';')
		}
		for i, s := range c.Body {
			sb.WriteString(sep)
			text := strings.TrimRight(strings.TrimSpace(r.stmtText(s)), "; \t\r\n")
			sb.WriteString(text)
			// Between statements only: a ";" after the last one would be
			// an empty statement after the formatter's terminator.
			if i < len(c.Body)-1 && !c.BodyUnterminated.Has(i) {
				if j := strings.LastIndexByte(text, '\n'); strings.Contains(text[j+1:], "--") {
					sb.WriteByte('\n')
				}
				sb.WriteByte(';')
			}
		}
	case c.BodyBlock:
		sb.WriteByte(' ')
		sb.WriteString(r.kw("BEGIN"))
		for _, s := range c.Body {
			sb.WriteString(sep)
			sb.WriteString(strings.TrimRight(strings.TrimSpace(r.stmtText(s)), "; \t\r\n"))
			sb.WriteByte(';')
		}
		sb.WriteString(sep)
		sb.WriteString(r.kw("END"))
	default:
		for _, s := range c.Body {
			sb.WriteString(sep)
			sb.WriteString(r.stmtText(s))
		}
	}
}
