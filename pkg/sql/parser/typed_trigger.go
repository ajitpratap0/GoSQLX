// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// decodeCreateTrigger types a CREATE TRIGGER that the verbatim scan already
// accepted (see typedVerbatim). Clauses are read in the order
// CreateTriggerStatement.SQL writes them, so SQL() keeps the source order.
func (p *Parser) decodeCreateTrigger() (ast.Statement, bool) {
	s := &ast.CreateTriggerStatement{Period: ast.TriggerPeriodUnspecified}
	if !p.acceptWords("CREATE") {
		return s, false
	}
	if p.acceptWords("OR", "REPLACE") {
		s.OrReplace = true
	} else if p.IsSQLServer() && p.acceptWords("OR", "ALTER") {
		s.OrAlter = true
	}
	if (p.IsMySQL() || p.IsMariaDB()) && p.acceptWords("DEFINER") {
		if !p.isType(models.TokenTypeEq) {
			return s, false
		}
		p.advance()
		from := p.currentPos
		for !p.atEnd() && p.wordAt(0) != "TRIGGER" {
			p.advance()
		}
		if p.currentPos == from {
			return s, false
		}
		s.Definer = p.renderTokenRange(from, p.currentPos)
	}
	switch w := p.wordAt(0); {
	case p.IsOracle() && (w == "EDITIONABLE" || w == "NONEDITIONABLE"):
		s.Editioning = w
		p.advance()
	case p.IsSQLite() && (w == "TEMP" || w == "TEMPORARY"):
		s.Temporary = w
		p.advance()
	case p.IsPostgreSQL() && w == "CONSTRAINT":
		s.Constraint = true
		p.advance()
	}
	if !p.acceptWords("TRIGGER") {
		return s, false
	}
	s.IfNotExists = p.acceptWords("IF", "NOT", "EXISTS")
	var ok bool
	if s.Name, ok = p.decodeObjectName(); !ok {
		return s, false
	}
	if p.IsSQLServer() {
		return s, p.decodeSQLServerTrigger(s)
	}
	nameEnd := p.currentPos
	if !p.decodeTriggerPeriod(s) || !p.decodeTriggerEvents(s) || !p.decodeTriggerTarget(s) {
		return s, false
	}
	switch {
	case p.IsPostgreSQL():
		return s, p.decodePostgresTriggerTail(s)
	case p.IsOracle():
		return s, p.decodeOracleTriggerTail(s, p.tokens[nameEnd-1].Token.Value)
	case p.IsSQLite():
		return s, p.decodeSQLiteTriggerTail(s)
	default: // MySQL, MariaDB
		return s, p.decodeMySQLTriggerTail(s, p.tokens[nameEnd-1].Token.Value)
	}
}

// decodeTriggerPeriod reads BEFORE, AFTER, INSTEAD OF or FOR. Only SQLite
// may omit it; FOR is SQL Server's and the Oracle compound trigger's.
func (p *Parser) decodeTriggerPeriod(s *ast.CreateTriggerStatement) bool {
	switch {
	case p.acceptWords("BEFORE"):
		s.Period = ast.TriggerPeriodBefore
	case p.acceptWords("AFTER"):
		s.Period = ast.TriggerPeriodAfter
	case p.acceptWords("INSTEAD", "OF"):
		s.Period = ast.TriggerPeriodInsteadOf
	case (p.IsSQLServer() || p.IsOracle()) && p.isType(models.TokenTypeFor):
		p.advance()
		s.Period = ast.TriggerPeriodFor
	default:
		return p.IsSQLite()
	}
	return true
}

// decodeTriggerEvents reads the events, separated by OR or (SQL Server) by
// commas, with the column list of UPDATE OF.
func (p *Parser) decodeTriggerEvents(s *ast.CreateTriggerStatement) bool {
	for {
		ev, ok := p.decodeTriggerEvent()
		if !ok {
			return false
		}
		s.Events = append(s.Events, ev)
		switch {
		case p.isType(models.TokenTypeComma) && (len(s.Events) == 1 || s.EventsComma) && p.IsSQLServer():
			s.EventsComma = true
			p.advance()
		case p.isType(models.TokenTypeOr) && !s.EventsComma && !p.IsSQLServer():
			p.advance()
		default:
			return true
		}
	}
}

func (p *Parser) decodeTriggerEvent() (ast.TriggerEvent, bool) {
	w := p.wordAt(0)
	switch w {
	case "", "ON", "AS", "WITH", "NOT":
		return ast.TriggerEvent{}, false
	}
	p.advance()
	switch w {
	case "INSERT":
		return ast.TriggerEvent{Type: ast.TriggerEventInsert}, true
	case "DELETE":
		return ast.TriggerEvent{Type: ast.TriggerEventDelete}, true
	case "TRUNCATE":
		return ast.TriggerEvent{Type: ast.TriggerEventTruncate}, true
	case "UPDATE":
		ev := ast.TriggerEvent{Type: ast.TriggerEventUpdate}
		if !p.IsSQLServer() && p.acceptWords("OF") {
			for {
				id, ok := p.decodeIdentifier()
				if !ok {
					return ev, false
				}
				ev.Columns = append(ev.Columns, id)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
			}
		}
		return ev, true
	}
	// DDL and database events: SQL Server CREATE_TABLE, Oracle LOGON.
	if !p.IsSQLServer() && !p.IsOracle() {
		return ast.TriggerEvent{}, false
	}
	return ast.TriggerEvent{Type: ast.TriggerEventOther, Name: w}, true
}

// decodeTriggerTarget reads ON table, or the scope of a DDL or database
// trigger.
func (p *Parser) decodeTriggerTarget(s *ast.CreateTriggerStatement) bool {
	if !p.acceptWords("ON") {
		return false
	}
	switch {
	case p.IsSQLServer() && p.acceptWords("DATABASE"):
		s.Scope = "DATABASE"
	case p.IsSQLServer() && p.acceptWords("ALL", "SERVER"):
		s.Scope = "ALL SERVER"
	case p.IsOracle() && p.acceptWords("PLUGGABLE", "DATABASE"):
		s.Scope = "PLUGGABLE DATABASE"
	case p.IsOracle() && p.acceptWords("DATABASE"):
		s.Scope = "DATABASE"
	case p.IsOracle() && p.wordAt(0) == "SCHEMA" && p.tokenAt(1).Token.Type != models.TokenTypePeriod:
		p.advance()
		s.Scope = "SCHEMA"
	default:
		var ok bool
		s.Table, ok = p.decodeObjectName()
		return ok
	}
	return true
}

// decodeSQLServerTrigger reads the rest of a SQL Server trigger:
// ON target [WITH options] {FOR | AFTER | INSTEAD OF} events [WITH APPEND]
// [NOT FOR REPLICATION] AS statements.
func (p *Parser) decodeSQLServerTrigger(s *ast.CreateTriggerStatement) bool {
	s.TableFirst = true
	if !p.decodeTriggerTarget(s) {
		return false
	}
	if p.wordAt(0) == "WITH" && p.wordAt(1) != "APPEND" {
		p.advance()
		for {
			from := p.currentPos
			for !p.atEnd() && !p.isType(models.TokenTypeComma) && !p.isTriggerTimingWord() {
				p.advance()
			}
			if p.currentPos == from {
				return false
			}
			s.With = append(s.With, p.renderTokenRange(from, p.currentPos))
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance()
		}
	}
	if !p.decodeTriggerPeriod(s) || !p.decodeTriggerEvents(s) {
		return false
	}
	s.WithAppend = p.acceptWords("WITH", "APPEND")
	if p.wordAt(0) == "NOT" && p.tokenAt(1).Token.Type == models.TokenTypeFor && p.wordAt(2) == "REPLICATION" {
		p.advance()
		p.advance()
		p.advance()
		s.NotForReplication = true
	}
	if !p.isType(models.TokenTypeAs) {
		return false
	}
	p.advance()
	end := p.viewEndIndex()
	if p.currentPos >= end {
		return false
	}
	start := p.currentPos
	body, open, err := p.parseTSQLBodyStatements("END", end)
	if err != nil || p.currentPos != end || len(body) == 0 {
		p.releaseStatements(body)
		p.seek(start)
		s.Body = []ast.Statement{p.verbatimLeaf(start, end)}
		return true
	}
	s.Body = body
	s.BodyUnterminated = open
	return true
}

// isTriggerTimingWord reports whether the current word starts a timing.
func (p *Parser) isTriggerTimingWord() bool {
	switch p.wordAt(0) {
	case "FOR", "AFTER", "INSTEAD", "BEFORE":
		return true
	}
	return false
}

// decodeTriggerForEach reads FOR EACH ROW | STATEMENT (PostgreSQL also
// accepts FOR ROW).
func (p *Parser) decodeTriggerForEach(s *ast.CreateTriggerStatement, statementAllowed bool) bool {
	if !p.isType(models.TokenTypeFor) {
		return true
	}
	p.advance()
	s.ForEach = true
	s.OmitEach = !p.acceptWords("EACH")
	if s.OmitEach && !p.IsPostgreSQL() {
		return false
	}
	switch {
	case p.acceptWords("ROW"):
		s.ForEachObject = ast.TriggerObjectRow
	case statementAllowed && p.acceptWords("STATEMENT"):
		s.ForEachObject = ast.TriggerObjectStatement
	default:
		return false
	}
	return true
}

// decodeTriggerWhen reads WHEN condition.
func (p *Parser) decodeTriggerWhen(s *ast.CreateTriggerStatement) bool {
	if !p.acceptWords("WHEN") {
		return true
	}
	var ok bool
	s.When, ok = p.decodeExpression()
	return ok
}

// decodeTriggerOrder reads FOLLOWS | PRECEDES trigger [, ...].
func (p *Parser) decodeTriggerOrder(s *ast.CreateTriggerStatement, list bool) bool {
	w := p.wordAt(0)
	if w != "FOLLOWS" && w != "PRECEDES" {
		return true
	}
	p.advance()
	s.Order = w
	if list {
		var ok bool
		s.OrderTriggers, ok = p.decodeObjectNames()
		return ok
	}
	n, ok := p.decodeObjectName()
	s.OrderTriggers = []ast.ObjectName{n}
	return ok
}

// decodeTriggerReferencing reads REFERENCING items: PostgreSQL
// {OLD | NEW} TABLE [AS] name, Oracle {OLD | NEW | PARENT} [AS] name.
func (p *Parser) decodeTriggerReferencing(s *ast.CreateTriggerStatement) bool {
	if !p.acceptWords("REFERENCING") {
		return true
	}
	for {
		var ref ast.TriggerReferencing
		switch w := p.wordAt(0); {
		case p.IsPostgreSQL() && w == "OLD" && p.wordAt(1) == "TABLE":
			ref.ReferType = ast.TriggerReferencingOldTable
			p.advance()
			p.advance()
		case p.IsPostgreSQL() && w == "NEW" && p.wordAt(1) == "TABLE":
			ref.ReferType = ast.TriggerReferencingNewTable
			p.advance()
			p.advance()
		case p.IsOracle() && w == "OLD":
			ref.ReferType = ast.TriggerReferencingOld
			p.advance()
		case p.IsOracle() && w == "NEW":
			ref.ReferType = ast.TriggerReferencingNew
			p.advance()
		case p.IsOracle() && w == "PARENT":
			ref.ReferType = ast.TriggerReferencingParent
			p.advance()
		default:
			return len(s.Referencing) > 0
		}
		if p.isType(models.TokenTypeAs) {
			ref.IsAs = true
			p.advance()
		}
		var ok bool
		if ref.TransitionRelationName, ok = p.decodeObjectName(); !ok {
			return false
		}
		s.Referencing = append(s.Referencing, ref)
	}
}

// decodePostgresTriggerTail reads [FROM table] [deferrable] [REFERENCING]
// [FOR [EACH] ROW | STATEMENT] [WHEN (cond)] EXECUTE {FUNCTION | PROCEDURE}
// f(args).
func (p *Parser) decodePostgresTriggerTail(s *ast.CreateTriggerStatement) bool {
	if p.isType(models.TokenTypeFrom) {
		p.advance()
		var ok bool
		if s.FromTable, ok = p.decodeObjectName(); !ok {
			return false
		}
	}
	var deferrable []string
	for {
		switch {
		case p.acceptWords("NOT", "DEFERRABLE"):
			deferrable = append(deferrable, "NOT DEFERRABLE")
		case p.acceptWords("DEFERRABLE"):
			deferrable = append(deferrable, "DEFERRABLE")
		case p.acceptWords("INITIALLY", "IMMEDIATE"):
			deferrable = append(deferrable, "INITIALLY IMMEDIATE")
		case p.acceptWords("INITIALLY", "DEFERRED"):
			deferrable = append(deferrable, "INITIALLY DEFERRED")
		default:
			s.Deferrable = strings.Join(deferrable, " ")
			if !p.decodeTriggerReferencing(s) || !p.decodeTriggerForEach(s, true) || !p.decodeTriggerWhen(s) {
				return false
			}
			return p.decodePostgresExecute(s)
		}
	}
}

// decodePostgresExecute reads EXECUTE {FUNCTION | PROCEDURE} name(args); each
// argument is kept as written.
func (p *Parser) decodePostgresExecute(s *ast.CreateTriggerStatement) bool {
	exec := &ast.TriggerExecBody{}
	switch {
	case p.acceptWords("EXECUTE", "FUNCTION"):
		exec.ExecType = ast.TriggerExecBodyFunction
	case p.acceptWords("EXECUTE", "PROCEDURE"):
		exec.ExecType = ast.TriggerExecBodyProcedure
	default:
		return false
	}
	var ok bool
	if exec.FuncDesc.Name, ok = p.decodeObjectName(); !ok || !p.isType(models.TokenTypeLParen) {
		return false
	}
	closeAt := p.matchingParen(p.currentPos)
	if closeAt < 0 {
		return false
	}
	p.advance() // (
	exec.FuncDesc.Arguments = []string{}
	for p.currentPos < closeAt {
		from := p.currentPos
		for p.currentPos < closeAt && !p.isType(models.TokenTypeComma) {
			if p.isType(models.TokenTypeLParen) {
				return false
			}
			p.advance()
		}
		if p.currentPos == from {
			return false
		}
		exec.FuncDesc.Arguments = append(exec.FuncDesc.Arguments, p.renderTokenRange(from, p.currentPos))
		if p.isType(models.TokenTypeComma) {
			p.advance()
			if p.currentPos == closeAt {
				return false
			}
		}
	}
	p.advance() // )
	s.Exec = exec
	return true
}

// decodeOracleTriggerTail reads [REFERENCING ...] [FOR EACH ROW]
// [FOLLOWS | PRECEDES t, ...] [ENABLE | DISABLE] [WHEN (cond)] and keeps the
// body as a verbatim leaf with an optional PL/SQL analysis tree.
func (p *Parser) decodeOracleTriggerTail(s *ast.CreateTriggerStatement, name string) bool {
	if !p.decodeTriggerReferencing(s) || !p.decodeTriggerForEach(s, false) || !p.decodeTriggerOrder(s, true) {
		return false
	}
	if w := p.wordAt(0); w == "ENABLE" || w == "DISABLE" {
		s.Enable = w
		p.advance()
	}
	if !p.decodeTriggerWhen(s) {
		return false
	}
	switch p.wordAt(0) {
	case "BEGIN", "DECLARE", "CALL", "COMPOUND":
	default:
		return false
	}
	start, end := p.currentPos, p.viewEndIndex()
	leaf := p.verbatimLeaf(start, end)
	p.decodePLSQLBody(leaf, start, end, func(r *routineParser, b *ast.RoutineBody) bool {
		return r.oracleTrigger(b, name)
	})
	s.Body = []ast.Statement{leaf}
	return true
}

// decodeMySQLTriggerTail reads FOR EACH ROW [FOLLOWS | PRECEDES t] and the
// body: one simple statement, or a compound statement kept as a
// verbatim statement with an optional analysis tree.
func (p *Parser) decodeMySQLTriggerTail(s *ast.CreateTriggerStatement, name string) bool {
	if !p.isType(models.TokenTypeFor) || !p.decodeTriggerForEach(s, false) || !p.decodeTriggerOrder(s, false) {
		return false
	}
	end := p.viewEndIndex()
	if p.currentPos >= end {
		return false
	}
	if leaf := p.decodeMariaDBPLSQLTrigger(p.currentPos, end, name); leaf != nil {
		s.Body = []ast.Statement{leaf}
		return true
	}
	compound := p.mysqlCompoundAt(p.currentPos) >= 0 || p.wordAt(0) == "BEGIN" ||
		(p.tokenAt(1).Token.Type == models.TokenTypeColon && p.wordAt(2) == "BEGIN")
	if !compound {
		if body, ok := p.decodeStatementTo(end); ok {
			s.Body = []ast.Statement{body}
			return true
		}
	}
	start := p.currentPos
	leaf := p.verbatimLeaf(start, end)
	p.decodeRoutineBody(leaf, start, end, (*routineParser).mysqlBody)
	s.Body = []ast.Statement{leaf}
	return true
}

// decodeSQLiteTriggerTail reads [FOR EACH ROW] [WHEN expr] BEGIN stmt; ...
// END. The body statements are parsed; if one does not parse, the whole
// BEGIN ... END is kept as a verbatim leaf.
func (p *Parser) decodeSQLiteTriggerTail(s *ast.CreateTriggerStatement) bool {
	if !p.decodeTriggerForEach(s, false) || !p.decodeTriggerWhen(s) {
		return false
	}
	end := p.viewEndIndex()
	if p.wordAt(0) != "BEGIN" || end-1 <= p.currentPos || p.utilityWord(end-1) != "END" {
		return false
	}
	begin := p.currentPos
	p.advance() // BEGIN
	var body []ast.Statement
	for p.currentPos < end-1 {
		stmtEnd := p.currentPos
		for stmtEnd < end-1 && p.tokens[stmtEnd].Token.Type != models.TokenTypeSemicolon {
			stmtEnd++
		}
		stmt, ok := p.decodeStatementTo(stmtEnd)
		if !ok || stmtEnd == end-1 {
			if ok {
				p.releaseStatements([]ast.Statement{stmt})
			}
			p.releaseStatements(body)
			p.seek(begin)
			s.Body = []ast.Statement{p.verbatimLeaf(begin, end)}
			return true
		}
		body = append(body, stmt)
		p.advance() // ;
	}
	if len(body) == 0 {
		p.seek(begin)
		s.Body = []ast.Statement{p.verbatimLeaf(begin, end)}
		return true
	}
	p.advance() // END
	s.Body, s.BodyBlock = body, true
	return true
}
