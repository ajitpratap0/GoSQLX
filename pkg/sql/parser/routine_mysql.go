// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// routineBodyAt is the statement after an event's DO or a trigger's
// FOR EACH ROW [FOLLOWS | PRECEDES name].
func (p *Parser) routineBodyAt(i int) lineBody {
	if p.isMySQLFamily() {
		if at := p.mysqlCompoundAt(i); at >= 0 {
			return lineBody{at: at, kind: bodyMySQLCompound}
		}
	}
	return p.bodyAt(i, false)
}

// mysqlCompoundAfterParams skips the parameters, return type and routine
// characteristics. Stop at the first statement, before any IF() or CASE
// expression it contains. All other bodies keep their usual boundary rules.
func (p *Parser) mysqlCompoundAfterParams(params int) int {
	for i := p.groupEnd(params); i >= 0 && i < len(p.tokens); {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return -1
		case models.TokenTypeLParen:
			i = p.groupEnd(i)
			continue
		}
		if at := p.mysqlCompoundAt(i); at >= 0 {
			return at
		}
		w := p.utilityWord(i)
		switch {
		case w == "SET" && (p.utilityWord(i-1) == "RETURNS" || p.utilityWord(i-1) == "CHARACTER"):
			i++ // RETURNS SET(...), CHARACTER SET name
		case isMariaDBBodyWord(w), w == "RETURN", w == "AS", w == "IS", w == "TABLE":
			return -1
		default:
			i++
		}
	}
	return -1
}

// mysqlCompoundAt returns the opener of a single compound body, past
// an optional loop label. BEGIN already has its own boundary rule.
func (p *Parser) mysqlCompoundAt(i int) int {
	label := i+1 < len(p.tokens) && p.tokens[i+1].Token.Type == models.TokenTypeColon && p.isNamePartAt(i)
	if label {
		i += 2
	}
	switch p.utilityWord(i) {
	case "IF", "CASE":
		if !label {
			return i
		}
	case "LOOP", "REPEAT", "WHILE":
		return i
	case "FOR":
		if p.isMariaDB() {
			return i
		}
	}
	return -1
}

func mysqlBodyKind(kind string) bool {
	switch kind {
	case "CREATE FUNCTION", "CREATE PROCEDURE", "CREATE EVENT", "ALTER EVENT", "BEGIN", "IF", "WHILE", "LOOP", "REPEAT", "FOR", "CASE":
		return true
	}
	return false
}

func (r *routineParser) mysqlRoutine(b *ast.RoutineBody) bool {
	if r.wordAt(0) != "CREATE" && r.wordAt(0) != "ALTER" {
		// Plain anonymous BEGIN belongs to MariaDB's Oracle mode.
		if r.wordAt(0) == "BEGIN" && (r.wordAt(1) != "NOT" || r.wordAt(2) != "ATOMIC") {
			return false
		}
		return r.mysqlBody(b)
	}
	create := r.wordAt(0) == "CREATE"
	obj := r.createObjectAt(r.currentPos)
	if obj < 0 {
		return false
	}
	kind := r.utilityWord(obj)
	r.seek(obj + 1)
	r.acceptWords("IF", "NOT", "EXISTS")
	if _, ok := r.decodeObjectName(); !ok {
		return false
	}
	if kind == "EVENT" {
		// The schedule may contain expressions. Only an unquoted, top-level
		// DO introduces the executable statement.
		if create && (!r.acceptWords("ON", "SCHEDULE") || (r.wordAt(0) != "EVERY" && r.wordAt(0) != "AT")) {
			return false
		}
		at := r.topLevelWord(r.currentPos, "DO")
		if at < 0 {
			return false
		}
		r.seek(at + 1)
		return r.mysqlBody(b)
	}
	if !r.matchType(models.TokenTypeLParen) {
		return false
	}
	if !r.matchType(models.TokenTypeRParen) {
		for {
			switch r.wordAt(0) {
			case "IN", "OUT", "INOUT":
				r.advance()
			}
			name := r.name()
			if name == "" || !r.mysqlType() {
				return false
			}
			b.Names = append(b.Names, name)
			if !r.matchType(models.TokenTypeComma) {
				break
			}
		}
		if !r.matchType(models.TokenTypeRParen) {
			return false
		}
	}
	if kind == "FUNCTION" && (!r.acceptWords("RETURNS") || !r.mysqlType()) {
		return false
	}
	for {
		switch {
		case r.acceptWords("LANGUAGE", "SQL"), r.acceptWords("DETERMINISTIC"), r.acceptWords("NOT", "DETERMINISTIC"),
			r.acceptWords("CONTAINS", "SQL"), r.acceptWords("NO", "SQL"), r.acceptWords("READS", "SQL", "DATA"), r.acceptWords("MODIFIES", "SQL", "DATA"),
			r.acceptWords("SQL", "SECURITY", "DEFINER"), r.acceptWords("SQL", "SECURITY", "INVOKER"):
		case r.acceptWords("COMMENT"):
			// "text" is a string unless sql_mode has ANSI_QUOTES, and a
			// comment can only be a string.
			if !r.isStringLiteral() && !r.isType(models.TokenTypeDoubleQuotedString) {
				return false
			}
			r.advance()
		default:
			// Do not guess where a foreign or unrecognized header ends.
			if !r.mysqlBodyStart() {
				return false
			}
			return r.mysqlBody(b)
		}
	}
}

func (r *routineParser) mysqlType() bool {
	switch w := r.wordAt(0); {
	case r.IsMariaDB() && (r.acceptWords("TYPE", "OF") || r.acceptWords("ROW", "TYPE", "OF")):
		_, ok := r.decodeObjectName()
		return ok
	case (w == "ENUM" || w == "SET") && r.tokenAt(1).Token.Type == models.TokenTypeLParen:
		r.advance()
		end := r.groupEnd(r.currentPos)
		if end < 0 {
			return false
		}
		r.seek(end)
	default:
		if _, err := r.parseDataType(); err != nil {
			return false
		}
	}
	r.acceptWords("UNSIGNED")
	r.acceptWords("ZEROFILL")
	if r.acceptWords("CHARACTER", "SET") || r.acceptWords("CHARSET") {
		if r.name() == "" {
			return false
		}
	}
	return !r.acceptWords("COLLATE") || r.name() != ""
}

func (r *routineParser) mysqlBodyStart() bool {
	w := r.wordAt(0)
	if r.tokenAt(1).Token.Type == models.TokenTypeColon {
		w = r.wordAt(2)
	}
	return isMariaDBBodyWord(w) || w == "RETURN" || w == "LEAVE" || w == "ITERATE" || (w == "TABLE" && r.IsMySQL())
}

func (r *routineParser) mysqlBody(b *ast.RoutineBody) bool {
	// EXECUTE FUNCTION/PROCEDURE is a PostgreSQL trigger clause.
	if r.wordAt(0) == "EXECUTE" && (r.wordAt(1) == "FUNCTION" || r.wordAt(1) == "PROCEDURE") {
		return false
	}
	b.Language = "SQL"
	stmt := r.mysqlStatement()
	if stmt == nil {
		return false
	}
	b.Statements = []ast.Statement{stmt}
	return true
}

func (r *routineParser) mysqlStatement() ast.Statement {
	start := r.currentPos
	if r.atEnd() || r.isType(models.TokenTypeSemicolon) {
		return nil
	}
	var label string
	if r.tokenAt(1).Token.Type == models.TokenTypeColon {
		label = r.name()
		if label == "" || !r.matchType(models.TokenTypeColon) {
			return nil
		}
	}
	kind := r.wordAt(0)
	switch kind {
	case "BEGIN", "WHILE", "LOOP", "REPEAT", "FOR", "IF", "CASE":
		if label != "" && (kind == "IF" || kind == "CASE") {
			return nil
		}
		return r.compound(start, kind, label, r.mysqlCompound, r.mysqlDeepLeaf)
	case "END", "ELSE", "ELSEIF", "WHEN", "UNTIL", "DECLARE":
		return nil
	}
	if label != "" {
		return nil
	}
	end := r.simpleEnd()
	switch kind {
	case "SET":
		stmt := r.simple(kind, end, r.mysqlOperands)
		if _, ok := stmt.(*ast.UtilityStatement); ok {
			// SET NAMES, SET TRANSACTION, ...: not a list of assignments.
			r.seek(start)
			if other, ok := r.statementTo(end); ok {
				if set, ok := other.(*ast.SetStatement); !ok || !set.Unchecked {
					return other
				}
				r.releaseStatements([]ast.Statement{other})
			}
			r.seek(end)
		}
		return stmt
	case "CALL", "RETURN", "LEAVE", "ITERATE", "OPEN", "FETCH", "CLOSE", "SIGNAL", "RESIGNAL", "GET":
		return r.simple(kind, end, r.mysqlOperands)
	}
	return r.sql(end)
}

// At the recursion limit use the existing non-recursive block scanner to
// retain just this subtree as a single unchecked leaf.
func (r *routineParser) mysqlDeepLeaf(start int, label string) ast.Statement {
	scan := r.newBlockScan()
	scan.topCompound = true
	for i := r.currentPos; i < r.viewEndIndex(); i++ {
		i = scan.token(r.Parser, i)
		if scan.closed {
			end := i + 1
			if label != "" && end < r.viewEndIndex() && strings.EqualFold(label, r.tokens[end].Token.Value) {
				end++
			}
			return r.verbatimLeaf(start, end)
		}
	}
	return nil
}

func (r *routineParser) mysqlCompound(s *ast.ProcedureStatement) bool {
	pos := r.currentLocation()
	r.advance()
	part := ast.ProcedurePart{Word: s.Kind, Pos: pos}
	closeWord := s.Kind
	switch s.Kind {
	case "BEGIN":
		closeWord = ""
		r.acceptWords("NOT", "ATOMIC")
		for r.wordAt(0) == "DECLARE" {
			if !r.mysqlDeclare(s) || !r.matchType(models.TokenTypeSemicolon) {
				return false
			}
		}
	case "IF", "CASE":
		if s.Kind == "CASE" && r.wordAt(0) != "WHEN" && !r.operand(s) {
			return false
		}
		for {
			if s.Kind == "CASE" {
				part.Word, part.Pos = "WHEN", r.currentLocation()
				if !r.acceptWords("WHEN") {
					return false
				}
			}
			var ok bool
			if part.Condition, ok = r.decodeExpression(); !ok {
				return false
			}
			if !r.acceptWords("THEN") || !r.statementList(s, part, r.mysqlStatement, "ELSEIF", "ELSE", "WHEN", "END") {
				return false
			}
			part = ast.ProcedurePart{Word: r.wordAt(0), Pos: r.currentLocation()}
			if s.Kind == "IF" && r.acceptWords("ELSEIF") {
				continue
			}
			if s.Kind == "CASE" && part.Word == "WHEN" {
				continue
			}
			break
		}
		if r.acceptWords("ELSE") && !r.statementList(s, part, r.mysqlStatement, "END") {
			return false
		}
		return r.acceptWords("END", closeWord)
	case "WHILE", "FOR":
		if s.Kind == "WHILE" {
			var ok bool
			if part.Condition, ok = r.decodeExpression(); !ok {
				return false
			}
		} else if !r.mysqlFor(s) {
			return false
		}
		if r.acceptWords("LOOP") {
			closeWord = "LOOP"
		} else if !r.acceptWords("DO") {
			return false
		}
	}
	if !r.statementList(s, part, r.mysqlStatement, "END", "UNTIL") {
		return false
	}
	if s.Kind == "REPEAT" {
		if !r.acceptWords("UNTIL") {
			return false
		}
		var ok bool
		if s.Parts[0].Condition, ok = r.decodeExpression(); !ok {
			return false
		}
	}
	if !r.acceptWords("END") || closeWord != "" && !r.acceptWords(closeWord) {
		return false
	}
	if s.Label != "" && strings.EqualFold(r.currentToken.Token.Value, s.Label) {
		r.advance()
	}
	return true
}

// mysqlFor handles cursor, query and numeric iterations. The tokenizer
// reads 1..3 as 1, period, .3. Expose the integer to the expression
// parser only inside the private token view and restore the token.
func (r *routineParser) mysqlFor(s *ast.ProcedureStatement) bool {
	if !r.IsMariaDB() {
		return false
	}
	name := r.name()
	if name == "" || !r.acceptWords("IN") {
		return false
	}
	s.Names = []string{name}
	r.acceptWords("REVERSE")
	if r.isType(models.TokenTypeLParen) && (r.wordAt(1) == "SELECT" || r.wordAt(1) == "WITH") {
		end := r.groupEnd(r.currentPos)
		if end < 0 {
			return false
		}
		r.advance()
		s.Query = r.sql(end - 1)
		return r.matchType(models.TokenTypeRParen)
	}
	// Bound the first expression before ".." so an identifier such as
	// lo in lo..hi cannot consume it as a qualification.
	for i := r.currentPos; ; i++ {
		switch r.tokens[i].Token.Type {
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return false
		case models.TokenTypeLParen:
			end := r.groupEnd(i)
			if end < 0 {
				return false
			}
			i = end - 1
			continue
		case models.TokenTypePeriod:
			next := r.tokens[i+1].Token
			if next.Type != models.TokenTypePeriod && !(next.Type == models.TokenTypeNumber && strings.HasPrefix(next.Value, ".")) {
				continue
			}
			view := r.enterTokenView(i)
			ok := r.operand(s) && r.currentPos == i
			r.leaveTokenView(&view)
			if !ok {
				return false
			}
			r.advance()
		default:
			if w := r.utilityWord(i); w == "DO" || w == "LOOP" {
				return r.operand(s)
			}
			continue
		}
		break
	}
	return r.rangeUpperOperand(s)
}

func (r *routineParser) rangeUpperOperand(s *ast.ProcedureStatement) bool {
	if !r.matchType(models.TokenTypePeriod) {
		// Like enterTokenView, replace a token only in writable parser
		// storage. The caller's tokens and the outer rendering stay intact.
		i := r.currentPos
		original := r.tokens[i]
		if original.Token.Type != models.TokenTypeNumber || !strings.HasPrefix(original.Token.Value, ".") {
			return false
		}
		defer func() { r.tokens[i] = original }()
		r.tokens[i].Token.Value = original.Token.Value[1:]
		r.tokens[i].Start.Column++
	}
	return r.operand(s)
}

func (r *routineParser) mysqlDeclare(block *ast.ProcedureStatement) bool {
	start, pos := r.currentPos, r.currentLocation()
	r.advance()
	if (r.wordAt(0) == "EXIT" || r.wordAt(0) == "CONTINUE") && r.wordAt(1) == "HANDLER" {
		r.advance()
		if !r.acceptWords("HANDLER", "FOR") {
			return false
		}
		for {
			if !r.mysqlCondition() {
				return false
			}
			if !r.matchType(models.TokenTypeComma) {
				break
			}
		}
		body := r.mysqlStatement()
		if body == nil {
			return false
		}
		block.Parts = append(block.Parts, ast.ProcedurePart{Word: "HANDLER", Pos: pos, Statements: []ast.Statement{body}})
		return true
	}
	if len(block.Parts) > 0 && block.Parts[len(block.Parts)-1].Word == "HANDLER" {
		return false
	}
	end := r.simpleEnd()
	name := r.name()
	if name == "" {
		return false
	}
	index := len(block.Names)
	block.Names = append(block.Names, name)
	s := &ast.ProcedureStatement{Kind: "DECLARE"}
	var ok bool
	switch {
	case r.acceptWords("CURSOR"):
		block.NameFlags.Mark(index, ast.RoutineNameNonValue)
		if r.isType(models.TokenTypeLParen) {
			if !r.IsMariaDB() || !r.mysqlCursorParameters(s) {
				break
			}
		}
		if r.acceptWords("FOR") && r.currentPos < end {
			s.Query = r.sql(end)
			ok = true
		}
	case r.acceptWords("CONDITION"):
		block.NameFlags.Mark(index, ast.RoutineNameNonValue)
		ok = r.acceptWords("FOR") && r.mysqlCondition()
	default:
		for r.matchType(models.TokenTypeComma) {
			name = r.name()
			if name == "" {
				return false
			}
			block.Names = append(block.Names, name)
		}
		ok = r.mysqlType() && (!r.acceptWords("DEFAULT") || r.operand(s))
	}
	var stmt ast.Statement
	if ok && r.currentPos == end {
		r.finish(s, start)
		stmt = s
	} else {
		r.releaseStatements([]ast.Statement{s})
		stmt = r.verbatimLeaf(start, end)
	}
	if len(block.Parts) == 0 {
		block.Parts = append(block.Parts, ast.ProcedurePart{Word: "DECLARE", Pos: pos})
	}
	part := &block.Parts[0]
	part.Statements = append(part.Statements, stmt)
	return true
}

// mysqlCursorParameters binds MariaDB cursor parameters on the declaration
// itself. Their names are visible in its query, then go out of scope.
func (r *routineParser) mysqlCursorParameters(s *ast.ProcedureStatement) bool {
	r.advance() // (
	for {
		r.acceptWords("IN")
		if !r.isIdentifier() {
			return false
		}
		name := r.name()
		if !r.mysqlType() {
			return false
		}
		s.Names = append(s.Names, name)
		if !r.matchType(models.TokenTypeComma) {
			return r.matchType(models.TokenTypeRParen)
		}
	}
}

func (r *routineParser) mysqlCondition() bool {
	if r.acceptWords("SQLSTATE") {
		r.acceptWords("VALUE")
		if !r.isStringLiteral() {
			return false
		}
		r.advance()
		return true
	}
	return r.acceptWords("NOT", "FOUND") || r.matchType(models.TokenTypeNumber) || r.name() != ""
}

func (r *routineParser) mysqlOperands(s *ast.ProcedureStatement) bool {
	if s.Kind == "CALL" {
		call, err := r.parseCallStatementStructured()
		if err != nil {
			return false
		}
		s.Exprs = call.Arguments
		return true
	}
	r.advance()
	switch s.Kind {
	case "RETURN":
		return r.operand(s)
	case "SET":
		return r.mysqlAssignments(s)
	case "LEAVE", "ITERATE", "CLOSE":
		return r.name() != ""
	case "OPEN":
		if r.name() == "" {
			return false
		}
		if !r.isType(models.TokenTypeLParen) {
			return true
		}
		if !r.IsMariaDB() {
			return false
		}
		args, err := r.parseParenExprList()
		s.Exprs = args
		return err == nil
	case "FETCH":
		r.acceptWords("NEXT")
		r.acceptWords("FROM")
		if r.name() == "" || !r.acceptWords("INTO") {
			return false
		}
		for {
			if !r.operand(s) {
				return false
			}
			if !r.matchType(models.TokenTypeComma) {
				return true
			}
		}
	case "SIGNAL", "RESIGNAL":
		if s.Kind == "SIGNAL" || (!r.atEnd() && r.wordAt(0) != "SET") {
			if r.acceptWords("SQLSTATE") {
				r.acceptWords("VALUE")
				if !r.isStringLiteral() || !r.operand(s) {
					return false
				}
			} else if r.name() == "" {
				return false
			}
		}
		return !r.acceptWords("SET") || r.mysqlAssignments(s)
	case "GET":
		if !r.acceptWords("CURRENT") {
			r.acceptWords("STACKED")
		}
		if !r.acceptWords("DIAGNOSTICS") {
			return false
		}
		s.Kind = "GET DIAGNOSTICS"
		if r.acceptWords("CONDITION") && !r.operand(s) {
			return false
		}
		for {
			// The right side names a diagnostics item, not a column.
			target, err := r.parseAssignmentTarget()
			if err != nil {
				return false
			}
			s.Exprs = append(s.Exprs, target)
			if !r.matchType(models.TokenTypeEq) || r.name() == "" {
				return false
			}
			if !r.matchType(models.TokenTypeComma) {
				return true
			}
		}
	}
	return false
}

func (r *routineParser) mysqlAssignments(s *ast.ProcedureStatement) bool {
	for {
		if r.wordAt(0) == "NEW" && r.tokenAt(1).Token.Type == models.TokenTypePeriod {
			// A column of the trigger's table; other targets are variables.
			target, err := r.parseAssignmentTarget()
			if err != nil {
				return false
			}
			s.Exprs = append(s.Exprs, target)
		} else if !r.matchType(models.TokenTypePlaceholder) {
			if _, ok := r.decodeObjectName(); !ok {
				return false
			}
		}
		if !isAssignmentToken(r.currentToken.Token.Type) {
			return false
		}
		r.advance()
		if !r.operand(s) {
			return false
		}
		if !r.matchType(models.TokenTypeComma) {
			return true
		}
	}
}
