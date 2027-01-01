// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// oracleRoutineAt selects already accepted PL/SQL ranges. MariaDB accepts
// both modes, and its boundary scanner already distinguishes their headers.
func (p *Parser) oracleRoutineAt(kind string, start int) bool {
	if !p.IsOracle() && !p.IsMariaDB() {
		return false
	}
	switch kind {
	case "BEGIN":
		return p.utilityWord(start+1) != "NOT" && p.utilityWord(start+1) != "ATOMIC"
	case "DECLARE":
		return true
	case "CREATE PROCEDURE", "CREATE FUNCTION", "CREATE PACKAGE", "CREATE PACKAGE BODY":
		if p.IsOracle() {
			return true
		}
		obj := p.createObjectAt(start)
		return obj >= 0 && p.mariaDBRoutineForm(obj) == mariaDBRoutineOracle
	}
	return false
}

func (p *Parser) decodePLSQLBody(u *ast.UtilityStatement, start, end int, decode func(*routineParser, *ast.RoutineBody) bool) {
	if p.scope == scopePLSQL {
		return
	}
	p.decodeRoutineBody(u, start, end, func(r *routineParser, b *ast.RoutineBody) bool {
		p.scope = scopePLSQL
		defer func() { p.scope = scopeNone }()
		return decode(r, b)
	})
}

// MariaDB's trigger header does not encode the SQL mode. When the body
// also fits default mode, keep using the existing SQL routine decoder.
func (p *Parser) decodeMariaDBPLSQLTrigger(start, end int, name string) *ast.UtilityStatement {
	if !p.IsMariaDB() || p.scope == scopePLSQL || p.legacyShapes || p.names != namesEngine {
		return nil
	}
	switch p.wordAt(0) {
	case "DECLARE":
	case "BEGIN":
		if p.wordAt(1) == "NOT" ||
			(p.mariaDBBodyStatementsBadToken(start, end, false) < 0 && !p.mariaDBTriggerRowBind(start, end)) {
			return nil
		}
	default:
		return nil
	}
	leaf := p.verbatimLeaf(start, end)
	p.decodePLSQLBody(leaf, start, end, func(r *routineParser, b *ast.RoutineBody) bool {
		return r.oracleTrigger(b, name)
	})
	if leaf.Body == nil {
		p.seek(start)
		return nil
	}
	return leaf
}

func (p *Parser) mariaDBTriggerRowBind(start, end int) bool {
	for i := start; i+3 < end; i++ {
		if p.tokens[i].Token.Type == models.TokenTypeColon &&
			p.tokens[i+2].Token.Type == models.TokenTypePeriod && p.isNamePartAt(i+3) {
			name := p.utilityWord(i + 1)
			if name == "NEW" || name == "OLD" {
				return true
			}
		}
	}
	return false
}

func (r *routineParser) oracleRoutine(b *ast.RoutineBody) bool {
	b.Language = "PL/SQL"
	if r.wordAt(0) != "CREATE" {
		return r.oracleSetBody(b, r.oracleStatement())
	}
	obj := r.createObjectAt(r.currentPos)
	if obj < 0 {
		return false
	}
	r.seek(obj)
	kind := r.wordAt(0)
	if kind == "PACKAGE" {
		return r.oraclePackage(b)
	}
	if kind != "PROCEDURE" && kind != "FUNCTION" {
		return false
	}
	header := &ast.ProcedureStatement{Kind: kind}
	name, ok := r.oracleRoutineHeader(header, false)
	if !ok {
		r.releaseStatements([]ast.Statement{header})
		return false
	}
	b.Names = header.Names
	if len(header.Exprs) != 0 {
		header.Kind = "PARAMETERS"
		r.finish(header, obj)
		b.Declarations = &ast.ProcedurePart{Word: "PARAMETERS", Pos: header.Pos, Statements: []ast.Statement{header}}
	}
	return r.oracleSetBody(b, r.oracleBlock(r.currentPos, "BEGIN", "", name, true))
}

func (r *routineParser) oracleTrigger(b *ast.RoutineBody, name string) bool {
	b.Language = "PL/SQL"
	start := r.currentPos
	switch r.wordAt(0) {
	case "COMPOUND":
		return r.oracleSetBody(b, r.compound(start, "COMPOUND TRIGGER", "", func(s *ast.ProcedureStatement) bool {
			return r.oracleCompoundTrigger(s) && r.oracleEndName(name)
		}, r.oracleDeepLeaf))
	case "BEGIN", "DECLARE":
		kind := r.wordAt(0)
		return r.oracleSetBody(b, r.oracleBlock(start, kind, "", name, kind == "DECLARE"))
	case "CALL":
		return r.oracleSetBody(b, r.oracleStatement())
	}
	return false
}

func (r *routineParser) oracleSetBody(b *ast.RoutineBody, stmt ast.Statement) bool {
	if stmt == nil {
		return false
	}
	b.Statements = []ast.Statement{stmt}
	return true
}

func (r *routineParser) oracleRoutineHeader(s *ast.ProcedureStatement, forward bool) (string, bool) {
	r.advance() // PROCEDURE or FUNCTION
	if r.IsMariaDB() {
		r.acceptWords("IF", "NOT", "EXISTS")
	}
	start := r.currentPos
	end := r.nameEnd(start)
	if end == start {
		return "", false
	}
	name := r.tokens[end-1].Token.Value
	r.seek(end)
	if !r.oracleParameters(s) || s.Kind == "FUNCTION" && (!r.acceptWords("RETURN") || !r.oracleType()) {
		return "", false
	}
	for {
		switch {
		case r.acceptWords("AUTHID"):
			if !r.acceptWords("CURRENT_USER") && !r.acceptWords("DEFINER") {
				return "", false
			}
		case r.acceptWords("DETERMINISTIC"), r.acceptWords("PIPELINED"), r.acceptWords("RESULT_CACHE"):
		case r.acceptWords("ACCESSIBLE", "BY"), r.acceptWords("RELIES_ON"):
			end := r.groupEnd(r.currentPos)
			if end < 0 {
				return "", false
			}
			r.seek(end)
		case r.acceptWords("PARALLEL_ENABLE"):
			if r.isType(models.TokenTypeLParen) {
				end := r.groupEnd(r.currentPos)
				if end < 0 {
					return "", false
				}
				r.seek(end)
			}
		default:
			if forward && r.isType(models.TokenTypeSemicolon) {
				return name, true
			}
			return name, r.acceptWords("IS") || r.acceptWords("AS")
		}
	}
}

func (r *routineParser) oracleParameters(s *ast.ProcedureStatement) bool {
	if !r.matchType(models.TokenTypeLParen) || r.matchType(models.TokenTypeRParen) {
		return true
	}
	for {
		name := r.name()
		if name == "" {
			return false
		}
		s.Names = append(s.Names, name)
		if r.acceptWords("IN") {
			r.acceptWords("OUT")
		} else if !r.acceptWords("OUT") && r.IsMariaDB() {
			r.acceptWords("INOUT")
		}
		r.acceptWords("NOCOPY")
		if !r.oracleType() || !r.oracleDefault(s) {
			return false
		}
		if !r.matchType(models.TokenTypeComma) {
			return r.matchType(models.TokenTypeRParen)
		}
	}
}

func (r *routineParser) oracleType() bool {
	// Anchored types can use keyword components such as t.status%TYPE.
	end := r.nameEnd(r.currentPos)
	if end > r.currentPos && r.tokens[end].Token.Type == models.TokenTypeMod {
		r.seek(end + 1)
		return r.acceptWords("TYPE") || r.acceptWords("ROWTYPE")
	}
	// PL/SQL declarations allow an explicit length unit on character types.
	switch r.wordAt(0) {
	case "CHAR", "VARCHAR", "VARCHAR2":
		if r.tokenAt(1).Token.Type == models.TokenTypeLParen &&
			r.tokenAt(2).Token.Type == models.TokenTypeNumber &&
			(r.wordAt(3) == "CHAR" || r.wordAt(3) == "BYTE") &&
			r.tokenAt(4).Token.Type == models.TokenTypeRParen {
			r.seek(r.currentPos + 5)
			return true
		}
	}
	_, err := r.parseDataType()
	return err == nil
}

func (r *routineParser) oracleDefault(s *ast.ProcedureStatement) bool {
	return !r.matchType(models.TokenTypeAssignment) && !r.acceptWords("DEFAULT") || r.operand(s)
}

func (r *routineParser) oraclePackage(b *ast.RoutineBody) bool {
	if !r.acceptWords("PACKAGE") {
		return false
	}
	body := r.acceptWords("BODY")
	if !body && !r.IsOracle() {
		return false
	}
	if r.IsMariaDB() {
		r.acceptWords("IF", "NOT", "EXISTS")
	}
	start := r.currentPos
	end := r.nameEnd(start)
	if end == start {
		return false
	}
	name := r.tokens[end-1].Token.Value
	r.seek(end)
	if !r.acceptWords("IS") && !r.acceptWords("AS") {
		return false
	}
	if !body && !r.oraclePackageSpecHasSubtype() {
		return false
	}
	decls := &ast.ProcedurePart{Word: "DECLARE", Pos: r.currentLocation()}
	b.Declarations = decls
	for !r.atEnd() && r.wordAt(0) != "BEGIN" && r.wordAt(0) != "END" {
		stmt := r.oracleDeclaration(&b.Names)
		if stmt == nil {
			return false
		}
		if s, ok := stmt.(*ast.ProcedureStatement); ok && (s.Kind == "PROCEDURE" || s.Kind == "FUNCTION") {
			b.Statements = append(b.Statements, s)
			if !body && len(s.Parts) != 0 {
				return false
			}
		} else {
			decls.Statements = append(decls.Statements, stmt)
		}
		if !r.matchType(models.TokenTypeSemicolon) {
			return false
		}
	}
	if len(decls.Statements) == 0 {
		b.Declarations = nil
	}
	if body && r.wordAt(0) == "BEGIN" {
		pos := r.currentLocation()
		stmt := r.oracleBlock(r.currentPos, "BEGIN", "", name, false)
		if stmt == nil {
			return false
		}
		b.Initialization = &ast.ProcedurePart{Word: "INITIALIZATION", Pos: pos, Statements: []ast.Statement{stmt}}
		return true
	}
	return r.acceptWords("END") && r.oracleEndName(name)
}

// Package specifications without a subtype keep their existing text-only
// representation. Only inspect declaration starts within the bounded spec.
func (r *routineParser) oraclePackageSpecHasSubtype() bool {
	for i := r.currentPos; i < r.viewEndIndex(); i++ {
		if (i == r.currentPos || r.tokens[i-1].Token.Type == models.TokenTypeSemicolon) &&
			r.utilityWord(i) == "SUBTYPE" {
			return true
		}
	}
	return false
}

func (r *routineParser) oracleCompoundTrigger(s *ast.ProcedureStatement) bool {
	r.advance() // COMPOUND
	if !r.acceptWords("TRIGGER") || !r.oracleDeclarations(s, "BEFORE", "AFTER", "INSTEAD", "END") {
		return false
	}
	sections := 0
	for r.timingPointHeader(r.currentPos) {
		pos := r.currentLocation()
		words := r.oracleTimingWords()
		if words == "" || (!r.acceptWords("IS") && !r.acceptWords("AS")) {
			return false
		}
		stmt := r.compound(r.currentPos, "BEGIN", "", func(block *ast.ProcedureStatement) bool {
			return r.oracleDeclarations(block, "BEGIN") && r.oracleExecutable(block) && r.oracleTimingWords() == words
		}, r.oracleDeepLeaf)
		if stmt == nil {
			return false
		}
		s.Parts = append(s.Parts, ast.ProcedurePart{Word: words, Pos: pos, Statements: []ast.Statement{stmt}})
		if !r.matchType(models.TokenTypeSemicolon) {
			return false
		}
		sections++
	}
	return sections != 0 && r.acceptWords("END")
}

func (r *routineParser) oracleTimingWords() string {
	first := r.wordAt(0)
	switch first {
	case "BEFORE", "AFTER":
		r.advance()
		if r.acceptWords("STATEMENT") {
			return first + " STATEMENT"
		}
		if r.acceptWords("EACH", "ROW") {
			return first + " EACH ROW"
		}
	case "INSTEAD":
		if r.acceptWords("INSTEAD", "OF", "EACH", "ROW") {
			return "INSTEAD OF EACH ROW"
		}
	}
	return ""
}

func (r *routineParser) oracleBlock(start int, kind, label, endName string, declarations bool) ast.Statement {
	return r.compound(start, kind, label, func(s *ast.ProcedureStatement) bool {
		if kind == "DECLARE" {
			r.advance()
		}
		if declarations && !r.oracleDeclarations(s, "BEGIN") {
			return false
		}
		if !r.oracleExecutable(s) {
			return false
		}
		if label != "" {
			return r.oracleEndLabel(s, start)
		}
		return r.oracleEndName(endName)
	}, r.oracleDeepLeaf)
}

func (r *routineParser) oracleDeclarations(s *ast.ProcedureStatement, stops ...string) bool {
	for _, stop := range stops {
		if r.wordAt(0) == stop {
			return true
		}
	}
	return r.statementList(s, ast.ProcedurePart{Word: "DECLARE", Pos: r.currentLocation()}, func() ast.Statement {
		return r.oracleDeclaration(&s.Names)
	}, stops...)
}

func (r *routineParser) oracleDeclaration(names *[]string) ast.Statement {
	start, kind := r.currentPos, r.wordAt(0)
	switch kind {
	case "PROCEDURE", "FUNCTION":
		if r.isNamePartAt(start + 1) {
			*names = append(*names, r.tokenAt(1).Token.Value)
		}
		return r.compound(start, kind, "", r.oracleLocalRoutine, r.oracleDeepLeaf)
	case "BEGIN", "END", "LANGUAGE", "EXTERNAL", "WRAPPED":
		return nil
	case "SUBTYPE":
		if !r.IsOracle() {
			return r.verbatimLeaf(start, r.simpleEnd())
		}
		fallthrough
	case "CURSOR", "TYPE":
		if r.isNamePartAt(start + 1) {
			*names = append(*names, r.tokenAt(1).Token.Value)
		}
	case "PRAGMA":
	default:
		if !r.isNamePartAt(start) {
			return nil
		}
		*names = append(*names, r.currentToken.Token.Value)
		kind = "DECLARE"
	}
	return r.simple(kind, r.simpleEnd(), r.oracleDeclarationOperands)
}

func (r *routineParser) oracleLocalRoutine(s *ast.ProcedureStatement) bool {
	name, ok := r.oracleRoutineHeader(s, true)
	return ok && (r.isType(models.TokenTypeSemicolon) ||
		r.oracleDeclarations(s, "BEGIN") && r.oracleExecutable(s) && r.oracleEndName(name))
}

func (r *routineParser) oracleDeclarationOperands(s *ast.ProcedureStatement) bool {
	switch s.Kind {
	case "DECLARE":
		if r.name() == "" {
			return false
		}
		if r.acceptWords("EXCEPTION") {
			return true
		}
		r.acceptWords("CONSTANT")
		if !r.oracleType() {
			return false
		}
		r.acceptWords("NOT", "NULL")
		return r.oracleDefault(s)
	case "CURSOR":
		r.advance()
		if r.name() == "" || !r.oracleParameters(s) || (r.acceptWords("RETURN") && !r.oracleType()) {
			return false
		}
		if r.acceptWords("IS") {
			return r.oracleQuery(s)
		}
		return true
	case "PRAGMA":
		r.advance()
		return r.oracleCall(s)
	case "TYPE":
		return r.oracleTypeDeclaration(s)
	case "SUBTYPE":
		return r.oracleSubtypeDeclaration(s)
	}
	return false
}

func (r *routineParser) oracleSubtypeDeclaration(s *ast.ProcedureStatement) bool {
	r.advance() // SUBTYPE
	if !r.isIdentifier() || r.name() == "" || !r.acceptWords("IS") || !r.oracleType() {
		return false
	}
	if r.acceptWords("RANGE") {
		end := r.viewEndIndex()
		if end-r.currentPos >= 2 && r.utilityWord(end-2) == "NOT" && r.utilityWord(end-1) == "NULL" {
			end -= 2
		}
		if !r.oracleBounds(s, end, true) {
			return false
		}
	}
	r.acceptWords("NOT", "NULL")
	return true
}

func (r *routineParser) oracleTypeDeclaration(s *ast.ProcedureStatement) bool {
	r.advance() // TYPE
	if r.name() == "" || !r.acceptWords("IS") {
		return false
	}
	switch {
	case r.acceptWords("RECORD"):
		if !r.matchType(models.TokenTypeLParen) {
			return false
		}
		for {
			if r.name() == "" || !r.oracleType() {
				return false
			}
			r.acceptWords("NOT", "NULL")
			if !r.oracleDefault(s) {
				return false
			}
			if !r.matchType(models.TokenTypeComma) {
				return r.matchType(models.TokenTypeRParen)
			}
		}
	case r.acceptWords("TABLE", "OF"):
		if !r.oracleType() {
			return false
		}
		r.acceptWords("NOT", "NULL")
		return !r.acceptWords("INDEX", "BY") || r.oracleType()
	case r.acceptWords("VARRAY") || r.acceptWords("VARYING", "ARRAY"):
		if !r.matchType(models.TokenTypeLParen) || !r.operand(s) || !r.matchType(models.TokenTypeRParen) ||
			!r.acceptWords("OF") || !r.oracleType() {
			return false
		}
		r.acceptWords("NOT", "NULL")
		return true
	case r.acceptWords("REF", "CURSOR"):
		return !r.acceptWords("RETURN") || r.oracleType()
	}
	return false
}

func (r *routineParser) oracleExecutable(s *ast.ProcedureStatement) bool {
	pos := r.currentLocation()
	if !r.acceptWords("BEGIN") ||
		!r.statementList(s, ast.ProcedurePart{Word: "BEGIN", Pos: pos}, r.oracleStatement, "EXCEPTION", "END") {
		return false
	}
	if r.acceptWords("EXCEPTION") {
		for {
			part := ast.ProcedurePart{Word: "WHEN", Pos: r.currentLocation()}
			if !r.acceptWords("WHEN") {
				return false
			}
			if !r.acceptWords("OTHERS") {
				var ok bool
				if part.Condition, ok = r.decodeExpression(); !ok {
					return false
				}
			}
			if !r.oracleBranch(s, part, "WHEN", "END") {
				return false
			}
			if r.wordAt(0) != "WHEN" {
				break
			}
		}
	}
	return r.acceptWords("END")
}

func (r *routineParser) oracleBranch(s *ast.ProcedureStatement, part ast.ProcedurePart, stops ...string) bool {
	if !r.acceptWords("THEN") {
		// Own the condition even when the structural decode fails.
		s.Parts = append(s.Parts, part)
		return false
	}
	return r.statementList(s, part, r.oracleStatement, stops...)
}

func (r *routineParser) oracleEndName(name string) bool {
	if r.isType(models.TokenTypeSemicolon) || r.atEnd() {
		return true
	}
	return name != "" && strings.EqualFold(r.name(), name)
}

func (r *routineParser) oracleEndLabel(s *ast.ProcedureStatement, start int) bool {
	if r.isType(models.TokenTypeSemicolon) || r.atEnd() {
		return true
	}
	name := r.name()
	end := r.plsqlLabelsEnd(start)
	for i := start; i < end; i += 3 {
		if strings.EqualFold(r.tokens[i+1].Token.Value, name) {
			s.Label = r.tokens[i+1].Token.Value
			return true
		}
	}
	return false
}

// Use the boundary scanner only to find the end of a subtree past the
// recursion limit. The caller retains that subtree as one verbatim leaf.
func (r *routineParser) oracleDeepLeaf(start int, _ string) ast.Statement {
	scan := r.newBlockScan()
	scan.topCompound, scan.oracle, scan.baseOracle = true, true, true
	if w := r.wordAt(0); w == "PROCEDURE" || w == "FUNCTION" {
		scan.routineHdr = true
	}
	for i := r.currentPos; i < r.viewEndIndex(); i++ {
		if scan.depth == 0 && r.tokens[i].Token.Type == models.TokenTypeSemicolon {
			return r.verbatimLeaf(start, i) // a forward declaration
		}
		i = scan.token(r.Parser, i)
		if scan.closed {
			end := i + 1
			if r.isNamePartAt(end) {
				end++ // an optional END name or label
			}
			return r.verbatimLeaf(start, end)
		}
	}
	return nil
}

func (r *routineParser) oracleStatement() ast.Statement {
	start := r.currentPos
	if r.atEnd() || r.isType(models.TokenTypeSemicolon) {
		return nil
	}
	var label string
	if r.isType(models.TokenTypeShiftLeft) {
		end := r.plsqlLabelsEnd(start)
		if end == start {
			return nil
		}
		label = r.tokens[end-2].Token.Value
		r.seek(end)
	}
	kind := r.wordAt(0)
	switch kind {
	case "BEGIN", "DECLARE":
		return r.oracleBlock(start, kind, label, label, kind == "DECLARE")
	case "IF", "CASE", "LOOP", "WHILE", "FOR":
		return r.compound(start, kind, label, func(s *ast.ProcedureStatement) bool {
			return r.oracleControl(s) && r.oracleEndLabel(s, start)
		}, r.oracleDeepLeaf)
	case "END", "ELSE", "ELSIF", "WHEN", "EXCEPTION":
		return nil
	}
	end := r.simpleEnd()
	if r.currentPos == end {
		return nil
	}
	var stmt ast.Statement
	switch kind {
	case "RETURN", "RAISE", "NULL", "OPEN", "FETCH", "CLOSE", "EXIT", "CONTINUE", "CALL", "FORALL", "GOTO":
		stmt = r.simple(kind, end, r.oracleOperands)
	case "EXECUTE":
		if r.wordAt(1) == "IMMEDIATE" {
			stmt = r.simple("EXECUTE IMMEDIATE", end, r.oracleOperands)
		}
	}
	if stmt == nil {
		stmt = r.oracleSQLOrCall(end)
	}
	if label == "" {
		return stmt
	}
	if s, ok := stmt.(*ast.ProcedureStatement); ok {
		s.Label = label
		r.finish(s, start)
		return s
	}
	if _, ok := stmt.(*ast.UtilityStatement); ok {
		return r.verbatimLeaf(start, end)
	}
	// SQL statements have no label field. Keep the labelled statement as a
	// procedural node with the ordinary SQL as its child.
	s := &ast.ProcedureStatement{Kind: "LABEL", Label: label, Query: stmt}
	r.finish(s, start)
	return s
}

func (r *routineParser) oracleSQLOrCall(end int) ast.Statement {
	start := r.currentPos
	nameEnd := r.nameEnd(start)
	after := nameEnd
	if groupEnd := r.groupEnd(nameEnd); groupEnd > 0 {
		after = groupEnd
		if r.IsOracle() && r.oracleIndexedAssignmentEnd(after) {
			return r.simple("ASSIGN", end, func(s *ast.ProcedureStatement) bool {
				return r.oracleIndexedAssignment(s, nameEnd)
			})
		}
	}
	fieldWidth := r.oracleTriggerFieldWidth()
	if (nameEnd > start && r.tokens[after].Token.Type == models.TokenTypeAssignment) ||
		(fieldWidth != 0 && r.tokenAt(fieldWidth).Token.Type == models.TokenTypeAssignment) {
		return r.simple("ASSIGN", end, func(s *ast.ProcedureStatement) bool {
			target, err := r.parsePrimaryExpression()
			if err != nil {
				return false
			}
			s.Exprs = append(s.Exprs, target)
			return r.matchType(models.TokenTypeAssignment) && r.operand(s)
		})
	}
	// For a bare keyword, prefer the ordinary SQL parser (e.g. COMMIT or
	// ROLLBACK) before looking for a procedure call.
	if after == end && nameEnd > start {
		if !r.isIdentifier() {
			if stmt, ok := r.statementTo(end); ok {
				return stmt
			}
		}
		return r.simple("CALL", end, r.oracleCall)
	}
	return r.sql(end)
}

// oracleIndexedAssignmentEnd distinguishes an indexed target from a
// procedure call before handing it to the assignment reader.
func (r *routineParser) oracleIndexedAssignmentEnd(i int) bool {
	for i < r.viewEndIndex() {
		switch r.tokens[i].Token.Type {
		case models.TokenTypeAssignment:
			return true
		case models.TokenTypeLParen:
			i = r.groupEnd(i)
			if i < 0 {
				return false
			}
		case models.TokenTypePeriod:
			if !r.isNamePartAt(i + 1) {
				return false
			}
			i += 2
		default:
			return false
		}
	}
	return false
}

func (r *routineParser) oracleIndexedBase(end int) (ast.Expression, bool) {
	view := r.enterTokenView(end)
	target, err := r.parsePrimaryExpression()
	_, named := target.(*ast.Identifier)
	ok := err == nil && named && r.currentPos == end
	r.leaveTokenView(&view)
	return target, ok
}

func (r *routineParser) oracleIndexedAssignment(s *ast.ProcedureStatement, nameEnd int) bool {
	target, ok := r.oracleIndexedBase(nameEnd)
	if !ok {
		return false
	}
	// Keep the target reachable as it grows so failure can release any
	// expressions already attached to it.
	s.Exprs = append(s.Exprs, target)
	for {
		switch r.currentToken.Token.Type {
		case models.TokenTypeLParen:
			index, ok := r.oracleCollectionIndex()
			if !ok {
				return false
			}
			target = &ast.ArraySubscriptExpression{Array: target, Indices: []ast.Expression{index}}
		case models.TokenTypePeriod:
			pos := r.currentLocation()
			r.advance()
			if !r.isIdentifier() && !r.isFieldLabelWord() {
				return false
			}
			field := &ast.FieldAccessExpression{Expr: target, Field: r.currentToken.Token.Value, Bare: true, Pos: pos}
			r.setMemberQuote(field)
			r.advance()
			target = field
		case models.TokenTypeAssignment:
			r.advance()
			return r.operand(s)
		default:
			return false
		}
		s.Exprs[0] = target
	}
}

func (r *routineParser) oracleControl(s *ast.ProcedureStatement) bool {
	part := ast.ProcedurePart{Word: s.Kind, Pos: r.currentLocation()}
	r.advance()
	switch s.Kind {
	case "IF", "CASE":
		return r.oracleConditional(s, part)
	case "WHILE":
		var ok bool
		if part.Condition, ok = r.decodeExpression(); !ok {
			return false
		}
		if !r.acceptWords("LOOP") {
			s.Parts = append(s.Parts, part)
			return false
		}
	case "FOR":
		if !r.oracleIteration(s) || !r.acceptWords("LOOP") {
			return false
		}
	}
	return r.statementList(s, part, r.oracleStatement, "END") &&
		r.acceptWords("END", "LOOP")
}

func (r *routineParser) oracleConditional(s *ast.ProcedureStatement, part ast.ProcedurePart) bool {
	isCase := s.Kind == "CASE"
	if isCase && r.wordAt(0) != "WHEN" && !r.operand(s) {
		return false
	}
	for {
		if isCase {
			part = ast.ProcedurePart{Word: "WHEN", Pos: r.currentLocation()}
			if !r.acceptWords("WHEN") {
				return false
			}
		}
		var ok bool
		if part.Condition, ok = r.decodeExpression(); !ok {
			return false
		}
		if !r.oracleBranch(s, part, "ELSIF", "WHEN", "ELSE", "END") {
			return false
		}
		part = ast.ProcedurePart{Word: r.wordAt(0), Pos: r.currentLocation()}
		if !(isCase && part.Word == "WHEN" || !isCase && r.acceptWords("ELSIF")) {
			break
		}
	}
	if r.acceptWords("ELSE") && !r.statementList(s, part, r.oracleStatement, "END") {
		return false
	}
	return r.acceptWords("END", s.Kind)
}

func (r *routineParser) oracleIteration(s *ast.ProcedureStatement) bool {
	name := r.name()
	if name == "" || !r.acceptWords("IN") {
		return false
	}
	s.Names = append(s.Names, name)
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
	end := r.topLevelWord(r.currentPos, "LOOP")
	return end >= 0 && r.oracleBounds(s, end, false)
}

func (r *routineParser) oracleBounds(s *ast.ProcedureStatement, end int, requireRange bool) bool {
	for i := r.currentPos; i < end; i++ {
		switch r.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			if groupEnd := r.groupEnd(i); groupEnd > 0 {
				i = groupEnd - 1
			}
		case models.TokenTypePeriod:
			next := r.tokens[i+1].Token
			if next.Type != models.TokenTypePeriod && !(next.Type == models.TokenTypeNumber && strings.HasPrefix(next.Value, ".")) {
				continue
			}
			if !r.oracleOperandTo(s, i) {
				return false
			}
			r.advance() // first dot
			view := r.enterTokenView(end)
			ok := r.rangeUpperOperand(s) && r.currentPos == end
			r.leaveTokenView(&view)
			return ok
		}
	}
	return !requireRange && r.oracleOperandTo(s, end)
}

func (r *routineParser) oracleOperandTo(s *ast.ProcedureStatement, end int) bool {
	view := r.enterTokenView(end)
	ok := r.operand(s) && r.currentPos == end
	r.leaveTokenView(&view)
	return ok
}

func (r *routineParser) oracleForall(s *ast.ProcedureStatement) bool {
	name := r.name()
	if name == "" || !r.acceptWords("IN") {
		return false
	}
	s.Names = append(s.Names, name)
	switch {
	case r.acceptWords("INDICES", "OF"):
		if !r.operand(s) {
			return false
		}
	case r.acceptWords("VALUES", "OF"):
		if !r.operand(s) {
			return false
		}
	default:
		for i := r.currentPos; i < r.viewEndIndex(); i++ {
			switch r.utilityWord(i) {
			case "EXECUTE":
				if !r.IsOracle() || r.utilityWord(i+1) != "IMMEDIATE" {
					continue
				}
				fallthrough
			case "INSERT", "UPDATE", "DELETE", "MERGE", "SAVE":
				if !r.oracleBounds(s, i, true) {
					return false
				}
			default:
				if end := r.groupEnd(i); end > 0 {
					i = end - 1
				}
				continue
			}
			break
		}
	}
	r.acceptWords("SAVE", "EXCEPTIONS")
	switch r.wordAt(0) {
	case "INSERT", "UPDATE", "DELETE", "MERGE":
		s.Query = r.sql(r.viewEndIndex())
		return true
	case "EXECUTE":
		if r.IsOracle() && r.wordAt(1) == "IMMEDIATE" {
			s.Query = r.simple("EXECUTE IMMEDIATE", r.viewEndIndex(), func(dynamic *ast.ProcedureStatement) bool {
				return r.oracleForallImmediate(dynamic, name)
			})
			return true
		}
	}
	return false
}

func (r *routineParser) oracleOperands(s *ast.ProcedureStatement) bool {
	r.advance()
	switch s.Kind {
	case "NULL":
		return true
	case "RETURN":
		return r.atEnd() || r.operand(s)
	case "RAISE":
		return r.atEnd() || r.oracleObject()
	case "EXIT", "CONTINUE":
		if !r.atEnd() && r.wordAt(0) != "WHEN" && r.name() == "" {
			return false
		}
		return !r.acceptWords("WHEN") || r.operand(s)
	case "GOTO":
		return r.name() != ""
	case "CALL":
		return r.oracleCall(s) && (!r.acceptWords("INTO") || r.operand(s))
	case "CLOSE":
		return r.oracleObject()
	case "OPEN":
		if !r.oracleCall(s) {
			return false
		}
		if !r.acceptWords("FOR") {
			return true
		}
		if r.wordAt(0) == "SELECT" || r.wordAt(0) == "WITH" {
			return r.oracleQuery(s)
		}
		return r.operand(s) && (!r.acceptWords("USING") || r.oracleUsing(s))
	case "FETCH":
		if !r.oracleObject() || !r.oracleInto(s) {
			return false
		}
		return !r.acceptWords("LIMIT") || r.operand(s)
	case "FORALL":
		return r.oracleForall(s)
	case "EXECUTE IMMEDIATE":
		return r.oracleImmediate(s)
	}
	return false
}

func (r *routineParser) oracleObject() bool {
	end := r.nameEnd(r.currentPos)
	if end == r.currentPos {
		return false
	}
	r.seek(end)
	return true
}

func (r *routineParser) oracleCall(s *ast.ProcedureStatement) bool {
	if !r.oracleObject() {
		return false
	}
	if !r.isType(models.TokenTypeLParen) {
		return true
	}
	// The callee is in Text. Use the regular argument parser, including
	// named notation, without treating a procedure name as a SQL function.
	call, err := r.parseFunctionCall("")
	if err != nil {
		return false
	}
	s.Exprs = append(s.Exprs, call.Arguments...)
	return true
}

func (r *routineParser) oracleQuery(s *ast.ProcedureStatement) bool {
	if r.wordAt(0) != "SELECT" && r.wordAt(0) != "WITH" {
		return false
	}
	s.Query = r.sql(r.viewEndIndex())
	return true
}

func (r *routineParser) oracleInto(s *ast.ProcedureStatement) bool {
	r.acceptWords("BULK", "COLLECT")
	if !r.acceptWords("INTO") {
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
}

func (r *routineParser) oracleUsing(s *ast.ProcedureStatement) bool {
	for {
		r.acceptWords("IN")
		r.acceptWords("OUT")
		if !r.operand(s) {
			return false
		}
		if !r.matchType(models.TokenTypeComma) {
			return true
		}
	}
}

func (r *routineParser) oracleImmediate(s *ast.ProcedureStatement) bool {
	if !r.acceptWords("IMMEDIATE") || !r.operand(s) {
		return false
	}
	if w := r.wordAt(0); (w == "INTO" || w == "BULK") && !r.oracleInto(s) {
		return false
	}
	if r.acceptWords("USING") && !r.oracleUsing(s) {
		return false
	}
	return (!r.acceptWords("RETURNING") && !r.acceptWords("RETURN")) || r.oracleInto(s)
}

func (p *Parser) oracleCollectionIndex() (ast.Expression, bool) {
	if !p.matchType(models.TokenTypeLParen) {
		return nil, false
	}
	index, ok := p.decodeExpression()
	return index, ok && !isStarArg(index) && p.matchType(models.TokenTypeRParen)
}

func (p *Parser) plsqlCollectionExists(base ast.Expression, pos models.Location) (ast.Expression, error) {
	name := p.currentToken.Token.Value
	p.advance() // EXISTS
	index, ok := p.oracleCollectionIndex()
	if !ok {
		return nil, p.expectedError("one index argument for EXISTS")
	}
	return &ast.FieldAccessExpression{
		Expr: base, Field: name, IsCall: true, Args: []ast.Expression{index}, Bare: true, Pos: pos,
	}, nil
}

// PL/SQL RETURNING takes expressions without select-list aliases. In
// particular, a misspelled BULK COLLECT clause must not become an alias.
func (p *Parser) plsqlReturningItems() ([]ast.Expression, error) {
	var items []ast.Expression
	for {
		item, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if isStarArg(item) {
			return nil, p.expectedError("RETURNING expression")
		}
		items = append(items, item)
		if !p.matchType(models.TokenTypeComma) {
			return items, nil
		}
	}
}

// oracleBulkCollect reports whether BULK COLLECT INTO starts here in a PL/SQL
// body. It is small enough to inline into the SELECT parser.
func (p *Parser) oracleBulkCollect() bool {
	return p.scope == scopePLSQL && p.bulkCollectWords()
}

func (p *Parser) bulkCollectWords() bool {
	return p.wordAt(0) == "BULK" && p.wordAt(1) == "COLLECT" && p.wordAt(2) == "INTO"
}

// oracleTriggerFieldWidth recognizes :NEW.x and :OLD.x in either
// lexer's representation. Oracle lexes :NEW as one placeholder, while
// MariaDB lexes the colon separately.
func (p *Parser) oracleTriggerFieldWidth() int {
	if p.scope != scopePLSQL {
		return 0
	}
	return p.triggerFieldWidth()
}

func (p *Parser) triggerFieldWidth() int {
	switch {
	case p.isType(models.TokenTypePlaceholder):
		name := p.currentToken.Token.Value
		if p.peekTypeAt(1) == models.TokenTypePeriod && p.isNamePartAt(p.currentPos+2) &&
			(strings.EqualFold(name, ":NEW") || strings.EqualFold(name, ":OLD")) {
			return 3
		}
	case p.isType(models.TokenTypeColon):
		name := p.wordAt(1)
		if (name == "NEW" || name == "OLD") && p.peekTypeAt(2) == models.TokenTypePeriod &&
			p.isNamePartAt(p.currentPos+3) {
			return 4
		}
	}
	return 0
}

func (p *Parser) oracleTriggerField(width int) ast.Expression {
	start, pos := p.currentPos, p.currentLocation()
	end := start + width
	p.seek(end)
	if width == 4 {
		return ast.NewPlaceholder(":"+p.renderTokenRange(start+1, end), pos)
	}
	return ast.NewPlaceholder(p.renderTokenRange(start, end), pos)
}
