// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/tokenizer"
)

func postgresqlBodyKind(kind string) bool {
	return kind == "CREATE FUNCTION" || kind == "CREATE PROCEDURE" || kind == "DO"
}

type pgRoutineParser struct {
	*routineParser
	depthLimited bool
}

func (r *routineParser) postgresqlRoutine(b *ast.RoutineBody) bool {
	pg := pgRoutineParser{routineParser: r}
	return pg.pgRoutine(b)
}

func (r *pgRoutineParser) pgRoutine(b *ast.RoutineBody) bool {
	var body models.TokenWithSpan
	if r.acceptWords("DO") {
		if r.acceptWords("LANGUAGE") {
			b.Language = r.pgLanguage()
			if b.Language == "" {
				return false
			}
		}
		if !r.pgBodyLiteral() {
			return false
		}
		body = *r.currentToken
		r.advance()
		if b.Language == "" {
			b.Language = "plpgsql"
			if r.acceptWords("LANGUAGE") {
				b.Language = r.pgLanguage()
			}
		}
		return r.atEnd() && r.pgQuotedBody(b, body)
	}

	object := r.createObjectAt(r.currentPos)
	if object < 0 {
		return false
	}
	kind := r.utilityWord(object)
	r.seek(object + 1)
	name, ok := r.decodeObjectName()
	if !ok {
		return false
	}
	details := b.EnsureDetails()
	details.Name = r.tokens[r.currentPos-1].Token.Value
	details.NameQuoted = name.Quote.Part(0)
	if !r.pgParameters(&b.Names, &details.NameFlags, true) {
		return false
	}
	if kind == "FUNCTION" && r.wordAt(1) != "NULL" && r.acceptWords("RETURNS") {
		switch {
		case r.acceptWords("TABLE"):
			inputs := len(b.Names)
			if !r.pgParameters(&b.Names, &details.NameFlags, false) {
				return false
			}
			details.TableOutputs = len(b.Names) - inputs
		default:
			set := r.acceptWords("SETOF")
			typ, rowType, ok := r.pgTypeDetails(true)
			if !ok {
				return false
			}
			if !set && !rowType {
				switch {
				case pgBuiltinType(typ, "trigger"):
					details.TriggerType = "trigger"
				case pgBuiltinType(typ, "event_trigger"):
					details.TriggerType = "event_trigger"
				}
			}
		}
	}
	for !r.atEnd() {
		switch {
		case r.acceptWords("LANGUAGE"):
			if b.Language != "" {
				return false
			}
			b.Language = r.pgLanguage()
			if b.Language == "" {
				return false
			}
		case r.acceptWords("AS"):
			if body.Token.Type != models.TokenTypeEOF || !r.pgBodyLiteral() {
				return false
			}
			body = *r.currentToken
			r.advance()
		case r.acceptWords("IMMUTABLE"), r.acceptWords("STABLE"), r.acceptWords("VOLATILE"),
			r.acceptWords("STRICT"), r.acceptWords("RETURNS", "NULL", "ON", "NULL", "INPUT"),
			r.acceptWords("CALLED", "ON", "NULL", "INPUT"), r.acceptWords("SECURITY", "INVOKER"),
			r.acceptWords("SECURITY", "DEFINER"), r.acceptWords("EXTERNAL", "SECURITY", "INVOKER"),
			r.acceptWords("EXTERNAL", "SECURITY", "DEFINER"), r.acceptWords("LEAKPROOF"),
			r.acceptWords("NOT", "LEAKPROOF"), r.acceptWords("PARALLEL", "UNSAFE"),
			r.acceptWords("PARALLEL", "RESTRICTED"), r.acceptWords("PARALLEL", "SAFE"),
			r.acceptWords("NONATOMIC"), r.acceptWords("WINDOW"):
		case r.acceptWords("COST"), r.acceptWords("ROWS"):
			if !r.matchType(models.TokenTypeNumber) {
				return false
			}
		case r.acceptWords("SUPPORT"):
			if _, ok := r.decodeObjectName(); !ok {
				return false
			}
		case r.acceptWords("TRANSFORM"):
			for {
				if !r.acceptWords("FOR", "TYPE") || !r.pgType(true) {
					return false
				}
				if !r.matchType(models.TokenTypeComma) {
					break
				}
			}
		case r.acceptWords("SET"):
			if !r.pgRoutineSetting() {
				return false
			}
		default:
			if body.Token.Type != models.TokenTypeEOF || b.Language != "" && b.Language != "sql" {
				return false
			}
			b.Language = "sql"
			return r.pgInlineBody(b)
		}
	}
	return body.Token.Type != models.TokenTypeEOF && r.pgQuotedBody(b, body)
}

func (r *pgRoutineParser) pgBodyLiteral() bool {
	return r.isStringAt(r.currentPos) || r.isType(models.TokenTypeEscapedStringLiteral) || r.isType(models.TokenTypeUnicodeStringLiteral)
}

func (r *pgRoutineParser) pgLanguage() string {
	if r.isType(models.TokenTypeSingleQuotedString) {
		value := r.currentToken.Token.Value
		r.advance()
		return strings.ToLower(value)
	}
	return strings.ToLower(r.name())
}

func (r *pgRoutineParser) pgRoutineSetting() bool {
	if _, ok := r.decodeObjectName(); !ok {
		return false
	}
	if r.acceptWords("FROM", "CURRENT") {
		return true
	}
	if !r.acceptWords("TO") && !r.matchType(models.TokenTypeEq) {
		return false
	}
	for {
		switch {
		case r.isStringAt(r.currentPos), r.isType(models.TokenTypeNumber):
			r.advance()
		case r.matchType(models.TokenTypePlus), r.matchType(models.TokenTypeMinus):
			if !r.matchType(models.TokenTypeNumber) {
				return false
			}
		default:
			if _, ok := r.decodeObjectName(); !ok {
				return false
			}
		}
		if !r.matchType(models.TokenTypeComma) {
			return true
		}
	}
}

// The first type parse distinguishes an unnamed multiword type from a
// parameter name followed by its type. Both attempts stay inside the header.
func (r *pgRoutineParser) pgParameters(names *[]string, flags *ast.RoutineNameFlags, optionalNames bool) bool {
	if !r.matchType(models.TokenTypeLParen) {
		return false
	}
	if r.matchType(models.TokenTypeRParen) {
		return true
	}
	for {
		if optionalNames {
			switch r.wordAt(0) {
			case "IN":
				r.advance()
				r.acceptWords("OUT")
			case "OUT", "INOUT", "VARIADIC":
				r.advance()
			}
		}
		start := r.currentPos
		if !optionalNames || !r.pgType(true) || !r.pgParameterEnd() {
			r.seek(start)
			mark := r.pgNameFlag()
			name := r.name()
			if name == "" {
				return false
			}
			typ, row, ok := r.pgTypeDetails(true)
			if !ok {
				return false
			}
			if row || pgBuiltinType(typ, "record") {
				mark |= ast.RoutineNameRecord
			}
			flags.Mark(len(*names), mark)
			*names = append(*names, name)
		}
		if optionalNames && (r.acceptWords("DEFAULT") || r.matchType(models.TokenTypeEq)) {
			expr, ok := r.decodeExpression()
			if !ok {
				return false
			}
			// Defaults belong to the header, outside the executable body.
			r.releaseStatements([]ast.Statement{&ast.ProcedureStatement{Exprs: []ast.Expression{expr}}})
		}
		if !r.matchType(models.TokenTypeComma) {
			return r.matchType(models.TokenTypeRParen)
		}
	}
}

func (r *pgRoutineParser) pgParameterEnd() bool {
	return r.isType(models.TokenTypeComma) || r.isType(models.TokenTypeRParen) ||
		r.isType(models.TokenTypeEq) || r.wordAt(0) == "DEFAULT"
}

func (r *pgRoutineParser) pgType(rowType bool) bool {
	_, _, ok := r.pgTypeDetails(rowType)
	return ok
}

func (r *pgRoutineParser) pgTypeDetails(rowType bool) (typ string, row, ok bool) {
	typ, err := r.parseDataType()
	if err != nil {
		return "", false, false
	}
	if !r.matchType(models.TokenTypeMod) || r.acceptWords("TYPE") {
		return typ, false, true
	}
	row = rowType && r.acceptWords("ROWTYPE")
	return typ, row, row
}

func pgBuiltinType(typ, want string) bool {
	if schema, name, ok := strings.Cut(typ, "."); ok {
		if !pgTypeNameIs(schema, "pg_catalog") {
			return false
		}
		typ = name
	}
	return pgTypeNameIs(typ, want)
}

func pgTypeNameIs(name, want string) bool {
	if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
		return name[1:len(name)-1] == want
	}
	return strings.EqualFold(name, want)
}

func (r *pgRoutineParser) pgNameFlag() ast.RoutineNameFlag {
	if r.currentIdentQuote() != 0 {
		return ast.RoutineNameQuoted
	}
	return 0
}

func (r *pgRoutineParser) pgInlineBody(b *ast.RoutineBody) bool {
	if r.wordAt(0) == "RETURN" {
		b.Statements = []ast.Statement{r.pgSimple("RETURN", r.viewEndIndex(), r.pgSimpleOperands)}
		return true
	}
	if r.wordAt(0) != "BEGIN" || r.wordAt(1) != "ATOMIC" {
		return false
	}
	stmt := r.compound(r.currentPos, "BEGIN ATOMIC", "", func(s *ast.ProcedureStatement) bool {
		pos := r.currentLocation()
		r.acceptWords("BEGIN", "ATOMIC")
		return r.statementList(s, ast.ProcedurePart{Word: s.Kind, Pos: pos}, r.pgSQLStatement, "END") && r.acceptWords("END")
	}, r.pgDepthLeaf)
	if stmt == nil {
		return false
	}
	b.Statements = []ast.Statement{stmt}
	return true
}

func (r *pgRoutineParser) pgSQLStatement() ast.Statement {
	end := r.simpleEnd()
	if r.currentPos == end {
		return nil
	}
	if r.wordAt(0) == "RETURN" {
		return r.pgSimple("RETURN", end, r.pgSimpleOperands)
	}
	return r.sql(end)
}

func (r *pgRoutineParser) pgQuotedBody(b *ast.RoutineBody, body models.TokenWithSpan) bool {
	if b.Language != "plpgsql" && b.Language != "sql" {
		return false
	}
	// The tokenizer already removes the delimiters and decodes doubled quotes.
	tk := tokenizer.GetTokenizer()
	defer tokenizer.PutTokenizer(tk)
	tk.SetDialect(keywords.SQLDialect(r.Dialect()))
	var tokens []models.TokenWithSpan
	var err error
	if r.ctx == nil {
		tokens, err = tk.TokenizeString(body.Token.Value)
	} else {
		tokens, err = tk.TokenizeStringContext(r.ctx, body.Token.Value)
	}
	if err != nil {
		return false
	}
	routineLiteralPositions(tokens, body, r.IsRedshift())

	p := GetParser()
	defer PutParser(p)
	p.ApplyOptions(WithDialect(r.Dialect()))
	p.tokens = p.preprocess(tokens)
	p.depth, p.ctx = r.depth, r.ctx
	p.seek(0)
	inner := pgRoutineParser{routineParser: &routineParser{Parser: p}}
	defer func() { r.pooledDraws += p.pooledDraws }()
	if b.Language == "sql" {
		for !inner.atEnd() {
			if inner.matchType(models.TokenTypeSemicolon) {
				continue
			}
			b.Statements = append(b.Statements, inner.sql(inner.simpleEnd()))
		}
		return true
	}
	stmt := inner.pgPLStatement(true)
	if stmt == nil {
		return false
	}
	b.Statements = []ast.Statement{stmt}
	inner.matchType(models.TokenTypeSemicolon)
	return inner.atEnd()
}

// routineLiteralPositions maps tokens in a quoted SQL body back to source.
// The outer span and the last line of the literal give the width of omitted
// dollar tags. In plain quoted strings each decoded quote occupied two
// source columns. The Redshift lexer can also consume backslash escapes.
func routineLiteralPositions(tokens []models.TokenWithSpan, body models.TokenWithSpan, redshift bool) {
	value := body.Token.Value
	lastLine := value[strings.LastIndexByte(value, '\n')+1:]
	width := body.End.Column - len(lastLine)
	singleLine := body.Start.Line == body.End.Line
	dollar := body.Token.Type == models.TokenTypeDollarQuotedString
	pos := body.Start
	mapped := true
	switch body.Token.Type {
	case models.TokenTypeEscapedStringLiteral:
		pos.Column += 2
		mapped = false
	case models.TokenTypeUnicodeStringLiteral:
		pos.Column += 3
		mapped = false
	case models.TokenTypeDollarQuotedString:
		width--
		if singleLine {
			width = (body.End.Column - body.Start.Column - len(value)) / 2
		}
		pos.Column += width
		mapped = width >= 2
	default:
		pos.Column++
		if redshift {
			mapped = singleLine && body.End.Column-body.Start.Column == len(value)+strings.Count(value, "'")+2
		}
	}
	if body.Start.IsZero() {
		mapped, pos = false, body.Start
	}
	remaining := value
	line, col, extra := 1, 1, 0
	remap := func(loc models.Location) models.Location {
		if !mapped {
			return pos
		}
		if !dollar {
			for line < loc.Line {
				_, remaining, _ = strings.Cut(remaining, "\n")
				line, col, extra = line+1, 1, 0
			}
			if n := loc.Column - col; n > 0 && n <= len(remaining) {
				extra += strings.Count(remaining[:n], "'")
				remaining, col = remaining[n:], loc.Column
			}
			loc.Column += extra
		}
		if loc.Line == 1 {
			loc.Column += pos.Column - 1
		}
		loc.Line += pos.Line - 1
		return loc
	}
	for i := range tokens {
		tokens[i].Start = remap(tokens[i].Start)
		tokens[i].End = remap(tokens[i].End)
	}
}

func (r *pgRoutineParser) pgPLStatement(top bool) ast.Statement {
	start := r.currentPos
	label := ""
	labelQuoted := false
	if r.matchType(models.TokenTypeShiftLeft) {
		labelQuoted = r.currentIdentQuote() != 0
		label = r.name()
		if label == "" || !r.matchType(models.TokenTypeShiftRight) {
			return nil
		}
	}
	kind := r.wordAt(0)
	switch kind {
	case "DECLARE", "BEGIN", "IF", "CASE", "LOOP", "WHILE", "FOR", "FOREACH":
		if top && kind != "DECLARE" && kind != "BEGIN" || label != "" && (kind == "IF" || kind == "CASE") {
			return nil
		}
		if kind == "DECLARE" {
			kind = "BEGIN"
		}
		opener := r.currentPos
		stmt := r.compound(start, kind, label, r.pgCompound, r.pgDepthLeaf)
		if s, ok := stmt.(*ast.ProcedureStatement); ok && labelQuoted {
			s.EnsureDetails().NameQuoted = true
		}
		limited := r.depthLimited
		r.depthLimited = false
		if stmt == nil && limited {
			r.seek(opener)
			return r.pgDepthLeaf(start, label)
		}
		return stmt
	case "END", "ELSIF", "ELSEIF", "ELSE", "WHEN", "EXCEPTION":
		return nil
	}
	if top || label != "" || r.atEnd() || r.isType(models.TokenTypeSemicolon) {
		return nil
	}
	end := r.simpleEnd()
	switch kind {
	case "EXIT", "CONTINUE", "RETURN", "PERFORM", "EXECUTE", "RAISE", "ASSERT", "GET", "OPEN", "FETCH", "MOVE", "CLOSE", "NULL":
		return r.pgSimple(kind, end, r.pgSimpleOperands)
	case "SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE":
		if into := r.pgInto(start, end); into >= 0 {
			return r.pgSimple(kind+" INTO", end, func(s *ast.ProcedureStatement) bool {
				return r.pgSQLInto(s, start, into, end)
			})
		}
	}
	if op := r.pgAssignmentAt(start, end); op >= 0 {
		return r.pgSimple("ASSIGN", end, func(s *ast.ProcedureStatement) bool {
			return r.pgOperandTo(s, op) && r.pgAssignmentOp() && r.operand(s)
		})
	}
	return r.sql(end)
}

func (r *pgRoutineParser) pgNextStatement() ast.Statement { return r.pgPLStatement(false) }

func (r *pgRoutineParser) pgCompound(s *ast.ProcedureStatement) bool {
	if s.Kind == "BEGIN" {
		return r.pgBlock(s)
	}
	part := ast.ProcedurePart{Word: s.Kind, Pos: r.currentLocation()}
	r.advance()
	switch s.Kind {
	case "IF", "CASE":
		return r.pgBranches(s, part)
	case "WHILE":
		var ok bool
		if part.Condition, ok = r.decodeExpression(); !ok {
			return false
		}
	case "FOR", "FOREACH":
		if !r.pgLoopHeader(s) {
			return false
		}
	}
	if s.Kind != "LOOP" && !r.acceptWords("LOOP") {
		return false
	}
	return r.statementList(s, part, r.pgNextStatement, "END") && r.acceptWords("END", "LOOP") && r.pgEndLabel(s.Label)
}

func (r *pgRoutineParser) pgBlock(s *ast.ProcedureStatement) bool {
	if r.wordAt(0) == "DECLARE" {
		pos := r.currentLocation()
		r.advance()
		declaration := func() ast.Statement {
			end := r.simpleEnd()
			if r.currentPos == end {
				return nil
			}
			return r.pgSimple("DECLARE", end, func(d *ast.ProcedureStatement) bool {
				return r.pgDeclare(s, d)
			})
		}
		if !r.statementList(s, ast.ProcedurePart{Word: "DECLARE", Pos: pos}, declaration, "BEGIN") {
			return false
		}
	}
	pos := r.currentLocation()
	if !r.acceptWords("BEGIN") || !r.statementList(s, ast.ProcedurePart{Word: "BEGIN", Pos: pos}, r.pgNextStatement, "END", "EXCEPTION") {
		return false
	}
	if r.acceptWords("EXCEPTION") {
		if r.wordAt(0) != "WHEN" {
			return false
		}
		for r.wordAt(0) == "WHEN" {
			part := ast.ProcedurePart{Word: "EXCEPTION WHEN", Pos: r.currentLocation()}
			r.advance()
			if part.Condition = r.pgExceptionCondition(); part.Condition == nil {
				return false
			}
			// Hand off ownership of the condition even if THEN is missing.
			if !r.acceptWords("THEN") {
				s.Parts = append(s.Parts, part)
				return false
			}
			if !r.statementList(s, part, r.pgNextStatement, "WHEN", "END") {
				return false
			}
		}
	}
	return r.acceptWords("END") && r.pgEndLabel(s.Label)
}

func (r *pgRoutineParser) pgEndLabel(label string) bool {
	if r.atEnd() || r.isType(models.TokenTypeSemicolon) {
		return true
	}
	return label != "" && strings.EqualFold(label, r.name())
}

func (r *pgRoutineParser) pgExceptionCondition() ast.Expression {
	var conditions []ast.Expression
	for {
		condition := &ast.KeywordArgument{Pos: r.currentLocation()}
		if r.acceptWords("SQLSTATE") {
			if !r.isType(models.TokenTypeSingleQuotedString) {
				return nil
			}
			condition.Keyword = "SQLSTATE"
			condition.Value = r.parseStringLiteralExpr()
		} else if condition.Keyword = r.name(); condition.Keyword == "" {
			return nil
		}
		conditions = append(conditions, condition)
		if !r.acceptWords("OR") {
			return pgConditionList(conditions)
		}
	}
}

func pgConditionList(values []ast.Expression) ast.Expression {
	if len(values) == 1 {
		return values[0]
	}
	return &ast.ListExpression{Values: values}
}

func (r *pgRoutineParser) pgBranches(s *ast.ProcedureStatement, part ast.ProcedurePart) bool {
	isCase := s.Kind == "CASE"
	simpleCase := isCase && r.wordAt(0) != "WHEN"
	if simpleCase && !r.operand(s) {
		return false
	}
	for {
		if isCase {
			part = ast.ProcedurePart{Word: "WHEN", Pos: r.currentLocation()}
			if !r.acceptWords("WHEN") {
				return false
			}
		}
		var tests ast.ProcedureStatement
		ok := r.operand(&tests)
		if ok && simpleCase {
			for r.matchType(models.TokenTypeComma) {
				if ok = r.operand(&tests); !ok {
					break
				}
			}
		}
		if len(tests.Exprs) != 0 {
			part.Condition = pgConditionList(tests.Exprs)
		}
		if !ok || !r.acceptWords("THEN") {
			s.Parts = append(s.Parts, part)
			return false
		}
		if !r.statementList(s, part, r.pgNextStatement, "ELSIF", "ELSEIF", "ELSE", "WHEN", "END") {
			return false
		}
		part = ast.ProcedurePart{Word: r.wordAt(0), Pos: r.currentLocation()}
		if isCase && part.Word == "WHEN" || !isCase && (r.acceptWords("ELSIF") || r.acceptWords("ELSEIF")) {
			continue
		}
		break
	}
	if r.acceptWords("ELSE") && !r.statementList(s, part, r.pgNextStatement, "END") {
		return false
	}
	return r.acceptWords("END", s.Kind)
}

func (r *pgRoutineParser) pgDeclare(block, decl *ast.ProcedureStatement) bool {
	index := len(block.Names)
	block.MarkName(index, r.pgNameFlag())
	name := r.name()
	if name == "" {
		return false
	}
	block.Names = append(block.Names, name)
	if r.acceptWords("ALIAS", "FOR") {
		return r.matchType(models.TokenTypePlaceholder) || r.name() != ""
	}
	if !r.acceptWords("NO", "SCROLL") {
		r.acceptWords("SCROLL")
	}
	if r.acceptWords("CURSOR") {
		if r.isType(models.TokenTypeLParen) && !r.pgParameters(&decl.Names, &decl.EnsureDetails().NameFlags, false) {
			return false
		}
		if (!r.acceptWords("FOR") && !r.acceptWords("IS")) || r.atEnd() {
			return false
		}
		decl.Query = r.sql(r.viewEndIndex())
		return true
	}
	r.acceptWords("CONSTANT")
	typ, row, ok := r.pgTypeDetails(true)
	if !ok {
		return false
	}
	if row || pgBuiltinType(typ, "record") {
		block.MarkName(index, ast.RoutineNameRecord)
	}
	if r.acceptWords("COLLATE") {
		if _, ok := r.decodeObjectName(); !ok {
			return false
		}
	}
	r.acceptWords("NOT", "NULL")
	return !(r.acceptWords("DEFAULT") || r.pgAssignmentOp()) || r.operand(decl)
}

func (r *pgRoutineParser) pgAssignmentOp() bool {
	if r.matchType(models.TokenTypeAssignment) || r.matchType(models.TokenTypeEq) {
		return true
	}
	if r.isType(models.TokenTypeColon) && r.tokenAt(1).Token.Type == models.TokenTypeEq && r.nextAdjacent(1) {
		r.advance()
		r.advance()
		return true
	}
	return false
}

// pgAssignmentAt recognizes only a variable target followed by an assignment
// operator. An equality later in an ordinary SQL statement is unrelated.
func (r *pgRoutineParser) pgAssignmentAt(start, end int) int {
	i := r.pgTargetEnd(start, end)
	if i > start && i < end {
		switch r.tokens[i].Token.Type {
		case models.TokenTypeEq, models.TokenTypeAssignment:
			return i
		case models.TokenTypeColon:
			if i+1 < end && r.tokens[i+1].Token.Type == models.TokenTypeEq && tokensAdjacent(&r.tokens[i], &r.tokens[i+1]) {
				return i
			}
		}
	}
	return -1
}

func (r *pgRoutineParser) pgTargetEnd(start, end int) int {
	i := start
	if r.tokens[i].Token.Type == models.TokenTypePlaceholder {
		i++
	} else {
		i = r.nameEnd(i)
	}
	if i == start {
		return start
	}
	for i < end && r.tokens[i].Token.Type == models.TokenTypeLBracket {
		depth := 1
		for i++; i < end && depth > 0; i++ {
			switch r.tokens[i].Token.Type {
			case models.TokenTypeLBracket:
				depth++
			case models.TokenTypeRBracket:
				depth--
			}
		}
		if i+1 < end && r.tokens[i].Token.Type == models.TokenTypePeriod {
			i = r.nameEnd(i + 1)
		}
	}
	return i
}

func (r *pgRoutineParser) pgSimple(kind string, end int, decode func(*ast.ProcedureStatement) bool) ast.Statement {
	stmt := r.simple(kind, end, decode)
	r.depthLimited = false // a failed simple statement is already a leaf
	return stmt
}

func (r *pgRoutineParser) decodeExpression() (ast.Expression, bool) {
	if r.atEnd() {
		return nil, false
	}
	e, err := r.parseExpression()
	if err != nil {
		r.depthLimited = goerrors.GetCode(err) == goerrors.ErrCodeRecursionDepthLimit
		return nil, false
	}
	return e, e != nil
}

func (r *pgRoutineParser) operand(s *ast.ProcedureStatement) bool {
	e, ok := r.decodeExpression()
	if ok {
		s.Exprs = append(s.Exprs, e)
	}
	return ok
}

func (r *pgRoutineParser) pgOperandTo(s *ast.ProcedureStatement, end int) bool {
	view := r.enterTokenView(end)
	ok := r.operand(s) && r.currentPos == end
	r.leaveTokenView(&view)
	return ok
}

func (r *pgRoutineParser) pgLoopHeader(s *ast.ProcedureStatement) bool {
	if !r.pgTargets(s) {
		return false
	}
	targets := s.Exprs

	if s.Kind == "FOREACH" {
		if r.acceptWords("SLICE") && (!r.isType(models.TokenTypeNumber) || !r.pgOperandTo(s, r.currentPos+1)) {
			return false
		}
		return r.acceptWords("IN", "ARRAY") && r.operand(s)
	}
	if !r.acceptWords("IN") {
		return false
	}
	reverse := r.acceptWords("REVERSE")
	start := r.currentPos
	loop := r.pgTopLevel(start, r.viewEndIndex(), func(i int) bool { return r.utilityWord(i) == "LOOP" })
	if loop <= start {
		return false
	}
	if r.acceptWords("EXECUTE") {
		return !reverse && r.operand(s) && (!r.acceptWords("USING") || r.pgOperands(s))
	}
	dots := r.pgTopLevel(start, loop, func(i int) bool {
		return i+1 < loop && r.tokens[i].Token.Type == models.TokenTypePeriod &&
			(r.tokens[i+1].Token.Type == models.TokenTypePeriod ||
				r.tokens[i+1].Token.Type == models.TokenTypeNumber && strings.HasPrefix(r.tokens[i+1].Token.Value, "."))
	})
	if dots >= 0 {
		if !r.pgLoopVariable(s, targets, false) {
			return false
		}
		return r.pgIntegerRange(s, dots, loop)
	}
	if reverse {
		return false
	}
	// A bound cursor may have argument expressions. A bare cursor name has
	// no operands. SQL statements are decoded through the common entry point.
	if after := r.nameEnd(start); after == loop {
		r.seek(loop)
		return r.pgLoopVariable(s, targets, true)
	} else if after == start+1 && r.tokens[after].Token.Type == models.TokenTypeLParen && r.groupEnd(after) == loop && r.wordAt(0) != "VALUES" {
		r.seek(after)
		return r.pgLoopVariable(s, targets, true) && r.pgArgumentList(s)
	}
	if r.isType(models.TokenTypeLParen) && r.groupEnd(start) == loop {
		r.advance()
		s.Query = r.sql(loop - 1)
		return r.matchType(models.TokenTypeRParen)
	}
	s.Query = r.sql(loop)
	return true
}

func (r *pgRoutineParser) pgLoopVariable(s *ast.ProcedureStatement, targets []ast.Expression, record bool) bool {
	if len(targets) != 1 {
		return false
	}
	id, ok := targets[0].(*ast.Identifier)
	if !ok || id.Table != "" {
		return false
	}
	s.Names = []string{id.Name}
	if id.Quoted {
		s.MarkName(0, ast.RoutineNameQuoted)
	}
	if record {
		s.MarkName(0, ast.RoutineNameRecord)
	}
	return true
}

func (r *pgRoutineParser) pgIntegerRange(s *ast.ProcedureStatement, dots, end int) bool {
	if !r.pgOperandTo(s, dots) {
		return false
	}
	r.advance()
	if !r.matchType(models.TokenTypePeriod) {
		// As in the MariaDB loop, 1..3 can be tokenized as 1, period, .3.
		i := r.currentPos
		original := r.tokens[i]
		defer func() { r.tokens[i] = original }()
		r.tokens[i].Token.Value = original.Token.Value[1:]
		r.tokens[i].Start.Column++
	}
	return r.operand(s) && (!r.acceptWords("BY") || r.operand(s)) && r.currentPos == end
}

// pgTopLevel scans only the current leaf or loop header. CASE expressions
// and nested SQL queries cannot supply the enclosing grammar's delimiters.
func (r *pgRoutineParser) pgTopLevel(start, end int, match func(int) bool) int {
	groups, cases := 0, 0
	for i := start; i < end; i++ {
		if r.tokens[i].Token.Type == models.TokenTypeSemicolon {
			break
		}
		if groups == 0 && cases == 0 && match(i) {
			return i
		}
		switch r.tokens[i].Token.Type {
		case models.TokenTypeLParen, models.TokenTypeLBracket:
			groups++
		case models.TokenTypeRParen, models.TokenTypeRBracket:
			groups--
		default:
			if groups == 0 {
				switch r.utilityWord(i) {
				case "CASE":
					cases++
				case "END":
					cases--
				}
			}
		}
	}
	return -1
}

func (r *pgRoutineParser) pgSimpleOperands(s *ast.ProcedureStatement) bool {
	start := r.currentPos
	r.advance()
	switch s.Kind {
	case "NULL":
		return true
	case "EXIT", "CONTINUE":
		if !r.atEnd() && r.wordAt(0) != "WHEN" {
			s.Label = r.name()
			if s.Label == "" {
				return false
			}
		}
		return !r.acceptWords("WHEN") || r.operand(s)
	case "RETURN":
		switch {
		case r.acceptWords("NEXT"):
			s.Kind = "RETURN NEXT"
		case r.acceptWords("QUERY"):
			s.Kind = "RETURN QUERY"
			if r.acceptWords("EXECUTE") {
				return r.operand(s) && (!r.acceptWords("USING") || r.pgOperands(s))
			}
			if r.atEnd() {
				return false
			}
			s.Query = r.sql(r.viewEndIndex())
			return true
		}
		return r.atEnd() || r.operand(s)
	case "PERFORM":
		if r.atEnd() {
			return false
		}
		end := r.viewEndIndex()
		query := append([]models.TokenWithSpan(nil), r.tokens[start:end+1]...)
		query[0].Token = models.Token{Type: models.TokenTypeSelect, Value: "SELECT"}
		var ok bool
		s.Query, ok = r.pgDecodeQuery(query, end)
		return ok
	case "EXECUTE":
		if !r.operand(s) {
			return false
		}
		// INTO and USING may be written in either order.
		if r.acceptWords("INTO") {
			r.acceptWords("STRICT")
			return r.pgTargets(s) && (!r.acceptWords("USING") || r.pgOperands(s))
		}
		if r.acceptWords("USING") && !r.pgOperands(s) {
			return false
		}
		if r.acceptWords("INTO") {
			r.acceptWords("STRICT")
			return r.pgTargets(s)
		}
		return true
	case "RAISE":
		return r.pgRaise(s)
	case "ASSERT":
		return r.operand(s) && (!r.matchType(models.TokenTypeComma) || r.operand(s))
	case "GET":
		if !r.acceptWords("CURRENT") {
			r.acceptWords("STACKED")
		}
		s.Kind = "GET DIAGNOSTICS"
		return r.acceptWords("DIAGNOSTICS") && r.pgKeywordAssignments(s, false)
	case "OPEN":
		return r.pgOpen(s)
	case "FETCH", "MOVE":
		return r.pgFetchMove(s)
	case "CLOSE":
		return r.name() != ""
	}
	return false
}

func (r *pgRoutineParser) pgOperands(s *ast.ProcedureStatement) bool {
	for {
		if !r.operand(s) {
			return false
		}
		if !r.matchType(models.TokenTypeComma) {
			return true
		}
	}
}

func (r *pgRoutineParser) pgTargets(s *ast.ProcedureStatement) bool {
	for {
		start := r.currentPos
		end := r.pgTargetEnd(start, r.viewEndIndex())
		if end == start || !r.pgOperandTo(s, end) {
			return false
		}
		if !r.matchType(models.TokenTypeComma) {
			return true
		}
	}
}

func (r *pgRoutineParser) pgRaise(s *ast.ProcedureStatement) bool {
	switch r.wordAt(0) {
	case "DEBUG", "LOG", "INFO", "NOTICE", "WARNING", "EXCEPTION":
		r.advance()
	}
	switch {
	case r.atEnd(), r.wordAt(0) == "USING":
	case r.isStringAt(r.currentPos):
		if !r.operand(s) || r.matchType(models.TokenTypeComma) && !r.pgOperands(s) {
			return false
		}
	case r.acceptWords("SQLSTATE"):
		if !r.isStringAt(r.currentPos) || !r.operand(s) {
			return false
		}
	default:
		if r.name() == "" {
			return false
		}
	}
	return !r.acceptWords("USING") || r.pgKeywordAssignments(s, true)
}

// RAISE options name keywords on the left, GET DIAGNOSTICS on the right.
func (r *pgRoutineParser) pgKeywordAssignments(s *ast.ProcedureStatement, keywordFirst bool) bool {
	for {
		if keywordFirst {
			if r.name() == "" || !r.pgAssignmentOp() || !r.operand(s) {
				return false
			}
		} else {
			end := r.viewEndIndex()
			op := r.pgAssignmentAt(r.currentPos, end)
			if op < 0 || !r.pgOperandTo(s, op) || !r.pgAssignmentOp() || r.name() == "" {
				return false
			}
		}
		if !r.matchType(models.TokenTypeComma) {
			return true
		}
	}
}

func (r *pgRoutineParser) pgOpen(s *ast.ProcedureStatement) bool {
	if r.name() == "" {
		return false
	}
	if r.isType(models.TokenTypeLParen) {
		return r.pgArgumentList(s)
	}
	if !r.acceptWords("NO", "SCROLL") {
		r.acceptWords("SCROLL")
	}
	if !r.acceptWords("FOR") {
		return true
	}
	if r.acceptWords("EXECUTE") {
		return r.operand(s) && (!r.acceptWords("USING") || r.pgOperands(s))
	}
	if r.atEnd() {
		return false
	}
	s.Query = r.sql(r.viewEndIndex())
	return true
}

func (r *pgRoutineParser) pgArgumentList(s *ast.ProcedureStatement) bool {
	r.advance() // (
	if r.matchType(models.TokenTypeRParen) {
		return true
	}
	for {
		if r.isNamePartAt(r.currentPos) && (r.tokenAt(1).Token.Type == models.TokenTypeAssignment ||
			r.tokenAt(1).Token.Type == models.TokenTypeRArrow) {
			r.advance()
			r.advance()
		}
		if !r.operand(s) {
			return false
		}
		if !r.matchType(models.TokenTypeComma) {
			return r.matchType(models.TokenTypeRParen)
		}
	}
}

func (r *pgRoutineParser) pgFetchMove(s *ast.ProcedureStatement) bool {
	switch r.wordAt(0) {
	case "NEXT", "PRIOR", "FIRST", "LAST", "ALL":
		r.advance()
	case "ABSOLUTE", "RELATIVE":
		r.advance()
		if !r.pgCursorCount(s) {
			return false
		}
	case "FORWARD", "BACKWARD":
		r.advance()
		if r.acceptWords("ALL") {
			break
		}
		if r.wordAt(0) == "FROM" || r.wordAt(0) == "IN" || r.wordAt(1) == "INTO" || r.tokenAt(1).Token.Type == models.TokenTypeEOF {
			break
		}
		if !r.pgCursorCount(s) {
			return false
		}
	default:
		// FROM/IN distinguishes a bare count from a cursor name.
		if i := r.pgCursorDirectionEnd(); i > r.currentPos && r.utilityWord(i) != "INTO" && !r.pgOperandTo(s, i) {
			return false
		}
	}
	if !r.acceptWords("FROM") {
		r.acceptWords("IN")
	}
	if r.name() == "" {
		return false
	}
	if s.Kind == "FETCH" {
		return r.acceptWords("INTO") && r.pgTargets(s)
	}
	return r.atEnd()
}

func (r *pgRoutineParser) pgCursorDirectionEnd() int {
	return r.pgTopLevel(r.currentPos, r.viewEndIndex(), func(i int) bool {
		switch r.utilityWord(i) {
		case "FROM", "IN", "INTO":
			return true
		}
		return false
	})
}

func (r *pgRoutineParser) pgCursorCount(s *ast.ProcedureStatement) bool {
	if end := r.pgCursorDirectionEnd(); end >= 0 && r.utilityWord(end) != "INTO" {
		return r.pgOperandTo(s, end)
	}
	return r.operand(s)
}

// SELECT INTO in PL/pgSQL assigns to variables. DML can also place its
// RETURNING values into variables, while its first INTO still names a table.
func (r *pgRoutineParser) pgInto(start, end int) int {
	var command string
	var returning bool
	return r.pgTopLevel(start, end, func(i int) bool {
		switch w := r.utilityWord(i); w {
		case "SELECT", "INSERT", "DELETE", "UPDATE", "MERGE":
			if command == "" {
				command = w
			}
		case "RETURNING":
			returning = true
		case "INTO":
			return command == "SELECT" || command != "" && returning
		}
		return false
	})
}

func (r *pgRoutineParser) pgSQLInto(s *ast.ProcedureStatement, start, into, end int) bool {
	r.seek(into + 1)
	r.acceptWords("STRICT")
	if !r.pgTargets(s) {
		return false
	}
	// Decode ordinary SQL on the two ranges surrounding the variable clause.
	// The surrounding parser never sees a shortened stream or shifted tokens.
	query := make([]models.TokenWithSpan, 0, into-start+end-r.currentPos+1)
	query = append(query, r.tokens[start:into]...)
	query = append(query, r.tokens[r.currentPos:end+1]...)
	var ok bool
	s.Query, ok = r.pgDecodeQuery(query, end)
	return ok
}

func (r *pgRoutineParser) pgDecodeQuery(tokens []models.TokenWithSpan, end int) (ast.Statement, bool) {
	saved, lent := r.tokens, r.lent
	r.tokens, r.lent = tokens, true
	r.seek(0)
	stmt, ok := r.statementTo(len(tokens) - 1)
	r.tokens, r.lent = saved, lent
	r.seek(end)
	return stmt, ok
}

// Beyond the recursion limit, find the end of this subtree iteratively.
// SQL CASE expressions have a bare END, whereas procedural CASE uses END
// CASE. A DECLARE section waits for its BEGIN without pushing another block.
func (r *pgRoutineParser) pgDepthLeaf(start int, label string) ast.Statement {
	type frame struct{ close, label string }
	var stack []frame
	statement, loopHeader := true, false
	groups := 0
	for i := r.currentPos; i < r.viewEndIndex(); i++ {
		switch r.tokens[i].Token.Type {
		case models.TokenTypeSemicolon:
			if groups != 0 {
				return nil
			}
			statement, loopHeader = true, false
			continue
		case models.TokenTypeLParen, models.TokenTypeLBracket:
			groups++
			statement = false
			continue
		case models.TokenTypeRParen, models.TokenTypeRBracket:
			if groups == 0 {
				return nil
			}
			groups--
			continue
		}
		if groups != 0 || i > start && r.tokens[i-1].Token.Type == models.TokenTypePeriod {
			continue
		}
		if statement && r.tokens[i].Token.Type == models.TokenTypeShiftLeft {
			if i+2 >= r.viewEndIndex() || !r.isNamePartAt(i+1) || r.tokens[i+2].Token.Type != models.TokenTypeShiftRight {
				return nil
			}
			label = r.tokens[i+1].Token.Value
			i += 2
			continue
		}
		word := r.utilityWord(i)
		switch {
		case word == "END":
			if len(stack) == 0 {
				return nil
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch top.close {
			case "DECLARE":
				return nil
			case "", "BEGIN":
			default:
				if r.utilityWord(i+1) != top.close {
					return nil
				}
				i++
			}
			if top.label != "" && i+1 < r.viewEndIndex() && r.isNamePartAt(i+1) && strings.EqualFold(top.label, r.tokens[i+1].Token.Value) {
				i++
			}
			if len(stack) == 0 {
				return r.verbatimLeaf(start, i+1)
			}
		case statement && word == "DECLARE":
			stack = append(stack, frame{"DECLARE", label})
			label = ""
			continue
		case statement && word == "BEGIN":
			if n := len(stack); n != 0 && stack[n-1].close == "DECLARE" {
				stack[n-1].close = "BEGIN"
			} else {
				stack = append(stack, frame{"BEGIN", label})
			}
			label = ""
			continue
		case statement && (word == "FOR" || word == "FOREACH" || word == "WHILE"):
			stack = append(stack, frame{"LOOP", label})
			loopHeader = true
		case word == "LOOP" && (statement || loopHeader && stack[len(stack)-1].close == "LOOP"):
			if !loopHeader {
				stack = append(stack, frame{"LOOP", label})
			}
			loopHeader, statement, label = false, true, ""
			continue
		case statement && (word == "IF" || word == "CASE"):
			stack = append(stack, frame{word, label})
		case word == "CASE":
			stack = append(stack, frame{})
		case (word == "THEN" || word == "ELSE") && len(stack) != 0 && stack[len(stack)-1].close != "":
			statement = true
			continue
		}
		statement, label = false, ""
	}
	return nil
}
