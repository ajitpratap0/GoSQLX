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

package parser

import (
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// isMariaDB is a convenience helper used throughout the parser.
func (p *Parser) isMariaDB() bool {
	return p.dialect == string(keywords.DialectMariaDB)
}

// isMariaDBClauseStart returns true when the current token is the start of a
// MariaDB, Oracle or Redshift hierarchical-query clause (CONNECT BY or START WITH) rather
// than a table alias. Used to guard alias parsing in FROM and JOIN table references.
func (p *Parser) isMariaDBClauseStart() bool {
	return p.hasHierarchicalClauses() && p.isMariaDBClauseStartAt()
}

// hasHierarchicalClauses reports whether the dialect takes CONNECT BY.
func (p *Parser) hasHierarchicalClauses() bool {
	return p.isMariaDB() || p.dialect == string(keywords.DialectOracle) || p.dialect == string(keywords.DialectRedshift)
}

// isMariaDBClauseStartAt is isMariaDBClauseStart past its inline screen.
func (p *Parser) isMariaDBClauseStartAt() bool {
	if !p.hasHierarchicalClauses() {
		return false
	}
	val := p.currentToken.Token.Value
	if equalsUpper(val, "CONNECT") {
		next := p.peekToken()
		return strings.EqualFold(next.Token.Value, "BY")
	}
	if equalsUpper(val, "START") {
		next := p.peekToken()
		return strings.EqualFold(next.Token.Value, "WITH")
	}
	if equalsUpper(val, "MODEL") {
		return p.isModelClauseStart()
	}
	return false
}

// isModelClauseStart reports whether the current MODEL word starts an Oracle
// MODEL clause rather than naming a table or column alias: the word after it
// is one that only the clause takes there.
func (p *Parser) isModelClauseStart() bool {
	if p.dialectTyped != dialect.Oracle || !p.isUnquotedWord("MODEL") {
		return false
	}
	switch strings.ToUpper(p.peekToken().Token.Value) {
	case "DIMENSION", "PARTITION", "RETURN", "IGNORE", "KEEP", "UNIQUE", "REFERENCE", "MAIN":
		return p.peekToken().Token.Quote == 0
	}
	return false
}

// parseModelClause parses an Oracle MODEL clause, kept as written (see
// ast.ModelClause). The current token is MODEL. The clause runs to the first
// token outside parentheses that ends the query block: ORDER BY, FETCH,
// OFFSET, a set operator, FOR UPDATE, WINDOW, ')', ';' or the end.
func (p *Parser) parseModelClause() (*ast.ModelClause, error) {
	pos := p.currentLocation()
	p.advance() // MODEL
	start := p.currentPos
	depth := 0
	i := start
scan:
	for ; i < len(p.tokens); i++ {
		t := p.tokens[i].Token
		switch t.Type {
		case models.TokenTypeLParen, models.TokenTypeLBracket:
			depth++
			continue
		case models.TokenTypeRParen, models.TokenTypeRBracket:
			if depth == 0 {
				break scan
			}
			depth--
			continue
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			break scan
		}
		if depth > 0 || t.Quote != 0 {
			continue
		}
		switch strings.ToUpper(t.Value) {
		case "ORDER":
			// ORDER BY / ORDER SIBLINGS BY; the rule options AUTOMATIC ORDER
			// and SEQUENTIAL ORDER are part of the clause.
			if w := strings.ToUpper(p.tokenAt(i - p.currentPos + 1).Token.Value); w == "BY" || w == "SIBLINGS" {
				break scan
			}
		case "FOR":
			if strings.EqualFold(p.tokenAt(i-p.currentPos+1).Token.Value, "UPDATE") {
				break scan
			}
		case "FETCH", "OFFSET", "UNION", "INTERSECT", "MINUS", "EXCEPT", "WINDOW":
			break scan
		}
	}
	if depth != 0 {
		p.seek(i)
		return nil, p.expectedError(")")
	}
	if i == start {
		return nil, p.expectedError("MODEL clause")
	}
	text := p.renderTokenRange(start, i)
	p.seek(i)
	return &ast.ModelClause{Text: text, Pos: pos}, nil
}

// sequenceTableOptionSpecs are the table options MariaDB accepts after the
// options of CREATE SEQUENCE (they describe its backing table).
var sequenceTableOptionSpecs = []optionSpec{
	{[]string{"DEFAULT", "CHARACTER", "SET"}, optEqValue},
	{[]string{"DEFAULT", "CHARSET"}, optEqValue},
	{[]string{"DEFAULT", "COLLATE"}, optEqValue},
	{[]string{"CHARACTER", "SET"}, optEqValue},
	{[]string{"CHARSET"}, optEqValue},
	{[]string{"COLLATE"}, optEqValue},
	{[]string{"ENGINE"}, optEqValue},
	{[]string{"COMMENT"}, optEqValue},
	{[]string{"ROW_FORMAT"}, optEqValue},
	{[]string{"KEY_BLOCK_SIZE"}, optEqValue},
	{[]string{"PAGE_CHECKSUM"}, optEqValue},
	{[]string{"TRANSACTIONAL"}, optEqValue},
}

// parseCreateSequenceStatement parses:
//
//	CREATE [OR REPLACE] [TEMPORARY] SEQUENCE [IF NOT EXISTS] name [options...] [table options...]
//
// The caller has already consumed CREATE and SEQUENCE.
func (p *Parser) parseCreateSequenceStatement(orReplace bool) (*ast.CreateSequenceStatement, error) {
	stmt := ast.NewCreateSequenceStatement()
	p.notePooledDraw()
	stmt.OrReplace = orReplace

	// IF NOT EXISTS
	if strings.EqualFold(p.currentToken.Token.Value, "IF") {
		p.advance()
		if !strings.EqualFold(p.currentToken.Token.Value, "NOT") {
			return nil, p.expectedError("NOT")
		}
		p.advance()
		if !strings.EqualFold(p.currentToken.Token.Value, "EXISTS") {
			return nil, p.expectedError("EXISTS")
		}
		p.advance()
		stmt.IfNotExists = true
	}

	name, err := p.parseSequenceName()
	if err != nil {
		return nil, err
	}
	stmt.Name = name

	// Sequence options and table options may be mixed in any order.
	for {
		before := p.currentPos
		if err := p.parseSequenceOptions(&stmt.Options); err != nil {
			return nil, err
		}
		if stmt.TableOptions, err = p.parseTableOptions(sequenceTableOptionSpecs, stmt.TableOptions); err != nil {
			return nil, err
		}
		if p.currentPos == before {
			break
		}
	}
	return stmt, nil
}

// parseSequenceName parses a possibly qualified sequence name.
func (p *Parser) parseSequenceName() (*ast.Identifier, error) {
	pos := p.currentLocation()
	from, noted := p.currentPos, p.hasLostDelimiter
	name, quotes, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "sequence name")
	}
	id := &ast.Identifier{Name: name, Pos: pos, Quotes: quotes}
	if p.hasLostDelimiter != noted {
		id.SetNameDots(p.recoverNameDots(from))
	}
	return id, nil
}

// parseDropSequenceStatement parses:
//
//	DROP SEQUENCE [IF EXISTS | IF NOT EXISTS] name [, name ...]
//
// The caller has already consumed DROP and SEQUENCE.
func (p *Parser) parseDropSequenceStatement() (*ast.DropSequenceStatement, error) {
	stmt := ast.NewDropSequenceStatement()
	p.notePooledDraw()

	if strings.EqualFold(p.currentToken.Token.Value, "IF") {
		p.advance()
		if strings.EqualFold(p.currentToken.Token.Value, "NOT") {
			// IF NOT EXISTS is a non-standard permissive extension (MariaDB only supports
			// IF EXISTS natively). We accept it and reuse the IfExists flag since both
			// forms mean "suppress the error if the sequence is absent".
			p.advance()
			if !strings.EqualFold(p.currentToken.Token.Value, "EXISTS") {
				return nil, p.expectedError("EXISTS")
			}
			p.advance()
			stmt.IfExists = true
		} else if strings.EqualFold(p.currentToken.Token.Value, "EXISTS") {
			p.advance()
			stmt.IfExists = true
		} else {
			return nil, p.expectedError("EXISTS or NOT EXISTS")
		}
	}

	name, err := p.parseSequenceName()
	if err != nil {
		return nil, err
	}
	stmt.Name = name
	for p.isType(models.TokenTypeComma) {
		p.advance()
		more, err := p.parseSequenceName()
		if err != nil {
			return nil, err
		}
		stmt.MoreNames = append(stmt.MoreNames, more)
	}
	return stmt, nil
}

// parseAlterSequenceStatement parses: ALTER SEQUENCE [IF EXISTS] name [options...]
// The caller has already consumed ALTER and SEQUENCE.
func (p *Parser) parseAlterSequenceStatement() (*ast.AlterSequenceStatement, error) {
	stmt := ast.NewAlterSequenceStatement()
	p.notePooledDraw()

	if strings.EqualFold(p.currentToken.Token.Value, "IF") {
		p.advance()
		if !strings.EqualFold(p.currentToken.Token.Value, "EXISTS") {
			return nil, p.expectedError("EXISTS")
		}
		p.advance()
		stmt.IfExists = true
	}

	name, err := p.parseSequenceName()
	if err != nil {
		return nil, err
	}
	stmt.Name = name

	if err := p.parseSequenceOptions(&stmt.Options); err != nil {
		return nil, err
	}
	return stmt, nil
}

// skipSequenceEquals consumes the optional "=" of a sequence option written
// as NAME = value.
func (p *Parser) skipSequenceEquals() bool {
	if p.isType(models.TokenTypeEq) {
		p.advance()
		return true
	}
	return false
}

// sequenceValueForm consumes the word (WITH, BY) or "=" before a sequence
// option value, if any, and returns which was written (ast.SeqFormWord,
// SeqFormEquals or SeqFormBare). word is "" for options without a word.
func (p *Parser) sequenceValueForm(word string) uint16 {
	if word != "" && strings.EqualFold(p.currentToken.Token.Value, word) {
		p.advance()
		return ast.SeqFormWord
	}
	if p.skipSequenceEquals() {
		return ast.SeqFormEquals
	}
	if word == "" {
		return ast.SeqFormWord
	}
	return ast.SeqFormBare
}

// parseSequenceOptions parses sequence option keywords into opts until no
// more are found. Values may be signed (START WITH -1) and, in MariaDB, may
// be written with "=" instead of a word (START = 5, CACHE = 5).
func (p *Parser) parseSequenceOptions(opts *ast.SequenceOptions) error {
	for {
		if p.isType(models.TokenTypeSemicolon) || p.isType(models.TokenTypeEOF) {
			break
		}

		word := strings.ToUpper(p.currentToken.Token.Value)
		switch word {
		case "AS":
			p.advance()
			typ, err := p.parseSequenceIntType()
			if err != nil {
				return err
			}
			opts.DataType = typ
		case "START":
			p.advance()
			opts.SetForm(ast.SeqStart, p.sequenceValueForm("WITH"))
			lit, err := p.parseNumericLit()
			if err != nil {
				return err
			}
			opts.StartWith = lit
		case "INCREMENT":
			p.advance()
			opts.SetForm(ast.SeqIncrement, p.sequenceValueForm("BY"))
			lit, err := p.parseNumericLit()
			if err != nil {
				return err
			}
			opts.IncrementBy = lit
		case "MINVALUE":
			p.advance()
			opts.SetForm(ast.SeqMinValue, p.sequenceValueForm(""))
			lit, err := p.parseNumericLit()
			if err != nil {
				return err
			}
			opts.MinValue, opts.NoMinValue = lit, false
		case "MAXVALUE":
			p.advance()
			opts.SetForm(ast.SeqMaxValue, p.sequenceValueForm(""))
			lit, err := p.parseNumericLit()
			if err != nil {
				return err
			}
			opts.MaxValue, opts.NoMaxValue = lit, false
		case "NOMINVALUE":
			p.advance()
			opts.MinValue, opts.NoMinValue = nil, true
		case "NOMAXVALUE":
			p.advance()
			opts.MaxValue, opts.NoMaxValue = nil, true
		case "NO":
			p.advance()
			sub := strings.ToUpper(p.currentToken.Token.Value)
			p.advance()
			switch sub {
			case "MINVALUE":
				opts.MinValue, opts.NoMinValue = nil, true
			case "MAXVALUE":
				opts.MaxValue, opts.NoMaxValue = nil, true
			case "CYCLE":
				opts.CycleMode = ast.NoCycleBehavior
			case "CACHE":
				opts.Cache = nil
				opts.NoCache = true
			default:
				return p.expectedError("MINVALUE, MAXVALUE, CYCLE, or CACHE after NO")
			}
		case "CYCLE":
			p.advance()
			opts.CycleMode = ast.CycleBehavior
		case "NOCYCLE":
			p.advance()
			opts.CycleMode = ast.NoCycleBehavior
		case "CACHE":
			p.advance()
			opts.SetForm(ast.SeqCache, p.sequenceValueForm(""))
			lit, err := p.parseNumericLit()
			if err != nil {
				return err
			}
			opts.Cache = lit
		case "NOCACHE":
			p.advance()
			opts.NoCache = true
		case "RESTART":
			p.advance()
			// RESTART [[WITH | =] n]
			switch {
			case strings.EqualFold(p.currentToken.Token.Value, "WITH"):
				p.advance()
			case p.isType(models.TokenTypeEq):
				p.advance()
				opts.SetForm(ast.SeqRestart, ast.SeqFormEquals)
			case !p.isSignedNumberStart():
				opts.Restart = true
				continue
			default:
				opts.SetForm(ast.SeqRestart, ast.SeqFormBare)
			}
			lit, err := p.parseNumericLit()
			if err != nil {
				return err
			}
			opts.RestartWith = lit
		default:
			return p.checkSequenceCacheConflict(opts)
		}
	}
	return p.checkSequenceCacheConflict(opts)
}

// parseSequenceIntType parses the integer type of a MariaDB sequence's
// AS int_type option, TINYINT through BIGINT with an optional SIGNED or
// UNSIGNED, and returns it upper-cased.
func (p *Parser) parseSequenceIntType() (string, error) {
	if p.currentToken.Token.Quote != 0 {
		return "", p.expectedError("integer type after AS")
	}
	typ := strings.ToUpper(p.currentToken.Token.Value)
	switch typ {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER", "BIGINT":
	default:
		return "", p.expectedError("integer type after AS")
	}
	p.advance()
	if sign := strings.ToUpper(p.currentToken.Token.Value); (sign == "SIGNED" || sign == "UNSIGNED") &&
		p.currentToken.Token.Quote == 0 {
		typ += " " + sign
		p.advance()
	}
	return typ, nil
}

// checkSequenceCacheConflict reports the contradictory options CACHE n and
// NOCACHE.
func (p *Parser) checkSequenceCacheConflict(opts *ast.SequenceOptions) error {
	if opts.Cache != nil && opts.NoCache {
		return goerrors.InvalidSyntaxError(
			"contradictory sequence options: CACHE and NOCACHE cannot both be specified",
			p.currentLocation(),
			"",
		)
	}
	return nil
}

// isSignedNumberStart reports whether the current token starts a numeric
// literal, possibly preceded by a sign.
func (p *Parser) isSignedNumberStart() bool {
	if p.isNumericLiteral() {
		return true
	}
	return p.isAnyType(models.TokenTypeMinus, models.TokenTypePlus) &&
		p.peekToken().Token.Type == models.TokenTypeNumber
}

// parseNumericLit reads an optionally signed numeric literal token and
// returns a LiteralValue; a sign stays part of its value (-1).
func (p *Parser) parseNumericLit() (*ast.LiteralValue, error) {
	sign := ""
	if p.isAnyType(models.TokenTypeMinus, models.TokenTypePlus) && p.peekToken().Token.Type == models.TokenTypeNumber {
		sign = p.currentToken.Token.Value
		p.advance()
	}
	if !p.isNumericLiteral() {
		return nil, p.expectedError("numeric literal")
	}
	value := sign + p.currentToken.Token.Value
	p.advance()
	return &ast.LiteralValue{Value: value, Type: numericLiteralType(value)}, nil
}

// parseForSystemTimeClause parses the FOR SYSTEM_TIME clause that follows a table reference.
// The caller has already consumed FOR.
func (p *Parser) parseForSystemTimeClause() (*ast.ForSystemTimeClause, error) {
	if !strings.EqualFold(p.currentToken.Token.Value, "SYSTEM_TIME") {
		return nil, goerrors.ExpectedTokenError(
			"SYSTEM_TIME after FOR",
			p.currentToken.Token.Value,
			p.currentLocation(),
			"",
		)
	}
	sysTimePos := p.currentLocation() // position of SYSTEM_TIME token
	p.advance()

	clause := &ast.ForSystemTimeClause{}
	clause.Pos = sysTimePos
	word := strings.ToUpper(p.currentToken.Token.Value)
	if word != "AS" && p.dialectTyped == dialect.BigQuery {
		// BigQuery time travel has FOR SYSTEM_TIME AS OF only.
		return nil, p.expectedError("AS OF after FOR SYSTEM_TIME")
	}

	switch word {
	case "AS":
		p.advance()
		if !strings.EqualFold(p.currentToken.Token.Value, "OF") {
			return nil, goerrors.ExpectedTokenError(
				"OF after AS",
				p.currentToken.Token.Value,
				p.currentLocation(),
				"",
			)
		}
		p.advance()
		expr, txn, err := p.parseTemporalPoint()
		if err != nil {
			return nil, err
		}
		clause.Type = ast.SystemTimeAsOf
		clause.Point, clause.PointTransaction = expr, txn
	case "BETWEEN":
		p.advance()
		// Use parsePrimaryExpression to avoid consuming AND as a binary logical operator.
		start, startTxn, err := p.parseTemporalPoint()
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(p.currentToken.Token.Value, "AND") {
			return nil, goerrors.ExpectedTokenError(
				"AND in FOR SYSTEM_TIME BETWEEN",
				p.currentToken.Token.Value,
				p.currentLocation(),
				"",
			)
		}
		p.advance()
		end, endTxn, err := p.parseTemporalPoint()
		if err != nil {
			return nil, err
		}
		clause.Type = ast.SystemTimeBetween
		clause.Start, clause.StartTransaction = start, startTxn
		clause.End, clause.EndTransaction = end, endTxn
	case "FROM":
		p.advance()
		start, startTxn, err := p.parseTemporalPoint()
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(p.currentToken.Token.Value, "TO") {
			return nil, goerrors.ExpectedTokenError(
				"TO in FOR SYSTEM_TIME FROM",
				p.currentToken.Token.Value,
				p.currentLocation(),
				"",
			)
		}
		p.advance()
		end, endTxn, err := p.parseTemporalPoint()
		if err != nil {
			return nil, err
		}
		clause.Type = ast.SystemTimeFromTo
		clause.Start, clause.StartTransaction = start, startTxn
		clause.End, clause.EndTransaction = end, endTxn
	case "ALL":
		p.advance()
		clause.Type = ast.SystemTimeAll
	case "CONTAINED":
		// SQL Server: CONTAINED IN (start, end)
		if !p.IsSQLServer() || !strings.EqualFold(p.peekToken().Token.Value, "IN") {
			return nil, p.expectedError("AS OF, BETWEEN, FROM, or ALL after FOR SYSTEM_TIME")
		}
		p.advance() // Consume CONTAINED
		p.advance() // Consume IN
		if !p.isType(models.TokenTypeLParen) {
			return nil, p.expectedError("( after CONTAINED IN")
		}
		p.advance() // Consume (
		start, err := p.parseTemporalPointExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeComma) {
			return nil, p.expectedError(", in CONTAINED IN")
		}
		p.advance() // Consume ,
		end, err := p.parseTemporalPointExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after CONTAINED IN")
		}
		p.advance() // Consume )
		clause.Type = ast.SystemTimeContainedIn
		clause.Start = start
		clause.End = end
	default:
		return nil, goerrors.ExpectedTokenError(
			"AS OF, BETWEEN, FROM, or ALL after FOR SYSTEM_TIME",
			word,
			p.currentLocation(),
			"",
		)
	}
	return clause, nil
}

// parseTemporalPoint parses one FOR SYSTEM_TIME point: [TRANSACTION] expr.
// The expression is a full arithmetic expression (NOW() - INTERVAL 1 DAY)
// that stops before AND / TO, so BETWEEN a AND b and FROM a TO b keep their
// separators. txn reports MariaDB's TRANSACTION keyword (a transaction id
// instead of a timestamp).
func (p *Parser) parseTemporalPoint() (ast.Expression, bool, error) {
	txn := false
	if p.isUnquotedWord("TRANSACTION") && p.isMariaDB() {
		txn = true
		p.advance() // TRANSACTION
	}
	point, err := p.parseTemporalPointExpression()
	if err != nil {
		return nil, false, err
	}
	if txn {
		// A transaction id is a plain number or expression, not a typed literal.
		return point, true, nil
	}
	return point, false, nil
}

// parseTemporalPointExpression parses a temporal point expression for FOR SYSTEM_TIME clauses.
// Handles typed string literals like TIMESTAMP '2024-01-01' and DATE '2024-01-01',
// as well as plain string literals and other primary expressions.
func (p *Parser) parseTemporalPointExpression() (ast.Expression, error) {
	// Handle TIMESTAMP 'str', DATE 'str', TIME 'str' typed literals.
	word := strings.ToUpper(p.currentToken.Token.Value)
	if word == "TIMESTAMP" || word == "DATE" || word == "TIME" {
		typeKeyword := p.currentToken.Token.Value
		p.advance()
		if !p.isStringLiteral() {
			return nil, goerrors.ExpectedTokenError(
				fmt.Sprintf("string literal after %s", typeKeyword),
				p.currentToken.Token.Value,
				p.currentLocation(),
				"",
			)
		}
		// The tokenizer strips surrounding single quotes from string literal tokens,
		// so p.currentToken.Token.Value is the raw string content (e.g. "2023-01-01 00:00:00").
		// We reconstruct the canonical form: TYPE 'value'.
		value := typeKeyword + " '" + p.currentToken.Token.Value + "'"
		p.advance()
		return p.parseAdditiveTail(&ast.LiteralValue{Value: value, Type: "timestamp"})
	}
	// Fall back to an arithmetic expression (plain string literals, numbers,
	// identifiers, NOW() - INTERVAL 1 DAY).
	return p.parseAdditiveExpression()
}

// parseConnectByCondition parses the condition expression for CONNECT BY with
// the general expression grammar (arithmetic, ||, AND/OR/NOT, function calls,
// IN, BETWEEN, ...). PRIOR is a prefix operator that binds to its operand:
//
//	CONNECT BY PRIOR id = parent_id
//	CONNECT BY PRIOR id = parent_id + 1        ((PRIOR id) = (parent_id + 1))
//	CONNECT BY PRIOR a + 1 = b                 (((PRIOR a) + 1) = b)
//
// It is modeled as UnaryExpression{Operator: ast.Prior, Expr: <operand>}.
func (p *Parser) parseConnectByCondition() (ast.Expression, error) {
	prev := p.inConnectBy
	p.inConnectBy = true
	defer func() { p.inConnectBy = prev }()
	return p.parseExpression()
}

// parsePeriodDefinition parses: PERIOD FOR name (start_col, end_col)
// The caller positions the parser at the PERIOD keyword; this function advances past it.
func (p *Parser) parsePeriodDefinition() (*ast.PeriodDefinition, error) {
	// current token is PERIOD; advance past it
	p.advance()
	if !strings.EqualFold(p.currentToken.Token.Value, "FOR") {
		return nil, p.expectedError("FOR")
	}
	p.advance()

	// Use parseColumnName so that reserved-keyword period names like SYSTEM_TIME are accepted.
	name := p.parseColumnName()
	if name == nil || name.Name == "" {
		return nil, p.expectedError("period name")
	}

	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance()

	startCol := p.parseIdent()
	if startCol == nil || startCol.Name == "" {
		return nil, p.expectedError("start column name")
	}

	if !p.isType(models.TokenTypeComma) {
		return nil, p.expectedError(",")
	}
	p.advance()

	endCol := p.parseIdent()
	if endCol == nil || endCol.Name == "" {
		return nil, p.expectedError("end column name")
	}

	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance()

	return &ast.PeriodDefinition{Name: name, StartCol: startCol, EndCol: endCol}, nil
}
