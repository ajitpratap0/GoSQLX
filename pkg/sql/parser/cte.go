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

// Package parser - cte.go
// Common Table Expression (CTE) parsing with recursive CTE support.

package parser

import (
	"fmt"
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// WITH summary(region, total) AS (SELECT region, SUM(amount) FROM sales GROUP BY region) SELECT * FROM summary
func (p *Parser) parseWithStatement() (ast.Statement, error) {
	withPos := p.currentLocation()
	// Consume WITH
	p.advance()

	// Check for RECURSIVE keyword
	recursive := false
	if p.isType(models.TokenTypeRecursive) {
		recursive = true
		p.advance()
	}

	// Oracle: WITH FUNCTION / PROCEDURE declarations precede the CTE list.
	declarations := ""
	if p.IsOracle() && !recursive {
		var err error
		if declarations, err = p.parseOracleWithDeclarations(); err != nil {
			return nil, err
		}
	}

	var prefix *ast.WithPrefix
	prefixOnly := false
	if p.IsSQLServer() && !recursive && p.isSQLServerWithPrefix() {
		var err error
		if prefix, err = p.parseSQLServerWith(); err != nil {
			return nil, err
		}
		prefixOnly = !p.matchType(models.TokenTypeComma)
	}
	// Parse Common Table Expressions
	ctes := []*ast.CommonTableExpr{}

	for !prefixOnly && (declarations == "" || !p.startsMainStatementAfterWith()) {
		cte, err := p.parseCommonTableExpr()
		if err != nil {
			return nil, goerrors.InvalidCTEError(
				fmt.Sprintf("error parsing CTE definition: %v", err),
				p.currentLocation(),
				"",
			)
		}
		ctes = append(ctes, cte)

		// Check for more CTEs (comma-separated)
		if p.isType(models.TokenTypeComma) {
			p.advance() // Consume comma
			continue
		}
		break
	}

	// Create WITH clause
	withClause := &ast.WithClause{
		Recursive:    recursive,
		CTEs:         ctes,
		Prefix:       prefix,
		Declarations: declarations,
		Pos:          withPos,
	}

	if p.isType(models.TokenTypeValues) && p.IsPostgreSQL() {
		return p.postgresWithValues(withClause)
	}

	// A parenthesized query after the WITH clause: WITH c AS (...) (A UNION B)
	// INTERSECT C. The clause scopes over the whole query expression.
	if p.isType(models.TokenTypeLParen) {
		return p.parseWithParenthesizedQuery(withClause)
	}

	// WITH ... MERGE: PostgreSQL 15+ and SQL Server, and the generic
	// dialect for output that may run on either. Oracle rejects it
	// (ORA-00928), and PostgreSQL rejects WITH RECURSIVE before MERGE.
	if p.isType(models.TokenTypeMerge) && p.withMergeAllowed() {
		if recursive {
			return nil, goerrors.InvalidCTEError(
				"WITH RECURSIVE is not supported before MERGE",
				p.currentLocation(),
				"",
			)
		}
		p.advance() // Consume MERGE
		stmt, err := p.parseMergeStatement()
		if err != nil {
			return nil, goerrors.InvalidCTEError(
				fmt.Sprintf("error parsing statement after WITH clause: %v", err),
				p.currentLocation(),
				"",
			)
		}
		merge, ok := stmt.(*ast.MergeStatement)
		if !ok {
			return nil, goerrors.InvalidCTEError(
				fmt.Sprintf("WITH clause not supported with statement type: %T", stmt),
				p.currentLocation(),
				"",
			)
		}
		merge.With = withClause
		return merge, nil
	}

	// Parse the main statement that follows the WITH clause
	mainStmt, err := p.parseMainStatementAfterWith()
	if err != nil {
		return nil, goerrors.InvalidCTEError(
			fmt.Sprintf("error parsing statement after WITH clause: %v", err),
			p.currentLocation(),
			"",
		)
	}

	// Attach WITH clause to the main statement
	switch stmt := mainStmt.(type) {
	case *ast.SelectStatement:
		stmt.With = withClause
		return stmt, nil
	case *ast.PivotStatement:
		stmt.With = withClause
		return stmt, nil
	case *ast.SetOperation:
		// For set operations, attach WITH to the leftmost SELECT. Chained
		// operators (A UNION B UNION C) nest as ((A UNION B) UNION C), so walk
		// down the Left links to the first operand.
		left := stmt.Left
		for {
			inner, ok := left.(*ast.SetOperation)
			if !ok {
				break
			}
			left = inner.Left
		}
		if leftSelect, ok := left.(*ast.SelectStatement); ok {
			leftSelect.With = withClause
		} else if pivot, ok := left.(*ast.PivotStatement); ok {
			pivot.With = withClause
		}
		return stmt, nil
	case *ast.PipeQuery:
		stmt.With = withClause
		return stmt, nil
	case *ast.InsertStatement:
		stmt.With = withClause
		return stmt, nil
	case *ast.UpdateStatement:
		stmt.With = withClause
		return stmt, nil
	case *ast.DeleteStatement:
		stmt.With = withClause
		return stmt, nil
	default:
		return nil, goerrors.InvalidCTEError(
			fmt.Sprintf("WITH clause not supported with statement type: %T", stmt),
			p.currentLocation(),
			"",
		)
	}
}

// withMergeAllowed reports whether a WITH clause may precede MERGE in the
// parser's dialect: PostgreSQL (15+), SQL Server, and the generic and
// unset dialects. The engines were checked live (PostgreSQL 17, SQL Server,
// Oracle 23ai); the other dialects keep rejecting it.
func (p *Parser) withMergeAllowed() bool {
	return p.pgOperators() || p.IsSQLServer() || p.isGenericOrUnknownDialect()
}

// parseCommonTableExpr parses a single Common Table Expression.
// It handles CTE name, optional column list, AS keyword, and the CTE query in parentheses.
//
// Syntax: cte_name [(column_list)] AS (query)
func (p *Parser) parseCommonTableExpr() (*ast.CommonTableExpr, error) {
	// Check recursion depth to prevent stack overflow in recursive CTEs
	// This is critical since CTEs can call parseStatement which leads back to more CTEs
	p.depth++
	defer func() { p.depth-- }()

	if p.depth > MaxRecursionDepth {
		return nil, goerrors.InvalidCTEError(
			fmt.Sprintf("maximum recursion depth exceeded (%d) - CTE too deeply nested", MaxRecursionDepth),
			p.currentLocation(),
			"",
		)
	}

	// ClickHouse scalar CTE: WITH <expr> AS <name>, ...
	// Detected when the token after WITH is not an identifier, or is an
	// identifier not followed by AS/( (which would be a standard CTE).
	keywordName := p.isClickHouseKeywordCTEName()
	if p.dialectTyped == dialect.ClickHouse && !keywordName &&
		((!p.isIdentifier() && !p.isCTENameStart()) || p.isClickHouseScalarCTE()) {
		scalarExpr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeAs) {
			return nil, p.expectedError("AS after scalar CTE expression")
		}
		p.advance() // Consume AS
		if !p.isIdentifier() {
			return nil, p.expectedError("name after AS in scalar CTE")
		}
		scalarName := p.currentToken.Token.Value
		scalarPos := p.currentLocation()
		scalarQuote := p.currentNameQuote()
		p.advance()
		return &ast.CommonTableExpr{
			Name:       scalarName,
			ScalarExpr: scalarExpr,
			Pos:        scalarPos,
			NameQuote:  scalarQuote,
		}, nil
	}

	// Parse CTE name (supports double-quoted identifiers and keywords
	// used as names: WITH source AS (...), WITH final AS (...))
	if !p.isIdentifier() && !p.isCTENameStart() && !keywordName {
		return nil, p.expectedError("CTE name")
	}
	cteNamePos := p.currentLocation()
	name := p.currentToken.Token.Value
	var nameQuote ast.NameQuote
	if quote := p.currentIdentQuote(); p.nameQuoteRelevant(quote) {
		nameQuote = p.appendNamePartQuoted(0, quote)
	}
	p.advance()

	// Parse optional column list
	var columns []string
	var columnQuotes []ast.NameQuote
	if p.isType(models.TokenTypeLParen) {
		// "name (SELECT ...)" is a CTE missing its AS keyword, not a column
		// list; report the missing AS instead of "expected column name" (#537).
		if next := p.peekToken().Token.Type; next == models.TokenTypeSelect || next == models.TokenTypeWith {
			return nil, p.expectedError("AS")
		}
		p.advance() // Consume (

		for {
			if !p.isIdentifier() && !(p.duckDB() && (p.isDuckDBName() || p.isStringLiteral())) {
				return nil, p.expectedError("column name")
			}
			columnQuotes = nameQuoteList(columnQuotes, len(columns), p.currentNameQuote())
			columns = append(columns, p.currentToken.Token.Value)
			p.advance()

			if p.isType(models.TokenTypeComma) {
				p.advance() // Consume comma
				continue
			}
			break
		}

		if !p.isType(models.TokenTypeRParen) {
			return nil, p.expectedError(")")
		}
		p.advance() // Consume )
	}

	// DuckDB: WITH RECURSIVE t(a, b) USING KEY (a) AS (...)
	var usingKey *ast.CTEUsingKey
	if p.duckDB() && p.isType(models.TokenTypeUsing) && p.peekValueIs(1, "KEY") {
		p.advance() // Consume USING
		p.advance() // Consume KEY
		if !p.isType(models.TokenTypeLParen) {
			return nil, p.expectedError("( after USING KEY")
		}
		p.advance() // Consume (
		keys, _, err := p.parseDuckDBExprList(models.TokenTypeRParen)
		if err != nil {
			return nil, err
		}
		if len(keys) == 0 {
			return nil, p.expectedError("column name in USING KEY")
		}
		usingKey = &ast.CTEUsingKey{Keys: keys}
	}

	// Parse AS keyword
	if !p.isType(models.TokenTypeAs) {
		return nil, p.expectedError("AS")
	}
	p.advance()

	// Parse optional MATERIALIZED / NOT MATERIALIZED
	// Syntax: AS [NOT] MATERIALIZED (query)
	var materialized *bool
	if p.isType(models.TokenTypeNot) {
		p.advance() // Consume NOT
		if !p.isType(models.TokenTypeMaterialized) {
			return nil, p.expectedError("MATERIALIZED after NOT")
		}
		p.advance() // Consume MATERIALIZED
		notMaterialized := false
		materialized = &notMaterialized
	} else if p.isType(models.TokenTypeMaterialized) {
		p.advance() // Consume MATERIALIZED
		isMaterialized := true
		materialized = &isMaterialized
	}

	// Parse the CTE query (must be in parentheses)
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( before CTE query")
	}
	p.advance() // Consume (

	// A CTE body is a nested scope: the INSERT-source RETURNING stop does not
	// apply inside it (#610).
	prevReturning := p.dmlReturning
	p.dmlReturning = false
	defer func() { p.dmlReturning = prevReturning }()

	// Parse the inner statement - handle SELECT with set operations support
	var stmt ast.Statement
	var err error

	if p.duckDB() && p.isDuckDBQueryWord() {
		stmt, err = p.parseDuckDBQuery()
	} else if p.isType(models.TokenTypeSelect) {
		// For SELECT statements, use parseSelectWithSetOperations to support UNION, EXCEPT, INTERSECT
		p.advance() // Consume SELECT
		stmt, err = p.parseSelectWithSetOperations()
	} else if p.isAnyType(models.TokenTypeValues, models.TokenTypeLParen) || p.isFromQueryStart() || p.isClickHouseExplain(p.currentToken.Token.Type) {
		// VALUES body or a parenthesized query expression:
		// WITH c AS (VALUES (1), (2)), WITH c AS ((SELECT 1) UNION SELECT 2)
		stmt, err = p.parseQueryExpression("CTE query")
	} else {
		// For other statement types (INSERT, UPDATE, DELETE, WITH), use parseStatement
		stmt, err = p.parseStatement()
	}

	stmt, err = p.finishNestedQuerySettings(stmt, err)
	if err != nil {
		return nil, goerrors.InvalidCTEError(
			fmt.Sprintf("error parsing CTE subquery: %v", err),
			p.currentLocation(),
			"",
		)
	}

	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after CTE query")
	}
	p.advance() // Consume )

	cte := &ast.CommonTableExpr{
		Name:         name,
		UsingKey:     usingKey,
		Columns:      columns,
		Statement:    stmt,
		Materialized: materialized,
		Pos:          cteNamePos,
		NameQuote:    nameQuote,
		ColumnQuotes: columnQuotes,
	}
	// SQL:1999 SEARCH / CYCLE clauses of a recursive CTE.
	if p.isTokenMatch("SEARCH") || p.isTokenMatch("CYCLE") {
		if err := p.parseCTESearchCycle(cte); err != nil {
			return nil, err
		}
	}
	return cte, nil
}

// isClickHouseKeywordCTEName reports whether the current token is a bare
// FINAL that names a standard ClickHouse CTE (WITH final AS (SELECT ...)):
// FINAL is no alias there because it is a table modifier, but followed by AS
// and the "(" of a query it can only be a CTE name. It only looks ahead.
// The dialect test stays inline, so other dialects make no call.
func (p *Parser) isClickHouseKeywordCTEName() bool {
	return p.dialectTyped == dialect.ClickHouse && p.isClickHouseKeywordCTENameAt()
}

// isClickHouseKeywordCTENameAt is isClickHouseKeywordCTEName past its
// dialect test.
func (p *Parser) isClickHouseKeywordCTENameAt() bool {
	return p.isClickHouseFinalName() &&
		p.peekTypeAt(1) == models.TokenTypeAs && p.peekTypeAt(2) == models.TokenTypeLParen
}

// isClickHouseScalarCTE reports whether a WITH item that starts with a word
// is a ClickHouse scalar CTE (WITH toDate('2024-01-01') AS start, WITH x + 1
// AS y) rather than a standard CTE name [(columns)] AS [MATERIALIZED] (query).
// A standard CTE has "(" after its AS, so the item is a scalar expression
// when the word is followed by something other than AS or "(", or by an AS
// that is not followed by "(", or when a "(" opens a call whose closing ")"
// is followed by AS name instead of by a column list's AS (query). It only
// looks ahead and does not change parser state.
func (p *Parser) isClickHouseScalarCTE() bool {
	toks := p.tokens
	i := p.currentPos + 1
	if i >= len(toks) {
		return false
	}
	isStandardAsTail := func(as int) bool {
		// as is the index of an AS token; a standard CTE continues with
		// [NOT] [MATERIALIZED] "(".
		if as >= len(toks) || toks[as].Token.Type != models.TokenTypeAs {
			return false
		}
		j := as + 1
		if j >= len(toks) {
			return false
		}
		if t := toks[j].Token.Type; t == models.TokenTypeNot || t == models.TokenTypeMaterialized || t == models.TokenTypeLParen {
			return true
		}
		return false
	}
	switch toks[i].Token.Type {
	case models.TokenTypeAs:
		return !isStandardAsTail(i)
	case models.TokenTypeLParen:
		depth := 0
		for j := i; j < len(toks); j++ {
			switch toks[j].Token.Type {
			case models.TokenTypeLParen:
				depth++
			case models.TokenTypeRParen:
				depth--
				if depth == 0 {
					return !isStandardAsTail(j + 1)
				}
			case models.TokenTypeEOF:
				return false
			}
		}
		return false
	}
	// A word followed by an operator, ".", "[" and the like starts an
	// expression; anything that ends or restarts the item keeps the
	// standard CTE path and its error messages.
	switch toks[i].Token.Type {
	case models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeSemicolon, models.TokenTypeEOF,
		models.TokenTypeSelect, models.TokenTypeWith, models.TokenTypeInsert, models.TokenTypeUpdate,
		models.TokenTypeDelete, models.TokenTypeIdentifier:
		return false
	}
	return true
}

// parseMainStatementAfterWith parses the main statement after WITH clause.
// It supports SELECT, INSERT, UPDATE, and DELETE statements, routing them to the appropriate
// parsers while preserving set operation support for SELECT statements.
//
// The DML statement takes the position of its own keyword, as it does without
// a WITH clause (parseStatement) and as a SELECT after WITH does.
func (p *Parser) parseMainStatementAfterWith() (ast.Statement, error) {
	if p.isType(models.TokenTypeSelect) {
		p.advance() // Consume SELECT
		return p.parseSelectWithSetOperations()
	}
	if p.isFromQueryStart() && !(p.duckDB() && isDuckDBShowWord(p.currentToken.Token.Value)) {
		return p.parseFromQuery()
	}
	pos := p.currentLocation()
	var (
		stmt ast.Statement
		err  error
	)
	switch {
	case p.isType(models.TokenTypeInsert):
		p.advance() // Consume INSERT
		stmt, err = p.parseInsertStatement()
	case p.isType(models.TokenTypeUpdate):
		p.advance() // Consume UPDATE
		stmt, err = p.parseUpdateStatement()
	case p.isType(models.TokenTypeDelete):
		p.advance() // Consume DELETE
		stmt, err = p.parseDeleteStatement()
	default:
		return nil, p.expectedError("SELECT, INSERT, UPDATE, or DELETE after WITH")
	}
	if err != nil {
		return nil, err
	}
	switch s := stmt.(type) {
	case *ast.InsertStatement:
		if s.Pos.IsZero() {
			s.Pos = pos
		}
	case *ast.UpdateStatement:
		if s.Pos.IsZero() {
			s.Pos = pos
		}
	case *ast.DeleteStatement:
		if s.Pos.IsZero() {
			s.Pos = pos
		}
	}
	return stmt, nil
}

// parseWithParenthesizedQuery parses the query expression after a WITH clause
// when it starts with "(", as in
//
//	WITH c AS (SELECT 1 AS a) (SELECT a FROM c UNION SELECT a FROM c) INTERSECT SELECT a FROM c
//
// The WITH clause is attached to the first SELECT of the query expression, as
// for an unparenthesized one, and the set operation that owns the
// parenthesized operand records that the clause was written outside the
// parentheses (SetOperation.LeftWithHoisted), so that renderers keep it in
// scope of the other operands. A first SELECT that has a WITH clause of its
// own is rejected.
func (p *Parser) parseWithParenthesizedQuery(with *ast.WithClause) (ast.Statement, error) {
	wrap := func(err error) error {
		return goerrors.InvalidCTEError(
			fmt.Sprintf("error parsing statement after WITH clause: %v", err),
			p.currentLocation(),
			"",
		)
	}
	q, err := p.parseParenthesizedQuery("SELECT after WITH")
	if err != nil {
		return nil, wrap(err)
	}
	stmt, err := p.parseSetOperationChain(q, true)
	if err != nil {
		return nil, wrap(err)
	}

	if q, ok := stmt.(*ast.PipeQuery); ok {
		// WITH c AS (...) (SELECT ...) |> ...: the pipe query takes it.
		if q.Parens > 0 {
			q = &ast.PipeQuery{Query: q, Pos: q.Pos}
		}
		q.With = with
		return q, nil
	}

	// The first SELECT or DuckDB PIVOT of the expression takes the WITH clause.
	var first ast.Statement = stmt
	for {
		op, ok := first.(*ast.SetOperation)
		if !ok || op == nil {
			break
		}
		first = op.Left
	}
	sel, isSelect := first.(*ast.SelectStatement)
	pivot, isPivot := first.(*ast.PivotStatement)
	switch {
	case isSelect && sel != nil && sel.With == nil:
		sel.With = with
	case isPivot && pivot != nil && pivot.With == nil:
		pivot.With = with
	default:
		return nil, goerrors.UnsupportedFeatureError(
			"WITH clause before a parenthesized query that is not a SELECT or already has its own WITH clause",
			p.currentLocation(),
			"",
		)
	}

	// The parentheses enclose the whole query: WITH c AS (...) (A UNION B)
	// ORDER BY x, WITH c AS (...) (SELECT ...).
	switch q := stmt.(type) {
	case *ast.PivotStatement:
		q.WithBeforeParens = true
		return stmt, nil
	case *ast.SetOperation:
		if q.Parens > 0 || q.OuterParens > 0 {
			q.WithBeforeParens = true
			return stmt, nil
		}
	case *ast.SelectStatement:
		if x := q.Extras; x != nil && (x.Parens > 0 || x.OuterParens > 0) {
			x.WithBeforeParens = true
			return stmt, nil
		}
	}

	// The operation whose left operand is the parenthesized query is the
	// outermost one of the left spine that was written with parentheses;
	// levels below it are parenthesized inside that query.
	for cur := stmt; ; {
		op, ok := cur.(*ast.SetOperation)
		if !ok || op == nil {
			break
		}
		if op.LeftParenthesized {
			op.LeftWithHoisted = true
			break
		}
		cur = op.Left
	}
	return stmt, nil
}

// parseOracleWithDeclarations consumes the PL/SQL function and procedure
// declarations that may open an Oracle WITH clause (WITH FUNCTION f(x
// NUMBER) RETURN NUMBER IS BEGIN RETURN x; END; SELECT f(1) FROM dual) and
// returns their text as written. The bodies are not parsed. It returns ""
// when no declaration follows.
func (p *Parser) parseOracleWithDeclarations() (string, error) {
	start := p.currentPos
	for {
		if !p.isDeclarationKeyword() {
			break
		}
		end, ok := p.oracleWithDeclEnd(p.currentPos)
		if !ok {
			return "", p.expectedError("END; to close the WITH declaration")
		}
		p.seek(end)
	}
	if p.currentPos == start {
		return "", nil
	}
	return p.renderTokenRange(start, p.currentPos), nil
}

// isDeclarationKeyword reports whether the current token is an unquoted
// FUNCTION or PROCEDURE. It does not allocate: every Oracle WITH clause
// reaches it, so utilityWord (which upper-cases) would cost an allocation
// per statement.
func (p *Parser) isDeclarationKeyword() bool {
	if p.currentPos >= len(p.tokens) {
		return false
	}
	tok := &p.tokens[p.currentPos]
	if tok.Token.Quote != 0 || isQuotedSpan(tok) {
		return false
	}
	v := tok.Token.Value
	if !strings.EqualFold(v, "FUNCTION") && !strings.EqualFold(v, "PROCEDURE") {
		return false
	}
	// FUNCTION and PROCEDURE are not reserved in Oracle, so they can name a
	// CTE: WITH function AS (...), WITH procedure (c) AS (...). A
	// declaration is followed by the routine name, never by AS or '('.
	if p.currentPos+1 >= len(p.tokens) {
		return false
	}
	next := &p.tokens[p.currentPos+1]
	if next.Token.Type == models.TokenTypeLParen || strings.EqualFold(next.Token.Value, "AS") {
		return false
	}
	return true
}

// startsMainStatementAfterWith reports whether the current token starts the
// statement that follows a WITH clause that holds only declarations.
func (p *Parser) startsMainStatementAfterWith() bool {
	switch p.utilityWord(p.currentPos) {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "VALUES", "TABLE":
		return true
	}
	return p.isType(models.TokenTypeLParen)
}

// oracleWithDeclEnd returns the index after the ';' that ends the WITH
// declaration (FUNCTION | PROCEDURE ... IS ... BEGIN ... END [name];)
// starting at token index i.
func (p *Parser) oracleWithDeclEnd(i int) (int, bool) {
	blk := p.newBlockScan()
	blk.routineHdr = true
	depth := 0
	for ; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeEOF:
			return 0, false
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
		case models.TokenTypeSemicolon:
			if depth == 0 && blk.depth == 0 && blk.closed {
				return i + 1, true
			}
		}
		i = blk.token(p, i)
	}
	return 0, false
}
