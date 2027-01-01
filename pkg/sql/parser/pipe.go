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

// Package parser - pipe.go
// Queries that start with FROM: BigQuery pipe queries (FROM t |> WHERE ...)
// and ClickHouse FROM t SELECT ....

package parser

import (
	"strings"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// isFromQueryStart reports whether the current token is a FROM that starts a
// query, which BigQuery, ClickHouse and DuckDB accept, or another word that
// starts one in DuckDB (see isDuckDBQueryWord).
func (p *Parser) isFromQueryStart() bool {
	return p.duckDB() && p.isDuckDBQueryWord() || p.currentToken.Token.Type == models.TokenTypeFrom && p.fromQueryAllowed()
}

// fromQueryAllowed reports whether a query of the dialect may start with FROM.
func (p *Parser) fromQueryAllowed() bool {
	return p.duckDB() || p.dialectTyped.SupportsPipeQueries()
}

// isSubqueryStart reports whether the current token starts a query other than
// a parenthesized one or VALUES: SELECT, WITH, or a FROM that may start one.
func (p *Parser) isSubqueryStart() bool {
	t := p.currentToken.Token.Type
	return t == models.TokenTypeSelect || t == models.TokenTypeWith || p.isFromQueryStart() ||
		t == models.TokenTypeTable && p.dialectTyped.SupportsTableQuery(false)
}

// isSubqueryStartType is isSubqueryStart for the type of a token further ahead.
func (p *Parser) isSubqueryStartType(t models.TokenType) bool {
	return t == models.TokenTypeSelect || t == models.TokenTypeWith ||
		t == models.TokenTypeFrom && p.fromQueryAllowed() ||
		t == models.TokenTypeTable && p.dialectTyped.SupportsTableQuery(false)
}

// parseFromQuery parses a query that starts with FROM; isFromQueryStart holds.
func (p *Parser) parseFromQuery() (ast.Statement, error) {
	if p.duckDB() {
		return p.parseDuckDBQuery()
	}
	if p.dialectTyped == dialect.ClickHouse {
		return p.parseFromFirstSelect()
	}
	q := &ast.PipeQuery{Pos: p.currentLocation()}
	var err error
	if _, q.From, q.Joins, err = p.parseFromClause(nil, false); err != nil {
		return nil, err
	}
	if p.isType(models.TokenTypeSelect) {
		// FROM t SELECT a is ClickHouse; do not read it as two statements.
		return nil, p.expectedError("|> or the end of the query")
	}
	return q, p.parsePipeOperators(q)
}

// fromFirstClause is a FROM clause read before its SELECT.
type fromFirstClause struct {
	tableName string
	tables    []ast.TableReference
	joins     []ast.JoinClause
}

// parseFromFirstSelect parses ClickHouse FROM t SELECT a [WHERE ...]; the
// current token is FROM.
func (p *Parser) parseFromFirstSelect() (ast.Statement, error) {
	pos := p.currentLocation()
	from := &fromFirstClause{}
	var err error
	if from.tableName, from.tables, from.joins, err = p.parseFromClause(nil, false); err != nil {
		return nil, err
	}
	if !p.isType(models.TokenTypeSelect) {
		return p.parseClickHouseFromPipe(from, pos)
	}
	p.advance() // Consume SELECT
	left, err := p.parseSelectBody(from)
	if err == nil && p.isSettingsKeyword() {
		err = p.finishSelectOperandSettings(left)
	}
	if err != nil {
		return nil, err
	}
	return p.parseSetOperationChain(left, false)
}

// parsePipes returns q, or the pipe query that starts from q when |> follows
// it. The operators apply to the whole query before them, set operations
// included.
func (p *Parser) parsePipes(q ast.Statement) (ast.Statement, error) {
	if !p.isType(models.TokenTypePipeInput) {
		return q, nil
	}
	query, ok := q.(ast.QueryExpression)
	if !ok {
		return nil, p.expectedError("a SELECT query before |>")
	}
	pipe := &ast.PipeQuery{Query: query, Pos: queryPos(q)}
	return pipe, p.parsePipeOperators(pipe)
}

// isAliasedPipeStart reports whether AS name |> follows a parenthesized query:
// (SELECT 1 AS a) AS t |> SELECT t.a.
func (p *Parser) isAliasedPipeStart() bool {
	return p.isType(models.TokenTypeAs) && p.dialectTyped == dialect.BigQuery &&
		p.peekTypeAt(2) == models.TokenTypePipeInput
}

// parseAliasedPipe parses the pipe query that starts with q, a query in
// parentheses, and its alias; the current token is AS.
func (p *Parser) parseAliasedPipe(q ast.Statement) (ast.Statement, error) {
	p.advance() // Consume AS
	if !p.isTableAliasToken() {
		return nil, p.expectedError("alias after AS")
	}
	pipe := &ast.PipeQuery{FromOmitted: true, Pos: queryPos(q), From: make([]ast.TableReference, 1)}
	ref := &pipe.From[0]
	if err := p.setDerivedQuery(ref, q); err != nil {
		return nil, err
	}
	ref.Alias, ref.AliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	return pipe, p.parsePipeOperators(pipe)
}

// queryPos returns the position of the first keyword of q.
func queryPos(q ast.Statement) models.Location {
	for {
		switch s := q.(type) {
		case *ast.SelectStatement:
			return s.Pos
		case *ast.PipeQuery:
			return s.Pos
		case *ast.SetOperation:
			if s.Left == nil {
				return s.Pos
			}
			q = s.Left
		default:
			return models.Location{}
		}
	}
}

// parsePipeOperators parses the |> operators of q.
func (p *Parser) parsePipeOperators(q *ast.PipeQuery) error {
	for p.isType(models.TokenTypePipeInput) {
		op := ast.PipeOperator{Pos: p.currentLocation()}
		p.advance() // Consume |>
		if err := p.parsePipeOperator(&op); err != nil {
			return err
		}
		q.Operators = append(q.Operators, op)
		if !p.atPipeOperatorEnd() {
			return p.expectedError("|> or the end of the query")
		}
	}
	if p.dialectTyped == dialect.ClickHouse {
		return p.parseClickHousePipeTail(q)
	}
	return nil
}

// atPipeOperatorEnd reports whether the current token can follow a complete
// pipe operator. A word there would otherwise read as the start of the next
// statement of a script.
func (p *Parser) atPipeOperatorEnd() bool {
	switch p.currentToken.Token.Type {
	case models.TokenTypePipeInput, models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeRParen:
		return true
	}
	return p.dialectTyped == dialect.ClickHouse && p.isClickHousePipeTail() || p.statementMayEndAt(p.currentPos)
}

func (p *Parser) parsePipeOperator(op *ast.PipeOperator) error {
	if p.dialectTyped == dialect.ClickHouse {
		if handled, err := p.parseClickHousePipeOperator(op); handled {
			return err
		}
	}
	if p.setOperatorPrecedence() != 0 {
		return p.parsePipeSetOperation(op)
	}
	if p.isJoinKeyword() {
		return p.parsePipeJoin(op)
	}
	var err error
	switch p.currentToken.Token.Type {
	case models.TokenTypeSelect:
		return p.parsePipeSelect(op)
	case models.TokenTypeWhere:
		op.Kind = ast.PipeWhere
		op.Condition, err = p.parseWhereClause()
		return err
	case models.TokenTypeDistinct:
		op.Kind = ast.PipeDistinct
		p.advance()
		return nil
	case models.TokenTypeOrder:
		op.Kind = ast.PipeOrderBy
		op.OrderBy, err = p.parseOrderByClause()
		return err
	case models.TokenTypeLimit:
		return p.parsePipeLimit(op)
	case models.TokenTypeWith:
		return p.parsePipeWith(op)
	case models.TokenTypeAs:
		op.Kind = ast.PipeAs
		if p.advance(); !p.isTableAliasToken() {
			return p.expectedError("alias after |> AS")
		}
		op.Alias, op.AliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
		p.advance()
		return nil
	case models.TokenTypeSet:
		op.Kind = ast.PipeSet
		p.advance()
		return p.parsePipeSet(op)
	case models.TokenTypeGroup:
		return goerrors.InvalidSyntaxError(
			"GROUP BY belongs to |> AGGREGATE and is written without its own |>",
			p.currentLocation(), "")
	}
	if p.currentToken.Token.Quote != 0 {
		return p.expectedError("pipe operator after |>")
	}
	switch strings.ToUpper(p.currentToken.Token.Value) {
	case "EXTEND":
		op.Kind = ast.PipeExtend
		return p.parsePipeItems(op)
	case "WINDOW":
		op.Kind = ast.PipeWindow
		return p.parsePipeItems(op)
	case "DROP":
		op.Kind = ast.PipeDrop
		p.advance()
		return p.parsePipeNames(op)
	case "RENAME":
		op.Kind = ast.PipeRename
		p.advance()
		return p.parsePipeNames(op)
	case "AGGREGATE":
		op.Kind = ast.PipeAggregate
		p.advance()
		return p.parsePipeAggregate(op)
	case "CALL":
		return p.parsePipeCall(op)
	case "TABLESAMPLE":
		op.Kind = ast.PipeTableSample
		if op.TableSample, err = p.parseTableSample(); op.TableSample != nil {
			op.TableSample.AfterAlias = false // there is no alias here
		}
		return err
	case "PIVOT":
		op.Kind = ast.PipePivot
		if op.Pivot, err = p.parsePivotClause(); err != nil {
			return err
		}
		return p.parsePipeAlias(op)
	case "UNPIVOT":
		op.Kind = ast.PipeUnpivot
		if op.Unpivot, err = p.parseUnpivotClause(); err != nil {
			return err
		}
		return p.parsePipeAlias(op)
	case "MATCH_RECOGNIZE":
		op.Kind = ast.PipeMatchRecognize
		if op.MatchRecognize, err = p.parseMatchRecognize(); err != nil {
			return err
		}
		return p.parsePipeAlias(op)
	}
	return p.expectedError("pipe operator after |>")
}

// parsePipeAlias parses the optional [AS] alias at the end of an operator.
func (p *Parser) parsePipeAlias(op *ast.PipeOperator) error {
	if p.isType(models.TokenTypeAs) {
		if p.advance(); !p.isTableAliasToken() {
			return p.expectedError("alias after AS")
		}
	} else if !p.isTableAliasToken() || p.atPipeOperatorEnd() {
		return nil
	}
	op.Alias, op.AliasQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	return nil
}

func (p *Parser) parsePipeSelect(op *ast.PipeOperator) error {
	op.Kind = ast.PipeSelect
	p.advance() // Consume SELECT
	var on []ast.Expression
	var err error
	if op.Distinct, _, on, err = p.parseDistinctModifier(); err != nil {
		return err
	}
	if len(on) > 0 {
		return p.expectedError("a column list after DISTINCT")
	}
	op.SelectAs = p.parseSelectShape()
	if op.Expressions, err = p.parseSelectColumnList(); err != nil {
		return err
	}
	if p.isUnquotedWord("WINDOW") {
		var s ast.SelectStatement
		err = p.parseWindowClause(&s)
		op.Windows = s.Windows
	}
	return err
}

// parseSelectShape parses BigQuery AS STRUCT / AS VALUE after SELECT.
func (p *Parser) parseSelectShape() ast.SelectShape {
	if !p.isType(models.TokenTypeAs) || !p.peekValueIs(1, "STRUCT") && !p.peekValueIs(1, "VALUE") {
		return ast.SelectAsNone
	}
	p.advance() // AS
	shape := ast.SelectShapeOf(p.currentToken.Token.Value)
	p.advance()
	return shape
}

func (p *Parser) parsePipeItems(op *ast.PipeOperator) (err error) {
	p.advance() // Consume EXTEND / WINDOW
	op.Expressions, err = p.parseSelectColumnList()
	return err
}

// parsePipeColumn parses a bare column name.
func (p *Parser) parsePipeColumn(after string) (*ast.Identifier, error) {
	if !p.isTableAliasToken() {
		return nil, p.expectedError("column name after " + after)
	}
	id := p.parseColumnName()
	if id == nil || p.isType(models.TokenTypePeriod) {
		return nil, p.expectedError("a column name without a table or field path after " + after)
	}
	return id, nil
}

// nextPipeListItem consumes a comma and reports whether an item follows it: a
// comma may end the list.
func (p *Parser) nextPipeListItem() bool {
	if !p.isType(models.TokenTypeComma) {
		return false
	}
	p.advance()
	return !p.atPipeOperatorEnd() && !p.isType(models.TokenTypeGroup)
}

// parsePipeNames parses the column list of DROP, or the old [AS] new list of
// RENAME.
func (p *Parser) parsePipeNames(op *ast.PipeOperator) error {
	for {
		id, err := p.parsePipeColumn(op.Kind.String())
		if err != nil {
			return err
		}
		if op.Kind == ast.PipeDrop {
			op.Expressions = append(op.Expressions, id)
		} else {
			if p.isType(models.TokenTypeAs) {
				p.advance()
			}
			to, err := p.parsePipeColumn(op.Kind.String())
			if err != nil {
				return err
			}
			op.Expressions = append(op.Expressions, &ast.AliasedExpression{Expr: id, Alias: to.Name, AliasQuote: to.Quotes})
		}
		if !p.nextPipeListItem() {
			return nil
		}
	}
}

func (p *Parser) parsePipeSet(op *ast.PipeOperator) error {
	for {
		id, err := p.parsePipeColumn("SET")
		if err != nil {
			return err
		}
		if !p.isType(models.TokenTypeEq) {
			return p.expectedError("= after the column name")
		}
		p.advance()
		value, err := p.parseExpression()
		if err != nil {
			return err
		}
		op.Assignments = append(op.Assignments, ast.UpdateExpression{Column: id, Value: value})
		if !p.nextPipeListItem() {
			return nil
		}
	}
}

func (p *Parser) parsePipeAggregate(op *ast.PipeOperator) error {
	if !p.isType(models.TokenTypeGroup) {
		for {
			it, err := p.parsePipeItem(false)
			if err != nil {
				return err
			}
			op.Aggregates = append(op.Aggregates, it)
			if !p.nextPipeListItem() {
				break
			}
		}
	}
	if !p.isType(models.TokenTypeGroup) {
		return nil
	}
	p.advance() // Consume GROUP
	if p.isType(models.TokenTypeAnd) {
		if p.advance(); !p.isType(models.TokenTypeOrder) {
			return p.expectedError("ORDER BY after GROUP AND")
		}
		p.advance()
		op.GroupAndOrder = true
	}
	if !p.isType(models.TokenTypeBy) {
		return p.expectedError("BY")
	}
	p.advance()
	if p.dialectTyped == dialect.ClickHouse && p.matchType(models.TokenTypeAll) {
		op.GroupByAll = true
		return nil
	}
	for {
		it, err := p.parsePipeItem(true)
		if err != nil {
			return err
		}
		op.GroupBy = append(op.GroupBy, it)
		if !p.nextPipeListItem() {
			return nil
		}
	}
}

// parsePipeItem parses expr [[AS] alias] [ASC | DESC] [NULLS FIRST | LAST],
// an item of AGGREGATE or, when grouping, of its GROUP BY.
func (p *Parser) parsePipeItem(grouping bool) (ast.PipeItem, error) {
	var it ast.PipeItem
	var err error
	switch {
	case grouping && p.isType(models.TokenTypeRollup):
		it.Expression, err = p.parseRollup()
		return it, err
	case grouping && p.isType(models.TokenTypeCube):
		it.Expression, err = p.parseCube()
		return it, err
	case grouping && p.isGroupingSetsStart():
		it.Expression, err = p.parseGroupingSets()
		return it, err
	case grouping && p.isType(models.TokenTypeLParen) && p.peekToken().Token.Type == models.TokenTypeRParen:
		p.advance()
		p.advance()
		it.Expression = &ast.TupleExpression{}
		return it, nil
	}
	if it.Expression, err = p.parseExpression(); err != nil {
		return it, err
	}
	bare := false
	if p.isType(models.TokenTypeAs) {
		if p.advance(); !p.isAliasAfterAS() {
			return it, p.expectedError("alias name after AS")
		}
	} else {
		bare = true
	}
	if !bare || p.canBeAlias() {
		it.Expression = &ast.AliasedExpression{
			Expr: it.Expression, Alias: p.currentToken.Token.Value,
			AliasQuote: p.aliasNameQuote(), AliasBare: bare && p.aliasKeepsAS(),
		}
		p.advance()
	}
	if p.isType(models.TokenTypeAsc) {
		it.Order = ast.PipeItemAscending
		p.advance()
	} else if p.isType(models.TokenTypeDesc) {
		it.Order = ast.PipeItemDescending
		p.advance()
	}
	it.NullsFirst, err = p.parseNullsClause()
	return it, err
}

func (p *Parser) parsePipeLimit(op *ast.PipeOperator) error {
	op.Kind = ast.PipeLimit
	p.advance() // Consume LIMIT
	var err error
	if op.Limit, err = p.parseExpression(); err != nil || !p.isType(models.TokenTypeOffset) {
		return err
	}
	p.advance() // Consume OFFSET
	op.Offset, err = p.parseExpression()
	return err
}

func (p *Parser) parsePipeJoin(op *ast.PipeOperator) error {
	op.Kind = ast.PipeJoin
	joins, err := p.parseJoinClauses(ast.TableReference{}, nil)
	if err != nil {
		return err
	}
	if len(joins) == 0 {
		return p.expectedError("JOIN after |>")
	}
	if len(joins) > 1 {
		if p.dialectTyped != dialect.ClickHouse {
			return goerrors.ExpectedTokenError("|> before the next JOIN", "JOIN", joins[1].Pos, "")
		}
		op.MoreJoins = joins[1:]
	}
	op.Join = &joins[0]
	return nil
}

func (p *Parser) parsePipeCall(op *ast.PipeOperator) error {
	op.Kind = ast.PipeCall
	p.advance() // Consume CALL
	ref, err := p.parseFromTableReference()
	if err != nil {
		return err
	}
	if ref.TableFunc == nil || ref.Modifiers != nil || ref.Pivot != nil || ref.Unpivot != nil {
		return p.expectedError("a table function call after |> CALL")
	}
	op.Call, op.Alias, op.AliasQuote = ref.TableFunc, ref.Alias, ref.AliasQuote
	return nil
}

func (p *Parser) parsePipeWith(op *ast.PipeOperator) error {
	op.Kind = ast.PipeWith
	op.With = &ast.WithClause{Pos: p.currentLocation()}
	p.advance() // Consume WITH
	if p.isType(models.TokenTypeRecursive) {
		op.With.Recursive = true
		p.advance()
	}
	for {
		cte, err := p.parseCommonTableExpr()
		if err != nil {
			return err
		}
		op.With.CTEs = append(op.With.CTEs, cte)
		if !p.nextPipeListItem() {
			return nil
		}
	}
}

func (p *Parser) parsePipeSetOperation(op *ast.PipeOperator) error {
	op.Kind = ast.PipeSetOperation
	var s ast.SetOperation
	p.parseSetOperationPrefix(&s)
	s.Operator = strings.ToUpper(p.currentToken.Token.Value)
	p.advance()
	switch {
	case p.isType(models.TokenTypeAll):
		s.All = true
	case p.isType(models.TokenTypeDistinct):
		s.Distinct = true
	default:
		return p.expectedError("ALL or DISTINCT after " + s.Operator)
	}
	p.advance()
	if err := p.parseSetColumnMatch(&s); err != nil {
		return err
	}
	op.SetOperation = &ast.PipeSetOperator{
		Operator: s.Operator, All: s.All, Distinct: s.Distinct, ColumnMatch: s.ColumnMatch,
	}
	return p.parsePipeSetQueries(op, s.Operator)
}

func (p *Parser) parsePipeSetQueries(op *ast.PipeOperator, operator string) error {
	for {
		if !p.isType(models.TokenTypeLParen) {
			return p.expectedError("( before the query of " + operator)
		}
		q, err := p.parseParenthesizedQuery("query after " + operator)
		if err != nil {
			return err
		}
		op.Queries = append(op.Queries, q)
		if !p.nextPipeListItem() {
			return nil
		}
	}
}

// setOperationPrefix returns the number of tokens of the INNER, FULL [OUTER]
// or LEFT [OUTER] written before a set operator (BigQuery), 0 when the current
// token starts none.
func (p *Parser) setOperationPrefix() int {
	switch p.currentToken.Token.Type {
	case models.TokenTypeInner, models.TokenTypeFull, models.TokenTypeLeft:
	default:
		return 0
	}
	n := 1
	if p.peekTypeAt(1) == models.TokenTypeOuter && !p.isType(models.TokenTypeInner) {
		n = 2
	}
	switch p.peekTypeAt(n) {
	case models.TokenTypeUnion, models.TokenTypeIntersect, models.TokenTypeExcept:
		return n
	}
	return 0
}

// parseSetOperationPrefix consumes the prefix setOperationPrefix describes.
func (p *Parser) parseSetOperationPrefix(s *ast.SetOperation) {
	n := p.setOperationPrefix()
	if n == 0 {
		return
	}
	s.ColumnMatch = &ast.SetColumnMatch{Outer: n == 2}
	switch p.currentToken.Token.Type {
	case models.TokenTypeInner:
		s.ColumnMatch.Mode = ast.SetColumnsInner
	case models.TokenTypeFull:
		s.ColumnMatch.Mode = ast.SetColumnsFull
	default:
		s.ColumnMatch.Mode = ast.SetColumnsLeft
	}
	p.advanceBy(n)
}

// parseSetColumnMatch parses what may follow a set operator and its
// quantifier:
//
//	BY NAME [ON (a, b)]                       BigQuery; Snowflake without ON
//	[STRICT] CORRESPONDING [BY (a, b)]        BigQuery
func (p *Parser) parseSetColumnMatch(s *ast.SetOperation) error {
	list := models.TokenTypeOn
	m := s.ColumnMatch
	switch {
	case p.isType(models.TokenTypeBy) && p.peekValueIs(1, "NAME"):
		if m == nil {
			m = &ast.SetColumnMatch{}
		}
		m.ByName = true
		p.advanceBy(2)
	case p.dialectTyped == dialect.BigQuery && (p.isUnquotedWord("CORRESPONDING") ||
		p.isUnquotedWord("STRICT") && p.peekValueIs(1, "CORRESPONDING")):
		if m == nil {
			m = &ast.SetColumnMatch{}
		}
		if p.isUnquotedWord("STRICT") {
			m.Strict = true
			p.advance()
		}
		m.Corresponding = true
		list = models.TokenTypeBy
		p.advance()
	case m != nil:
		return p.expectedError("BY NAME or CORRESPONDING after a set operation with INNER, LEFT or FULL")
	default:
		return nil
	}
	s.ColumnMatch = m
	if p.dialectTyped != dialect.BigQuery || !p.isType(list) {
		return nil
	}
	if p.advance(); !p.isType(models.TokenTypeLParen) {
		return p.expectedError("( before the column list")
	}
	p.advance()
	for {
		id, err := p.parsePipeColumn("(")
		if err != nil {
			return err
		}
		m.Columns = append(m.Columns, id)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return p.expectedError(") after the column list")
	}
	p.advance()
	return nil
}
