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

// Package parser - window.go
// Window function parsing for the SQL parser.
// Includes OVER clause, PARTITION BY, ORDER BY, and frame specifications.

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// SUM(salary) OVER (PARTITION BY dept ORDER BY date ROWS UNBOUNDED PRECEDING) -> window function with frame
func (p *Parser) parseFunctionCallArgs(funcName string, table bool) (*ast.FunctionCall, error) {
	// Expect opening parenthesis
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance() // Consume (
	if p.isType(models.TokenTypeColon) && p.IsSnowflake() && equalsUpper(funcName, "IDENTIFIER") {
		return p.parseCoverageNamedBinding(funcName)
	}

	if p.IsSQLServer() && p.isChangeTableCall(funcName) {
		return p.parseChangeTable(funcName)
	}
	// Parse function arguments
	var distinct bool
	var distinctPos models.Location

	// Check for DISTINCT keyword
	var allQuantifier bool
	if p.isType(models.TokenTypeDistinct) {
		distinct = true
		distinctPos = p.currentLocation()
		p.advance()
		if p.isType(models.TokenTypeAll) && p.mysqlMariaDBDistinctAll(funcName) {
			allQuantifier = true
			p.advance()
		}
	} else if p.isType(models.TokenTypeAll) && p.peekToken().Token.Type != models.TokenTypeRParen &&
		p.peekToken().Token.Type != models.TokenTypeComma && !p.IsSnowflake() && !p.IsBigQuery() &&
		(!p.IsRedshift() || equalsUpper(funcName, "COUNT")) {
		// COUNT(ALL x): the ALL set quantifier, the default, written out.
		// Live PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite and
		// ClickHouse accept it. Redshift documents COUNT(ALL expression)
		// separately from COUNT(*) (#1044).
		allQuantifier = true
		p.advance()
	}

	// Parse arguments if not empty
	var funcCall *ast.FunctionCall
	if form := p.specialFormFor(funcName); form != formNone && !p.isType(models.TokenTypeRParen) {
		// Keyword-introduced arguments: SUBSTRING(s FROM 1 FOR 2), TRIM(BOTH ' ' FROM s), ...
		base := p.exprMark()
		if err := p.parseSpecialFormArgs(form, base); err != nil {
			p.exprDrop(base)
			return nil, err
		}
		funcCall = newFunctionCall(p.exprScratch[base:])
		p.exprDrop(base)
	} else if !p.isType(models.TokenTypeRParen) && !(p.isWord("RETURNING") && p.emptyJSONConstructor(funcName)) {
		// Arguments are collected on the parser's scratch stack and copied once
		// into the call's co-allocated storage (see newFunctionCall). Every
		// error return in the loop drops the stack back to argBase first: a
		// caller that swallows the error and carries on must find the stack as
		// it left it.
		argBase := p.exprMark()
		// A few functions take arguments with their own syntax (CURSOR(SELECT
		// ...), JSON_OBJECT(k VALUE v), XMLTABLE(... COLUMNS ...)); every other
		// call skips those checks.
		quirky := hasQuirkyArgs(funcName)
		for !p.isType(models.TokenTypeOrder) {
			if table && p.dialectTyped == dialect.ClickHouse && p.isSettingsKeyword() {
				if err := p.pushClickHouseFunctionSettings(); err != nil {
					p.exprDrop(argBase)
					return nil, err
				}
				break
			}
			var arg ast.Expression
			var err error
			form := argPlain
			if table && p.duckDB() && p.startsTableOption() {
				form, err = argWhole, p.pushNamedArgument()
			} else if quirky || p.startsSpecialArg() {
				arg, form, err = p.parseSpecialArg(funcName, quirky, argBase)
			}
			if form == argPlain && err == nil {
				arg, err = p.parseExpression()
			}
			if err == nil && form <= argPushed && !p.isType(models.TokenTypeComma) && !p.isType(models.TokenTypeRParen) && p.mayFinishSpecialArg(quirky) {
				arg, err = p.finishSpecialArg(funcName, quirky, form == argPushed, arg)
			}
			if err != nil {
				p.exprDrop(argBase)
				return nil, err
			}
			if form == argLast {
				break
			}
			if form < argPushed {
				p.exprPushOutOfLine(arg)
			}

			// Check for comma or end of arguments
			if p.isType(models.TokenTypeComma) {
				p.advance() // Consume comma
				if p.duckDB() && p.isType(models.TokenTypeRParen) {
					break // f(a, b,)
				}
				continue
			}
			if p.isType(models.TokenTypeRParen) || p.isType(models.TokenTypeOrder) && form != argWhole {
				break
			}
			if form != argWhole && p.IsOracle() && len(p.exprScratch) == argBase+1 && p.isOracleXMLQueryTail(funcName) {
				p.exprDrop(argBase)
				return p.parseOracleXMLQuery(funcName, arg)
			}
			if form == argWhole {
				err = p.expectedError(", or )")
			} else {
				err = p.endArguments(funcName, quirky, arg, argBase)
			}
			if err != nil {
				p.exprDrop(argBase)
				return nil, err
			}
			break
		}
		// The arguments move into the call's own storage now, so no later
		// return has anything to unwind on the scratch stack.
		funcCall = newFunctionCall(p.exprScratch[argBase:])
		p.exprDrop(argBase)
		if distinct && allQuantifier && len(funcCall.Arguments) != 1 {
			return nil, p.expectedError("one expression after DISTINCT ALL")
		}
		if allQuantifier && p.IsRedshift() {
			args := funcCall.Arguments
			if len(args) != 1 || !p.isType(models.TokenTypeRParen) {
				return nil, p.expectedError("one expression in COUNT(ALL ...)")
			}
			_, named := args[0].(*ast.NamedArgument)
			if named || redshiftCountWildcard(args[0]) {
				return nil, p.expectedError("an expression in COUNT(ALL ...)")
			}
		}
	}

	// BigQuery aggregate clauses before ORDER BY:
	// ARRAY_AGG(x {IGNORE | RESPECT} NULLS HAVING {MAX | MIN} y ORDER BY ...).
	var bq *ast.FunctionExtras
	if (p.dialectTyped == dialect.BigQuery || p.duckDB()) && p.isBigQueryAggregateClause() {
		var err error
		if bq, err = p.parseBigQueryAggregateClause(); err != nil {
			return nil, err
		}
	}

	// Parse ORDER BY clause inside aggregate functions (STRING_AGG, ARRAY_AGG, etc.)
	// Syntax: STRING_AGG(name, ', ' ORDER BY name ASC)
	var orderByExprs []ast.OrderByExpression
	if p.isType(models.TokenTypeOrder) && (bq == nil || !p.duckDB()) {
		var err error
		if orderByExprs, err = p.parseCallOrderBy(funcName, false); err != nil {
			return nil, err
		}
		if p.duckDB() && p.isBigQueryAggregateClause() {
			bq = &ast.FunctionExtras{NullsInside: strings.ToUpper(p.currentToken.Token.Value) + " NULLS", NullsAfterOrder: true}
			p.advance() // IGNORE / RESPECT
			p.advance() // NULLS
		}
	}

	// What may stand between the arguments and ')': LIMIT, the JSON clauses
	// and MySQL's SEPARATOR. Ordinary calls end here.
	if !p.isType(models.TokenTypeRParen) {
		if funcCall == nil {
			funcCall = &ast.FunctionCall{}
		}
		if err := p.parseCallTail(funcName, funcCall); err != nil {
			return nil, err
		}
	}

	// Expect closing parenthesis
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance() // Consume )

	// Create function call
	if funcCall == nil {
		funcCall = &ast.FunctionCall{}
	}
	if p.duckDB() {
		for _, arg := range funcCall.Arguments {
			markDuckDBLambda(arg)
		}
	}
	funcCall.Name = funcName
	funcCall.Distinct = distinct
	funcCall.OrderBy = orderByExprs
	if allQuantifier {
		funcCall.EnsureExtras().All = true
	}
	if bq != nil {
		x := funcCall.EnsureExtras()
		x.NullsInside, x.NullsAfterOrder, x.HavingKind, x.Having = bq.NullsInside, bq.NullsAfterOrder, bq.HavingKind, bq.Having
	}

	// ClickHouse parametric aggregates: funcName(params)(args).
	// e.g. quantileTDigest(0.95)(value), topK(10)(name).
	// What we just parsed becomes Parameters; the next paren group is the
	// real arguments. Gated to ClickHouse to avoid false positives.
	// DISTINCT belongs to the argument group only: fn(p)(DISTINCT a) (#605).
	if p.dialect == string(keywords.DialectClickHouse) && p.isType(models.TokenTypeLParen) {
		if err := p.parseClickHouseParametricArgs(funcCall, distinctPos); err != nil {
			return nil, err
		}
	}

	// Oracle KEEP (DENSE_RANK FIRST|LAST ORDER BY ...) aggregate modifier.
	if p.isKeepClause() {
		keep, err := p.parseKeepClause()
		if err != nil {
			return nil, err
		}
		funcCall.EnsureExtras().Keep = keep
	}

	if p.currentToken.Token.Type == models.TokenTypeFrom && len(funcName) == len("NTH_VALUE") && p.coverageNthValueFromAhead(funcName) {
		if err := p.parseCoverageNthValueFrom(funcCall); err != nil {
			return nil, err
		}
	}

	// Check for IGNORE NULLS / RESPECT NULLS (SQL:2016 null treatment).
	// Used by LAG, LEAD, FIRST_VALUE, LAST_VALUE, NTH_VALUE in Snowflake,
	// Oracle, BigQuery, etc. IGNORE arrives as TokenTypeKeyword; RESPECT is
	// not in any keyword list and arrives as TokenTypeIdentifier. NULLS has
	// its own token type.
	if p.peekTypeAt(1) == models.TokenTypeNulls && (p.currentToken.Token.Type == models.TokenTypeKeyword ||
		p.currentToken.Token.Type == models.TokenTypeIdentifier) {
		upper := strings.ToUpper(p.currentToken.Token.Value)
		if upper == "IGNORE" || upper == "RESPECT" {
			funcCall.NullTreatment = upper + " NULLS"
			p.advance() // IGNORE / RESPECT
			p.advance() // NULLS
		}
	}

	// Check for WITHIN GROUP clause (SQL:2003 ordered-set aggregates)
	// Syntax: WITHIN GROUP (ORDER BY expression [ASC|DESC] [NULLS FIRST|LAST])
	// Used with: PERCENTILE_CONT, PERCENTILE_DISC, MODE, LISTAGG, etc.
	if p.isType(models.TokenTypeWithin) {
		var err error
		if funcCall.WithinGroup, err = p.parseWithinGroup(); err != nil {
			return nil, err
		}
	}

	// Check for FILTER clause (SQL:2003 T612)
	// Syntax: FILTER (WHERE condition)
	if p.isType(models.TokenTypeFilter) {
		if err := p.parseFilterClause(funcCall); err != nil {
			return nil, err
		}
	}

	// Check for OVER clause (window function)
	if p.isType(models.TokenTypeOver) {
		p.advance() // Consume OVER

		windowSpec, err := p.parseWindowSpec()
		if err != nil {
			return nil, err
		}
		funcCall.Over = windowSpec
	}

	if p.IsSnowflake() && len(funcName) == len("FILTER") {
		markSnowflakeFilter(funcName, funcCall)
	}
	return funcCall, nil
}

// redshiftCountWildcard checks only the expression owned by COUNT(ALL ...).
// Calls and subqueries have their own rules for *. Use an explicit stack
// because a chain of binary operators can be much deeper than parser nesting.
func redshiftCountWildcard(arg ast.Expression) bool {
	stack := []ast.Node{arg}
	for len(stack) > 0 {
		last := len(stack) - 1
		node := stack[last]
		stack = stack[:last]
		switch n := node.(type) {
		case *ast.Identifier:
			if n.Name == "*" && !n.Quoted {
				return true
			}
		case *ast.FunctionCall, ast.Statement, nil:
			continue
		default:
			stack = append(stack, node.Children()...)
		}
	}
	return false
}

// windowFrameUnitTypes holds the frame units that start a window frame
// clause: ROWS, RANGE and GROUPS.
var windowFrameUnitTypes = newTokenTypeSet(models.TokenTypeRows, models.TokenTypeRange, models.TokenTypeGroups)

// parseWindowSpec parses a window specification (PARTITION BY, ORDER BY, frame clause).
// Supports both inline specs OVER (...) and named window references OVER w (SQL:2003 §7.11).
func (p *Parser) parseWindowSpec() (*ast.WindowSpec, error) {
	// Named window reference: OVER w - bare identifier, no parentheses.
	// This must be checked before the '(' path so that e.g. OVER w is not
	// mistakenly rejected.
	if p.isIdentifier() {
		spec := &ast.WindowSpec{Name: p.currentToken.Token.Value, NameQuote: p.currentNameQuote()}
		p.advance()
		return spec, nil
	}

	// Expect opening parenthesis
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance() // Consume (

	windowSpec := &ast.WindowSpec{}

	// Existing window name refined by this spec: OVER (w ORDER BY z)
	// (SQL:2003 §7.11 <existing window name>). PARTITION, ORDER, ROWS and RANGE
	// have dedicated token types, so a leading identifier can only be a name.
	if p.isIdentifier() {
		windowSpec.BaseWindow = p.currentToken.Token.Value
		windowSpec.BaseWindowQuote = p.currentNameQuote()
		p.advance()
	}

	// Parse PARTITION BY clause
	if p.isType(models.TokenTypePartition) {
		p.advance() // Consume PARTITION
		if !p.isType(models.TokenTypeBy) {
			return nil, p.expectedError("BY after PARTITION")
		}
		p.advance() // Consume BY

		// Parse partition expressions
		for {
			expr, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			windowSpec.PartitionBy = append(windowSpec.PartitionBy, expr)

			if p.isType(models.TokenTypeComma) {
				p.advance() // Consume comma
				if p.duckDB() && (p.isType(models.TokenTypeRParen) || p.isType(models.TokenTypeOrder)) {
					break
				}
			} else {
				break
			}
		}
	}

	// Parse ORDER BY clause
	if p.isType(models.TokenTypeOrder) {
		p.advance() // Consume ORDER
		if !p.isType(models.TokenTypeBy) {
			return nil, p.expectedError("BY after ORDER")
		}
		p.advance() // Consume BY

		// Parse order expressions
		for {
			expr, err := p.parseExpression()
			if err != nil {
				return nil, err
			}

			// Create OrderByExpression with defaults
			orderByExpr := ast.OrderByExpression{
				Expression: expr,
				Ascending:  true, // Default to ASC
				NullsFirst: nil,  // Default behavior (database-specific)
			}

			// Check for ASC/DESC after the expression
			if p.isType(models.TokenTypeAsc) {
				orderByExpr.ExplicitAsc = p.duckDB()
				p.advance() // Consume ASC
			} else if p.isType(models.TokenTypeDesc) {
				orderByExpr.Ascending = false
				p.advance() // Consume DESC
			}

			// Check for NULLS FIRST/LAST
			nullsFirst, err := p.parseNullsClause()
			if err != nil {
				return nil, err
			}
			orderByExpr.NullsFirst = nullsFirst

			windowSpec.OrderBy = append(windowSpec.OrderBy, orderByExpr)

			if p.isType(models.TokenTypeComma) {
				p.advance() // Consume comma
				if p.duckDB() && p.isType(models.TokenTypeRParen) {
					break
				}
			} else {
				break
			}
		}
	}

	// Parse frame clause (ROWS/RANGE/GROUPS with bounds)
	if windowFrameUnitTypes.has(p.currentToken.Token.Type) {
		frameType := p.currentToken.Token.Value
		p.advance() // Consume ROWS/RANGE/GROUPS

		frameClause, err := p.parseWindowFrame(frameType)
		if err != nil {
			return nil, err
		}
		windowSpec.FrameClause = frameClause
	}

	// Expect closing parenthesis
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance() // Consume )

	return windowSpec, nil
}

// parseWindowFrame parses a window frame clause
func (p *Parser) parseWindowFrame(frameType string) (*ast.WindowFrame, error) {
	frame := &ast.WindowFrame{
		Type: frameType,
	}

	// Parse frame bounds
	if p.isType(models.TokenTypeBetween) {
		p.advance() // Consume BETWEEN

		// Parse start bound
		startBound, err := p.parseFrameBound()
		if err != nil {
			return nil, err
		}
		frame.Start = *startBound

		// Expect AND
		if !p.isType(models.TokenTypeAnd) {
			return nil, p.expectedError("AND")
		}
		p.advance() // Consume AND

		// Parse end bound
		endBound, err := p.parseFrameBound()
		if err != nil {
			return nil, err
		}
		frame.End = endBound
	} else {
		// Single bound (implies CURRENT ROW as end)
		startBound, err := p.parseFrameBound()
		if err != nil {
			return nil, err
		}
		frame.Start = *startBound
		// End is nil for single bound
	}

	// Optional frame exclusion (SQL:2011)
	if p.isType(models.TokenTypeExclude) {
		excl, err := p.parseFrameExclusion()
		if err != nil {
			return nil, err
		}
		frame.Exclude = excl
	}

	return frame, nil
}

// parseFrameExclusion parses the SQL:2011 frame exclusion that may follow the
// frame bounds and returns its canonical upper-case text:
//
//	EXCLUDE CURRENT ROW | EXCLUDE GROUP | EXCLUDE TIES | EXCLUDE NO OTHERS
//
// The current token must be EXCLUDE.
func (p *Parser) parseFrameExclusion() (string, error) {
	p.advance() // Consume EXCLUDE

	switch {
	case p.isType(models.TokenTypeCurrent):
		p.advance() // Consume CURRENT
		if !p.isType(models.TokenTypeRow) {
			return "", p.expectedError("ROW after EXCLUDE CURRENT")
		}
		p.advance() // Consume ROW
		return "CURRENT ROW", nil
	case p.isType(models.TokenTypeGroup):
		p.advance() // Consume GROUP
		return "GROUP", nil
	case p.isType(models.TokenTypeTies):
		p.advance() // Consume TIES
		return "TIES", nil
	case p.isType(models.TokenTypeIdentifier) && equalsUpper(p.currentToken.Token.Value, "NO"):
		p.advance() // Consume NO
		if !p.isType(models.TokenTypeIdentifier) || !equalsUpper(p.currentToken.Token.Value, "OTHERS") {
			return "", p.expectedError("OTHERS after EXCLUDE NO")
		}
		p.advance() // Consume OTHERS
		return "NO OTHERS", nil
	default:
		return "", p.expectedError("CURRENT ROW, GROUP, TIES or NO OTHERS after EXCLUDE")
	}
}

// parseFrameBound parses a window frame bound
func (p *Parser) parseFrameBound() (*ast.WindowFrameBound, error) {
	bound := &ast.WindowFrameBound{}

	if p.isType(models.TokenTypeUnbounded) {
		p.advance() // Consume UNBOUNDED
		if p.isType(models.TokenTypePreceding) {
			bound.Type = "UNBOUNDED PRECEDING"
			p.advance() // Consume PRECEDING
		} else if p.isType(models.TokenTypeFollowing) {
			bound.Type = "UNBOUNDED FOLLOWING"
			p.advance() // Consume FOLLOWING
		} else {
			return nil, p.expectedError("PRECEDING or FOLLOWING after UNBOUNDED")
		}
	} else if p.isType(models.TokenTypeCurrent) {
		p.advance() // Consume CURRENT
		if !p.isType(models.TokenTypeRow) {
			return nil, p.expectedError("ROW after CURRENT")
		}
		bound.Type = "CURRENT ROW"
		p.advance() // Consume ROW
	} else {
		// Numeric bound
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		bound.Value = expr

		if p.isType(models.TokenTypePreceding) {
			bound.Type = "PRECEDING"
			p.advance() // Consume PRECEDING
		} else if p.isType(models.TokenTypeFollowing) {
			bound.Type = "FOLLOWING"
			p.advance() // Consume FOLLOWING
		} else {
			return nil, p.expectedError("PRECEDING or FOLLOWING after numeric value")
		}
	}

	return bound, nil
}

// parseNullsClause parses the optional NULLS FIRST/LAST clause in ORDER BY expressions.
// Returns a pointer to bool indicating null ordering: true for NULLS FIRST, false for NULLS LAST, nil if not specified.
func (p *Parser) parseNullsClause() (*bool, error) {
	if p.isType(models.TokenTypeNulls) {
		p.advance() // Consume NULLS
		if p.isType(models.TokenTypeFirst) {
			t := true
			p.advance() // Consume FIRST
			return &t, nil
		} else if p.isType(models.TokenTypeLast) {
			f := false
			p.advance() // Consume LAST
			return &f, nil
		} else {
			return nil, p.expectedError("FIRST or LAST after NULLS")
		}
	}
	return nil, nil
}

// parseGroupingExpressionList parses a parenthesized, comma-separated list of expressions

// isOpenRowsetBulk reports whether the current tokens are the BULK 'file' that
// starts the arguments of a SQL Server OPENROWSET call named funcName.
func (p *Parser) isOpenRowsetBulk(funcName string) bool {
	if !p.IsSQLServer() || !p.isUnquotedWord("BULK") || !equalsUpper(funcName, "OPENROWSET") {
		return false
	}
	t := p.peekToken().Token.Type
	return t == models.TokenTypeString || t == models.TokenTypeSingleQuotedString
}

// isBareSubqueryArg reports whether the current token starts the query that
// is the argument of Oracle CURSOR/MULTISET or ClickHouse view.
func (p *Parser) isBareSubqueryArg(funcName string) bool {
	if p.IsClickHouse() && equalsUpper(funcName, "VIEW") {
		return p.isAnyType(models.TokenTypeSelect, models.TokenTypeWith)
	}
	if !p.IsOracle() || !p.isAnyType(models.TokenTypeSelect, models.TokenTypeWith) {
		return false
	}
	return equalsUpper(funcName, "CURSOR") || equalsUpper(funcName, "MULTISET")
}

// isJSONObjectFunc reports whether funcName is a JSON_OBJECT / JSON_OBJECTAGG
// call whose arguments may use the KEY ... VALUE ... and name: value forms.
func (p *Parser) isJSONObjectFunc(funcName string) bool {
	if !p.dialectAllows(dialect.Oracle, dialect.SQLServer, dialect.PostgreSQL) {
		return false
	}
	return equalsUpper(funcName, "JSON_OBJECT") || equalsUpper(funcName, "JSON_OBJECTAGG")
}

// parseJSONObjectArg parses one argument of JSON_OBJECT: a plain expression,
// or a pair written [KEY] name VALUE value or name : value.
func (p *Parser) parseJSONObjectArg() (ast.Expression, error) {
	pos := p.currentLocation()
	keyword := false
	if p.isUnquotedWord("KEY") {
		switch p.peekToken().Token.Type {
		case models.TokenTypeComma, models.TokenTypeRParen, models.TokenTypeColon, models.TokenTypePeriod, models.TokenTypeLParen:
		default:
			keyword = !p.peekValueIs(1, "VALUE")
		}
	}
	if keyword {
		p.advance() // Consume KEY
	}
	key, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	colon := false
	switch {
	case p.isUnquotedWord("VALUE"):
		p.advance() // Consume VALUE
	case p.isType(models.TokenTypeColon):
		colon = true
		p.advance() // Consume :
	default:
		if keyword {
			return nil, p.expectedError("VALUE or : after the JSON_OBJECT key")
		}
		return key, nil
	}
	value, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	return &ast.JSONObjectEntry{Key: key, Value: value, KeyKeyword: keyword, Colon: colon, Pos: pos}, nil
}

// isXMLNamedArgFunc reports whether funcName is an SQL/XML constructor whose
// arguments are named with AS: XMLATTRIBUTES(a AS "x"), XMLFOREST(a AS x).
func isXMLNamedArgFunc(funcName string) bool {
	return equalsUpper(funcName, "XMLATTRIBUTES") || equalsUpper(funcName, "XMLFOREST")
}

// hasQuirkyArgs reports whether funcName is one of the functions whose
// arguments have syntax of their own: VIEW, CURSOR, MULTISET, XMLTABLE, XMLFOREST,
// XMLELEMENT, OPENROWSET, JSON_TABLE, JSON_OBJECT, XMLATTRIBUTES and
// JSON_OBJECTAGG. It
// looks at the name length first so ordinary calls pay almost nothing.
func hasQuirkyArgs(funcName string) bool {
	if len(funcName) >= 4 && funcName[0]|32 == 'j' {
		return jsonFunctionArgs(funcName)
	}
	switch len(funcName) {
	case 4:
		return equalsUpper(funcName, "VIEW")
	case 6:
		return equalsUpper(funcName, "CURSOR") || equalsUpper(funcName, "STRUCT")
	case 8:
		return equalsUpper(funcName, "MULTISET") || equalsUpper(funcName, "XMLTABLE")
	case 9:
		return equalsUpper(funcName, "XMLFOREST")
	case 10:
		return equalsUpper(funcName, "OPENROWSET") ||
			equalsUpper(funcName, "XMLELEMENT")
	case 13:
		return equalsUpper(funcName, "XMLATTRIBUTES") || equalsUpper(funcName, "VECTOR_SEARCH")
	}
	return false
}

// isBigQueryRelationArg reports whether the current token starts a BigQuery
// MODEL name or TABLE name argument of a table-valued function such as
// ML.PREDICT(MODEL m, TABLE t).
func (p *Parser) isBigQueryRelationArg() bool {
	if !p.isUnquotedWord("MODEL") && !p.isType(models.TokenTypeTable) {
		return false
	}
	switch p.peekTypeAt(1) {
	case models.TokenTypeIdentifier, models.TokenTypeDoubleQuotedString:
		return true
	}
	return false
}

// isBigQueryAggregateClause reports whether the current token starts a
// BigQuery aggregate clause that follows the arguments: {IGNORE | RESPECT}
// NULLS or HAVING {MAX | MIN}.
func (p *Parser) isBigQueryAggregateClause() bool {
	if p.dialectTyped != dialect.BigQuery && !p.duckDB() {
		return false
	}
	if p.isType(models.TokenTypeHaving) {
		return !p.duckDB()
	}
	if p.peekTypeAt(1) != models.TokenTypeNulls {
		return false
	}
	w := p.currentToken.Token.Value
	return strings.EqualFold(w, "IGNORE") || strings.EqualFold(w, "RESPECT")
}

// isXMLElementNameArg reports whether the first argument of funcName is the
// element name of an SQL/XML XMLELEMENT call: NAME foo (PostgreSQL, Oracle,
// generic) or, in Oracle, [NO]ENTITYESCAPING, EVALNAME expr or a bare name.
func (p *Parser) isXMLElementNameArg(funcName string) bool {
	if !equalsUpper(funcName, "XMLELEMENT") || !p.dialectAllows(dialect.PostgreSQL, dialect.Oracle, dialect.Generic) {
		return false
	}
	switch {
	case p.isUnquotedWord("NAME"):
		next := p.peekToken().Token.Type
		return next != models.TokenTypeComma && next != models.TokenTypeRParen
	case p.dialectTyped != dialect.Oracle:
		return false
	case p.isUnquotedWord("ENTITYESCAPING") || p.isUnquotedWord("NOENTITYESCAPING") || p.isUnquotedWord("EVALNAME"):
		return true
	}
	// Oracle XMLELEMENT(foo, ...) / XMLELEMENT("foo", ...): a bare name.
	next := p.peekToken().Token.Type
	return (p.isIdentifier() || p.isQuotedIdentifierToken() && p.isWordToken()) &&
		(next == models.TokenTypeComma || next == models.TokenTypeRParen)
}

// parseXMLElementName parses the element name that opens XMLELEMENT: NAME
// name, Oracle's [ENTITYESCAPING | NOENTITYESCAPING] [NAME] name and
// EVALNAME expr. The name is a KeywordArgument with Keyword NAME (an Oracle
// bare name is written with NAME, which Oracle reads the same way) holding
// the name as an Identifier; EVALNAME holds its expression.
func (p *Parser) parseXMLElementName() (ast.Expression, error) {
	ka := &ast.KeywordArgument{Pos: p.currentLocation()}
	escaping := ""
	if p.isUnquotedWord("ENTITYESCAPING") || p.isUnquotedWord("NOENTITYESCAPING") {
		escaping = strings.ToUpper(p.currentToken.Token.Value) + " "
		p.advance()
	}
	if p.isUnquotedWord("EVALNAME") && p.dialectTyped == dialect.Oracle {
		p.advance() // Consume EVALNAME
		value, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		ka.Keyword, ka.Value = escaping+"EVALNAME", value
		return ka, nil
	}
	keyword := escaping + "NAME"
	if p.isUnquotedWord("NAME") {
		next := p.peekToken().Token.Type
		if next != models.TokenTypeComma && next != models.TokenTypeRParen {
			p.advance() // Consume NAME
		} else {
			keyword = strings.TrimSpace(escaping) // a column called name
		}
	} else {
		keyword = strings.TrimSpace(escaping) // Oracle: NAME is optional
	}
	name := p.parseColumnName()
	if name == nil {
		return nil, p.expectedError("XML element name")
	}
	if keyword == "" {
		return name, nil // written as it was: XMLELEMENT("emp", ...)
	}
	ka.Keyword, ka.Value = keyword, name
	return ka, nil
}

// Co-allocation blocks: a FunctionCall and its argument array in one object.
// Most calls take one or two arguments (COUNT(*), SUM(x), COALESCE(a, b)).
// The blocks are 200, 216 and 232 bytes (size classes 208, 224 and 240);
// TestCoallocBlockSizes pins them. As with the SELECT blocks (select.go), a
// caller that keeps only a call's Arguments slice pins the whole block.
type functionCall1 struct {
	fc ast.FunctionCall
	a  [1]ast.Expression
}

type functionCall2 struct {
	fc ast.FunctionCall
	a  [2]ast.Expression
}

type functionCall3 struct {
	fc ast.FunctionCall
	a  [3]ast.Expression
}

// newFunctionCall returns a FunctionCall whose Arguments is a copy of args
// with len == cap. Up to three arguments live in the same allocation as the
// call; a call with no arguments has a nil Arguments slice.
func newFunctionCall(args []ast.Expression) *ast.FunctionCall {
	switch len(args) {
	case 0:
		return &ast.FunctionCall{}
	case 1:
		b := &functionCall1{}
		b.a[0] = args[0]
		b.fc.Arguments = b.a[:1:1]
		return &b.fc
	case 2:
		b := &functionCall2{}
		b.a[0], b.a[1] = args[0], args[1]
		b.fc.Arguments = b.a[:2:2]
		return &b.fc
	case 3:
		b := &functionCall3{}
		b.a[0], b.a[1], b.a[2] = args[0], args[1], args[2]
		b.fc.Arguments = b.a[:3:3]
		return &b.fc
	}
	fc := &ast.FunctionCall{Arguments: make([]ast.Expression, len(args))}
	copy(fc.Arguments, args)
	return fc
}
