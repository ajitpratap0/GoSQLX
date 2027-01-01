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
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseSnowflakeAllByName(a *ast.MergeAction, clause string) (*ast.MergeAction, error) {
	if (a.ActionType == "UPDATE" && clause != "MATCHED") || !p.acceptWords("ALL", "BY", "NAME") {
		return nil, p.expectedError("ALL BY NAME in a matching MERGE action")
	}
	a.AllColumns, a.By = true, "NAME"
	return a, nil
}

func (p *Parser) parseSnowflakeObjectStar(obj *ast.ObjectLiteral) (ast.Expression, error) {
	star := &ast.Identifier{Name: "*", Pos: p.currentLocation()}
	p.advance()
	var err error
	obj.Wildcard = star
	if p.isUnquotedWord("EXCLUDE") {
		obj.Wildcard, err = p.parseStarModifiers(star)
		if err != nil {
			return nil, err
		}
	}
	if !p.isType(models.TokenTypeRBrace) {
		return nil, p.expectedError("} after wildcard")
	}
	p.advance()
	return obj, nil
}

func (p *Parser) snowflakeArgTail(name string, arg ast.Expression) (ast.Expression, error) {
	id, ok := arg.(*ast.Identifier)
	if !ok {
		return arg, nil
	}
	if id.Name == "*" && equalsUpper(name, "OBJECT_CONSTRUCT") && p.isUnquotedWord("EXCLUDE") {
		return p.parseStarModifiers(id)
	}
	if id.Table == "" && (equalsUpper(name, "TRANSFORM") || equalsUpper(name, "FILTER") || equalsUpper(name, "REDUCE")) && (p.isIdentifier() || p.isDataTypeKeyword()) && (p.peekTypeAt(1) == models.TokenTypeArrow || p.peekTypeAt(1) == models.TokenTypeLParen) {
		typ, err := p.parseDataType()
		if err != nil {
			return nil, err
		}
		if !p.isType(models.TokenTypeArrow) {
			return nil, p.expectedError("-> after lambda parameter type")
		}
		return p.parseLambdaBody(&ast.LambdaParameter{Name: id, DataType: typ})
	}
	return arg, nil
}

// finishLambdaParameters is called where a parenthesized expression or tuple
// lacks its closing parenthesis. In Snowflake that may be a lambda's parameter
// list with types, (acc INT, x INT) -> acc + x, where list holds what stands
// before the first type. Anything else is the missing parenthesis.
//
//go:noinline
func (p *Parser) finishLambdaParameters(list ast.Expression, pos models.Location) (ast.Expression, error) {
	missing := p.expectedError(")")
	if !p.IsSnowflake() {
		return nil, missing
	}
	tuple, isList := list.(*ast.TupleExpression)
	last := list
	if isList {
		last = tuple.Expressions[len(tuple.Expressions)-1]
	}
	for {
		id, ok := last.(*ast.Identifier)
		if !ok || id.Table != "" {
			return nil, missing
		}
		if p.isIdentifier() || p.isDataTypeKeyword() {
			typ, err := p.parseDataType()
			if err != nil {
				return nil, missing
			}
			last = &ast.LambdaParameter{Name: id, DataType: typ}
			if isList {
				tuple.Expressions[len(tuple.Expressions)-1] = last
			}
		}
		if !p.isType(models.TokenTypeComma) {
			break
		}
		if !isList {
			tuple, isList = ast.GetTupleExpression(), true
			p.noteExprDraw(tuple)
			tuple.Expressions = append(tuple.Expressions, last)
		}
		p.advance() // Consume comma
		next, err := p.parseExpression()
		if err != nil {
			return nil, missing
		}
		last = next
		tuple.Expressions = append(tuple.Expressions, last)
	}
	if !p.isType(models.TokenTypeRParen) || p.peekTypeAt(1) != models.TokenTypeArrow {
		return nil, missing
	}
	p.advance() // Consume )
	if isList {
		return tuple, nil
	}
	return &ast.ParenthesizedExpression{Expr: last, Pos: pos}, nil
}

func (p *Parser) parseSnowflakeTemplate(s *ast.CreateTableStatement) (*ast.CreateTableStatement, error) {
	p.advance()
	p.advance()
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after USING TEMPLATE")
	}
	p.advance()
	query, err := p.parseSubquery()
	if err != nil {
		return nil, err
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after template query")
	}
	p.advance()
	s.UsingTemplate, s.AsQuery = true, query
	return s, nil
}

func (p *Parser) snowflakeRowAccess() (*ast.PolicyBinding, error) {
	with := p.isUnquotedWord("WITH") && p.peekValueIs(1, "ROW")
	if with {
		p.advance()
	}
	if !p.isUnquotedWord("ROW") {
		return nil, nil
	}
	if !p.peekValueIs(1, "ACCESS") || !p.peekValueIs(2, "POLICY") {
		return nil, p.expectedError("ROW ACCESS POLICY")
	}
	p.advance()
	p.advance()
	p.advance()
	return p.snowflakeBinding(true, with)
}

func (p *Parser) snowflakeBinding(row, with bool) (*ast.PolicyBinding, error) {
	name, q, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, err
	}
	b := &ast.PolicyBinding{Name: name, NameQuote: q, RowAccess: row, With: with}
	if row && !p.isUnquotedWord("ON") {
		return nil, p.expectedError("ON after row access policy")
	}
	if row || p.isUnquotedWord("USING") {
		p.advance()
		b.Columns, b.ColumnQuotes, err = p.parseConstraintColumnListQuoted()
	}
	return b, err
}

func (p *Parser) snowflakeColumnPolicyStart() bool {
	return p.isUnquotedWord("MASKING") && p.peekValueIs(1, "POLICY") || p.isUnquotedWord("TAG") && p.peekTypeAt(1) == models.TokenTypeLParen ||
		p.isUnquotedWord("WITH") && (p.peekValueIs(1, "MASKING") || p.peekValueIs(1, "TAG"))
}

// Table and view tags have the same assignment list as column tags.
func (p *Parser) snowflakeObjectTags() (*ast.ColumnConstraint, error) {
	if !p.isUnquotedWord("TAG") && !(p.isUnquotedWord("WITH") && p.peekValueIs(1, "TAG")) {
		return nil, nil
	}
	c := &ast.ColumnConstraint{}
	if err := p.snowflakeColumnPolicy(c); err != nil {
		return nil, err
	}
	return c, nil
}

func (p *Parser) snowflakeViewColumn(s *ast.CreateViewStatement) error {
	i := len(s.Columns) - 1
	for p.snowflakeColumnPolicyStart() {
		var c ast.ColumnConstraint
		if err := p.snowflakeColumnPolicy(&c); err != nil {
			return err
		}
		if s.ColumnPolicies == nil {
			s.ColumnPolicies = make(map[int][]ast.ColumnConstraint)
		}
		s.ColumnPolicies[i] = append(s.ColumnPolicies[i], c)
	}
	if p.isUnquotedWord("COMMENT") {
		return p.snowflakeViewComment(s)
	}
	return nil
}

func (p *Parser) snowflakeColumnPolicy(c *ast.ColumnConstraint) error {
	with := p.acceptWords("WITH")
	if p.isUnquotedWord("MASKING") {
		p.advance()
		if !p.isUnquotedWord("POLICY") {
			return p.expectedError("POLICY after MASKING")
		}
		p.advance()
		c.Type = "MASKING POLICY"
		if with {
			c.Type = "WITH MASKING POLICY"
		}
		b, err := p.snowflakeBinding(false, with)
		if err != nil {
			return err
		}
		c.Expr = b
		return nil
	}
	p.advance() // TAG
	c.Type = "TAG"
	if with {
		c.Type = "WITH TAG"
	}
	assignments, err := p.parseWarehouseAssignments(true)
	if err != nil {
		return err
	}
	c.Expr = &ast.TupleExpression{Expressions: assignments}
	return nil
}

// parseWarehouseAssignments reads (name = literal, ...) for Snowflake tags
// and Redshift external partitions. Tags require string values.
func (p *Parser) parseWarehouseAssignments(stringsOnly bool) ([]ast.Expression, error) {
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("(")
	}
	p.advance()
	var out []ast.Expression
	for {
		if !p.isIdentifier() {
			return nil, p.expectedError("name")
		}
		lhs, err := p.parseIdentifierPrimary()
		if err != nil {
			return nil, err
		}
		if _, ok := lhs.(*ast.Identifier); !ok || !p.tokenIsEq(p.currentPos) {
			return nil, p.expectedError("name = value")
		}
		pos := p.currentLocation()
		p.advance()
		if !p.isStringLiteral() && (stringsOnly || !p.isType(models.TokenTypeNumber)) {
			return nil, p.expectedError("literal value")
		}
		rhs, err := p.parsePrimaryExpression()
		if err != nil {
			return nil, err
		}
		out = append(out, &ast.BinaryExpression{Left: lhs, Operator: "=", Right: rhs, Pos: pos})
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance()
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	p.advance()
	return out, nil
}

func (p *Parser) snowflakeClusteringAction(op *ast.AlterTableOperation, word string) bool {
	switch {
	case word == "DROP" && p.peekValueIs(1, "CLUSTERING") && p.peekValueIs(2, "KEY"):
		op.Keyword = "DROP CLUSTERING KEY"
		p.advance()
	case (word == "SUSPEND" || word == "RESUME") && p.peekValueIs(1, "RECLUSTER"):
		op.Keyword = word + " RECLUSTER"
	default:
		return false
	}
	p.advance()
	p.advance()
	op.Type = ast.AlterTableOther
	return true
}

func (p *Parser) snowflakeResult(keyword string) (ast.Statement, error) {
	p.advance()
	if !p.isStringLiteral() && !(p.isUnquotedWord("LAST_QUERY_ID") && p.peekTypeAt(1) == models.TokenTypeLParen) {
		return nil, p.expectedError("query id or LAST_QUERY_ID()")
	}
	id, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	d := ast.GetDescribeStatement()
	p.notePooledDraw()
	d.Keyword, d.ObjectKind, d.Source = keyword, "RESULT", id
	return d, nil
}

func (p *Parser) snowflakeComment() (ast.Statement, error) {
	if !p.acceptWords("COMMENT", "IF", "EXISTS", "ON") {
		return nil, p.expectedError("COMMENT IF EXISTS ON")
	}
	kind := p.wordAt(0)
	switch kind {
	case "TABLE", "VIEW", "COLUMN", "DATABASE", "SCHEMA", "STAGE", "WAREHOUSE", "ROLE", "USER", "TASK", "STREAM", "SEQUENCE":
	default:
		return nil, p.expectedError("object type")
	}
	p.advance()
	name, ok := p.decodeObjectName()
	if !ok || !p.acceptWords("IS") || !(p.isStringLiteral() || p.isType(models.TokenTypeNull)) {
		return nil, p.expectedError("object name IS comment")
	}
	comment, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	return &ast.CommentStatement{IfExists: true, ObjectKind: kind, Object: name, Comment: comment}, nil
}

// snowflakeSemanticView represents each clause introducer as a keyword
// argument. Additional items in the same clause are comma-separated.
func (p *Parser) snowflakeSemanticView(ref *ast.TableReference) error {
	f := &ast.FunctionCall{Name: ref.Name, Pos: p.currentLocation()}
	p.advance()
	if !p.isIdentifier() {
		return p.expectedError("semantic view name")
	}
	name, err := p.parseIdentifierPrimary()
	if err != nil {
		return err
	}
	if _, ok := name.(*ast.Identifier); !ok {
		return p.expectedError("semantic view name")
	}
	f.Arguments = []ast.Expression{name}
	for {
		kw := p.wordAt(0)
		switch kw {
		case "DIMENSIONS", "METRICS", "FACTS":
		case "WHERE":
			if len(f.Arguments) == 1 {
				return p.expectedError("semantic view clause before WHERE")
			}
		default:
			return p.expectedError("DIMENSIONS, METRICS or FACTS")
		}
		pos := p.currentLocation()
		p.advance()
		value, err := p.parseExpression()
		if err != nil {
			return err
		}
		f.Arguments = append(f.Arguments, &ast.KeywordArgument{Keyword: kw, Value: value, Pos: pos})
		for kw != "WHERE" && p.isType(models.TokenTypeComma) {
			p.advance()
			item, err := p.parseExpression()
			if err != nil {
				return err
			}
			f.Arguments = append(f.Arguments, item)
		}
		if p.isType(models.TokenTypeRParen) {
			p.advance()
			ref.TableFunc = f
			return nil
		}
		if kw == "WHERE" {
			return p.expectedError(")")
		}
	}
}

func (p *Parser) isFlowReference() bool {
	t := p.currentToken.Token
	return t.Type == models.TokenTypePlaceholder && ast.ValidFlowResult(t.Value)
}

func (p *Parser) snowflakeFlow(first ast.Statement) (ast.Statement, error) {
	f := &ast.FlowStatement{Steps: []ast.Statement{first}}
	p.scope = scopeFlowStep
	defer func() { p.scope = scopeNone }()
	for p.isType(models.TokenTypeLongArrow) {
		p.advance()
		step, err := p.parseStatement()
		if err != nil {
			return nil, err
		}
		f.Steps = append(f.Steps, step)
	}
	return f, nil
}

// parseTypedParameters reads the named input types shared by Snowflake
// anonymous procedures and Redshift policy definitions.
func (p *Parser) parseTypedParameters() ([]*ast.ColumnDef, error) {
	if !p.isType(models.TokenTypeLParen) {
		return nil, p.expectedError("parameter list")
	}
	p.advance()
	var out []*ast.ColumnDef
	if !p.isType(models.TokenTypeRParen) {
		for {
			id, ok := p.decodeIdentifier()
			if !ok {
				return nil, p.expectedError("parameter name")
			}
			typ, err := p.parseDataType()
			if err != nil {
				return nil, err
			}
			out = append(out, &ast.ColumnDef{Name: id.Name, NameQuote: id.Quotes, Type: typ})
			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance()
		}
	}
	if !p.isType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after parameters")
	}
	p.advance()
	return out, nil
}

func (p *Parser) snowflakeProcedure() (ast.Statement, error) {
	p.advance()
	name, ok := p.decodeObjectName()
	if !ok || !p.acceptWords("AS", "PROCEDURE") {
		return nil, p.expectedError("name AS PROCEDURE")
	}
	s := &ast.AnonymousProcedureStatement{Name: name}
	var err error
	if s.Parameters, err = p.parseTypedParameters(); err != nil {
		return nil, err
	}
	if !p.acceptWords("RETURNS") {
		return nil, p.expectedError("RETURNS")
	}
	if p.acceptWords("TABLE") {
		s.ReturnsTable = true
		s.ReturnColumns, err = p.parseTypedParameters()
	} else {
		s.Returns, err = p.parseDataType()
	}
	if err != nil {
		return nil, err
	}
	if p.acceptWords("LANGUAGE") {
		s.Language = p.wordAt(0)
		switch s.Language {
		case "SQL", "JAVASCRIPT":
			p.advance()
		case "PYTHON", "JAVA", "SCALA":
			p.advance()
			if err := p.snowflakeHandlerOptions(s); err != nil {
				return nil, err
			}
		default:
			return nil, p.expectedError("SQL, JAVASCRIPT, PYTHON, JAVA or SCALA")
		}
	}
	if p.acceptWords("AS") {
		if !p.isStringLiteral() {
			return nil, p.expectedError("procedure body")
		}
		if s.Body, err = p.parsePrimaryExpression(); err != nil {
			return nil, err
		}
	} else if s.Handler == nil || len(s.Imports) == 0 {
		return nil, p.expectedError("AS procedure body or imported handler")
	}
	if !p.isUnquotedWord("CALL") {
		return nil, p.expectedError("CALL")
	}
	if s.Call, err = p.parseCallStatementStructured(); err != nil {
		return nil, err
	}
	if s.Call.NoParens {
		return nil, p.expectedError("CALL argument list")
	}
	return s, nil
}

func (p *Parser) snowflakeViewComment(stmt *ast.CreateViewStatement) error {
	p.advance()
	if !p.isStringLiteral() {
		return p.expectedError("column comment string")
	}
	if stmt.ColumnComments == nil {
		stmt.ColumnComments = make(map[int]string)
	}
	stmt.ColumnComments[len(stmt.Columns)-1] = p.parseStringLiteral()
	return nil
}

// snowflakeHandlerOptions parses the runtime and dependencies of a
// Snowpark handler. A staged handler can omit the inline AS body.
func (p *Parser) snowflakeHandlerOptions(s *ast.AnonymousProcedureStatement) error {
	for {
		kw := p.wordAt(0)
		switch kw {
		case "RUNTIME_VERSION", "PACKAGES", "IMPORTS", "HANDLER":
		default:
			if s.Handler == nil {
				return p.expectedError("HANDLER")
			}
			return nil
		}
		p.advance()
		if !p.tokenIsEq(p.currentPos) {
			return p.expectedError("= after " + kw)
		}
		p.advance()
		var err error
		switch kw {
		case "PACKAGES", "IMPORTS":
			dst := &s.Packages
			if kw == "IMPORTS" {
				dst = &s.Imports
			}
			if *dst != nil || !p.isType(models.TokenTypeLParen) {
				return p.expectedError("one parenthesized " + kw + " list")
			}
			p.advance()
			for {
				if !p.isStringLiteral() {
					return p.expectedError("string literal in " + kw)
				}
				e, err := p.parsePrimaryExpression()
				if err != nil {
					return err
				}
				*dst = append(*dst, e)
				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance()
			}
			if !p.isType(models.TokenTypeRParen) {
				return p.expectedError(") after " + kw)
			}
			p.advance()
		case "RUNTIME_VERSION":
			if s.RuntimeVersion != nil || !(p.isStringLiteral() || p.isType(models.TokenTypeNumber)) {
				return p.expectedError("one runtime version")
			}
			s.RuntimeVersion, err = p.parsePrimaryExpression()
		case "HANDLER":
			if s.Handler != nil || !p.isStringLiteral() {
				return p.expectedError("one handler string")
			}
			s.Handler, err = p.parsePrimaryExpression()
		}
		if err != nil {
			return err
		}
	}
}

// markSnowflakeFilter keeps the name of FILTER(array, x INT -> ...) bare: a
// typed lambda parameter parses only there.
//
//go:noinline
func markSnowflakeFilter(funcName string, call *ast.FunctionCall) {
	if !equalsUpper(funcName, "FILTER") || len(call.Arguments) < 2 {
		return
	}
	if lambda, ok := call.Arguments[1].(*ast.BinaryExpression); ok && lambda.Lambda {
		left := lambda.Left
		if group, ok := left.(*ast.ParenthesizedExpression); ok {
			left = group.Expr
		}
		if _, typed := left.(*ast.LambdaParameter); typed {
			call.EnsureExtras().BareName = true
		}
	}
}
