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

// takeWords consumes the whole unquoted keyword sequence or nothing.
func (p *Parser) takeWords(words ...string) bool {
	for i, w := range words {
		if !p.peekValueIs(i, w) || p.wordAt(i) != w {
			return false
		}
	}
	for range words {
		p.advance()
	}
	return true
}

func (p *Parser) parseOracleYearInterval(value string) (ast.Expression, error) {
	p.advance()
	p.advance()
	s := p.currentToken.Token.Value
	if !p.isType(models.TokenTypeNumber) || len(s) != 1 || s[0] < '0' || s[0] > '9' {
		return nil, p.expectedError("YEAR precision from 0 to 9")
	}
	precision := s[0] - '0'
	p.advance()
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after YEAR precision")
	}
	q := "YEAR"
	if p.takeWords("TO", "MONTH") {
		q += " TO MONTH"
	}
	return &ast.IntervalExpression{Value: value, Qualifier: q, YearPrecision: &precision}, nil
}

func (p *Parser) parseOracleTypeTest(left ast.Expression, pos models.Location, not bool) (ast.Expression, error) {
	p.advance()
	before := p.takeWords("TYPE")
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after IS OF")
	}
	e := &ast.IsPredicateExpression{Expr: left, Not: not, Pos: pos, Predicate: "OF", TypeKeyword: before || p.takeWords("TYPE"), TypeBeforeList: before}
	for {
		only := p.takeWords("ONLY")
		name, err := p.parseAssignmentColumn()
		if err != nil {
			return nil, err
		}
		if only {
			name = &ast.KeywordArgument{Keyword: "ONLY", Value: name}
		}
		e.TypeNames = append(e.TypeNames, name)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after type name")
	}
	return e, nil
}

func (p *Parser) oracleCollectionSuffix(left ast.Expression) (ast.Expression, bool, error) {
	pos := p.currentLocation()
	var op string
	switch {
	case p.oracleCollectionTest():
		if p.matchType(models.TokenTypeNot) {
			op = "NOT "
		}
		op += p.wordAt(0)
		p.advance()
		if p.takeWords("OF") {
			op += " OF"
		}
	case p.isOracleMultisetUnion():
		p.advance()
		p.advance()
		op = "MULTISET UNION"
		if p.matchType(models.TokenTypeDistinct) {
			op += " DISTINCT"
		} else if p.matchType(models.TokenTypeAll) {
			op += " ALL"
		}
	default:
		return nil, false, nil
	}
	right, err := p.parseBitwiseExpression(1)
	if err != nil {
		return nil, true, err
	}
	return &ast.BinaryExpression{Left: left, Right: right, Operator: op, Pos: pos}, true, nil
}

func (p *Parser) parseOracleXMLQuery(name string, query ast.Expression) (*ast.FunctionCall, error) {
	args := []ast.Expression{query}
	if p.takeWords("PASSING") {
		passing := "PASSING"
		if p.takeWords("BY", "VALUE") {
			passing = "PASSING BY VALUE"
		}
		for {
			v, err := p.parseExpression()
			if err != nil {
				return nil, err
			}
			if p.matchType(models.TokenTypeAs) {
				if !p.isAliasAfterAS() {
					return nil, p.expectedError("XMLQUERY variable name")
				}
				v = &ast.AliasedExpression{Expr: v, Alias: p.currentToken.Token.Value, AliasQuote: p.currentNameQuote()}
				p.advance()
			}
			if len(args) == 1 {
				v = &ast.KeywordArgument{Keyword: passing, Value: v}
			}
			args = append(args, v)
			if !p.matchType(models.TokenTypeComma) {
				break
			}
		}
	}
	if !p.takeWords("RETURNING", "CONTENT") {
		return nil, p.expectedError("RETURNING CONTENT")
	}
	args = append(args, &ast.KeywordArgument{Keyword: "RETURNING CONTENT"})
	if p.takeWords("NULL", "ON", "EMPTY") {
		args = append(args, &ast.KeywordArgument{Keyword: "NULL ON EMPTY"})
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(")")
	}
	return &ast.FunctionCall{Name: name, Arguments: args}, nil
}

func (p *Parser) parseOracleDropColumns(op *ast.AlterTableOperation) (*ast.AlterTableOperation, error) {
	op.Type = ast.DropColumn
	op.Parenthesized = true
	for {
		if !p.isWordToken() {
			return nil, p.expectedError("column name")
		}
		c := p.parseColumnName()
		if c == nil {
			return nil, p.expectedError("column name")
		}
		name := &ast.Ident{Name: c.Name, Quote: c.Quotes}
		if op.ColumnName == nil {
			op.ColumnName = name
		} else {
			op.ExtraNames = append(op.ExtraNames, name)
		}
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after column names")
	}
	return op, nil
}

func (p *Parser) parseOracleCluster(t *ast.CreateTableStatement) error {
	var err error
	if t.ClusterName, err = p.parseAssignmentColumn(); err != nil {
		return err
	}
	if !p.matchType(models.TokenTypeLParen) {
		return p.expectedError("( after cluster name")
	}
	for {
		c, err := p.parseAssignmentColumn()
		if err != nil {
			return err
		}
		t.ClusterColumns = append(t.ClusterColumns, c)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after cluster columns")
	}
	return nil
}

func (p *Parser) parseOracleVectorIndex(s *ast.CreateIndexStatement) error {
	v := &ast.VectorIndexOptions{}
	s.Vector = v
	if p.takeWords("ORGANIZATION") {
		switch {
		case p.takeWords("INMEMORY", "NEIGHBOR", "GRAPH"):
			v.Organization = "INMEMORY NEIGHBOR GRAPH"
		case p.takeWords("NEIGHBOR", "PARTITIONS"):
			v.Organization = "NEIGHBOR PARTITIONS"
		default:
			return p.expectedError("vector index organization")
		}
	}
	if p.takeWords("DISTANCE") {
		switch p.wordAt(0) {
		case "COSINE", "DOT", "EUCLIDEAN", "EUCLIDEAN_SQUARED", "MANHATTAN", "HAMMING", "JACCARD":
			v.Distance = p.wordAt(0)
			p.advance()
		default:
			return p.expectedError("vector distance metric")
		}
	}
	if p.takeWords("WITH", "TARGET", "ACCURACY") {
		if !p.isType(models.TokenTypeNumber) {
			return p.expectedError("target accuracy")
		}
		var err error
		v.Accuracy, err = p.parsePrimaryExpression()
		return err
	}
	return nil
}

func (p *Parser) parseDualityActions(s *ast.CreateViewStatement) error {
	if !p.matchType(models.TokenTypeWith) {
		return nil
	}
	for {
		switch p.wordAt(0) {
		case "INSERT", "UPDATE", "DELETE":
			s.DualityActions = append(s.DualityActions, p.wordAt(0))
			p.advance()
		default:
			if len(s.DualityActions) == 0 {
				return p.expectedError("INSERT, UPDATE or DELETE")
			}
			return nil
		}
	}
}

func (p *Parser) parseOracleIndexSuffix(s *ast.CreateIndexStatement, kind string) error {
	if kind == "VECTOR" {
		if err := p.parseOracleVectorIndex(s); err != nil {
			return err
		}
		if p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
			return p.expectedError("Oracle VECTOR INDEX options")
		}
	} else if p.takeWords("INDEXTYPE", "IS") {
		var err error
		s.IndexType, err = p.parseAssignmentColumn()
		if err == nil && p.takeWords("PARAMETERS") {
			if !p.matchType(models.TokenTypeLParen) || !p.isStringLiteral() {
				return p.expectedError("parenthesized PARAMETERS string")
			}
			s.IndexParameters = p.parseStringLiteralExpr()
			if !p.matchType(models.TokenTypeRParen) {
				return p.expectedError(") after index parameters")
			}
		}
		return err
	}
	return nil
}

// A set query can also start with SELECT expr multiset UNION SELECT ...
// where multiset is the alias of the first column.
func (p *Parser) isOracleMultisetUnion() bool {
	if !p.isUnquotedWord("MULTISET") || p.peekTypeAt(1) != models.TokenTypeUnion {
		return false
	}
	i := 2
	if p.peekTypeAt(i) == models.TokenTypeDistinct || p.peekTypeAt(i) == models.TokenTypeAll {
		i++
	}
	for p.peekTypeAt(i) == models.TokenTypeLParen {
		i++
	}
	return p.peekTypeAt(i) != models.TokenTypeSelect && p.peekTypeAt(i) != models.TokenTypeWith
}

// OF is optional. Do not consume a select-list alias named member or
// submultiset when the next token ends the item.
func (p *Parser) oracleCollectionTest() bool {
	i := 0
	if p.isType(models.TokenTypeNot) {
		i++
	}
	if !p.peekValueIs(i, "MEMBER") && !p.peekValueIs(i, "SUBMULTISET") {
		return false
	}
	if p.wordAt(i) == "" {
		return false
	}
	switch p.peekTypeAt(i + 1) {
	case models.TokenTypeIdentifier, models.TokenTypeDoubleQuotedString, models.TokenTypeLParen, models.TokenTypeOf, models.TokenTypePlaceholder:
		return true
	}
	return false
}

// isOracleJSONObject reports whether the current tokens open Oracle's
// JSON {...} constructor. It is kept out of parseIdentifierPrimary's code.
//
//go:noinline
func (p *Parser) isOracleJSONObject() bool {
	return p.peekTypeAt(1) == models.TokenTypeLBrace && p.isUnquotedWord("JSON")
}

// isOracleXMLQueryTail reports whether the current token starts the clauses
// of Oracle's XMLQUERY(xquery PASSING ... RETURNING CONTENT).
//
//go:noinline
func (p *Parser) isOracleXMLQueryTail(funcName string) bool {
	return equalsUpper(funcName, "XMLQUERY") && (p.isUnquotedWord("PASSING") || p.isUnquotedWord("RETURNING"))
}
