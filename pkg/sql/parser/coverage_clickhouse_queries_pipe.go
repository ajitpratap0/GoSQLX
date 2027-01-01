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
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseClickHouseFromPipe(from *fromFirstClause, pos models.Location) (ast.Statement, error) {
	if !p.atPipeOperatorEnd() {
		return nil, p.expectedError("SELECT or |> after FROM")
	}
	p.marks |= markSourceForms
	q := &ast.PipeQuery{From: from.tables, Joins: from.joins, Pos: pos}
	return q, p.parsePipeOperators(q)
}

func (p *Parser) isClickHousePipeTail() bool {
	return p.isSettingsKeyword() || p.isUnquotedWord("FORMAT")
}

func (p *Parser) parseClickHousePipeTail(q *ast.PipeQuery) error {
	if p.isSettingsKeyword() {
		settings, err := p.parseQuerySettingsList()
		if err != nil {
			return err
		}
		q.Settings = settings
	}
	if p.isUnquotedWord("FORMAT") {
		p.advance()
		name := p.currentToken.Token.Value
		if !p.isQuerySettingName() || ast.FormatNameText(name) == "" {
			return p.expectedError("format name after FORMAT")
		}
		q.OutputFormat = name
		p.advance()
		if p.isType(models.TokenTypeRParen) {
			return p.expectedError("FORMAT outside the subquery")
		}
	}
	return nil
}

// parseClickHousePipeOperator handles the ClickHouse-only operations and
// screens out BigQuery operators that ClickHouse does not have. A false
// handled result leaves one of the shared operators to parsePipeOperator.
func (p *Parser) parseClickHousePipeOperator(op *ast.PipeOperator) (handled bool, err error) {
	switch p.currentToken.Token.Type {
	case models.TokenTypeSelect:
		op.All = p.peekTypeAt(1) == models.TokenTypeAll
		if err := p.parsePipeSelect(op); err != nil {
			return true, err
		}
		if op.SelectAs != ast.SelectAsNone || len(op.Windows) != 0 {
			return true, p.expectedError("SELECT expressions in a ClickHouse pipe")
		}
		return true, nil
	case models.TokenTypeOrder:
		op.Kind = ast.PipeOrderBy
		op.OrderBy, err = p.parseOrderByClause()
		if err == nil && p.isUnquotedWord("INTERPOLATE") {
			op.Interpolate, err = p.parseInterpolate()
		}
		return true, err
	case models.TokenTypeOffset:
		op.Kind = ast.PipeOffset
		p.advance()
		op.Offset, err = p.parseExpression()
		return true, err
	case models.TokenTypeUnion, models.TokenTypeIntersect, models.TokenTypeExcept:
		return true, p.parseClickHousePipeSetOperation(op)
	case models.TokenTypeWhere, models.TokenTypeLimit, models.TokenTypeDistinct, models.TokenTypeAs, models.TokenTypeSet:
		return false, nil
	}
	if p.isClickHouseArrayJoinStart() {
		op.Kind = ast.PipeArrayJoin
		op.ArrayJoin, err = p.parseArrayJoinClause()
		return true, err
	}
	if p.isJoinKeyword() {
		return false, nil
	}
	switch p.wordAt(0) {
	case "DROP", "EXTEND":
		return false, nil
	case "AGGREGATE":
		p.advance()
		op.Kind = ast.PipeAggregate
		if err := p.parsePipeAggregate(op); err != nil {
			return true, err
		}
		if len(op.Aggregates) == 0 || op.GroupAndOrder {
			return true, p.expectedError("aggregate expressions and optional GROUP BY")
		}
		return true, nil
	default:
		return true, p.expectedError("ClickHouse pipe operator after |>")
	}
}

// parseClickHousePipeSetOperation reads a single bare SELECT or a list of
// parenthesized operands. A following |> continues the outer pipeline.
func (p *Parser) parseClickHousePipeSetOperation(op *ast.PipeOperator) error {
	op.Kind = ast.PipeSetOperation
	set := &ast.PipeSetOperator{Operator: strings.ToUpper(p.currentToken.Token.Value)}
	p.advance()
	set.All = p.matchType(models.TokenTypeAll)
	if !set.All {
		set.Distinct = p.matchType(models.TokenTypeDistinct)
	}
	if set.Operator == "UNION" && !set.All && !set.Distinct {
		return p.expectedError("ALL or DISTINCT after UNION")
	}
	op.SetOperation = set
	if p.matchType(models.TokenTypeSelect) {
		set.BareQuery = true
		q, err := p.parseSelectStatement()
		if err != nil {
			return err
		}
		op.Queries = append(op.Queries, q)
		return nil
	}
	return p.parsePipeSetQueries(op, set.Operator)
}
