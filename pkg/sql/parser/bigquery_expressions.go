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

func (p *Parser) parseBigQueryWeekday() (string, error) {
	day := keywordIn(p.wordAt(0), "SUNDAY", "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY")
	if day == "" {
		return "", p.expectedError("weekday")
	}
	p.advance()
	if !p.matchType(models.TokenTypeRParen) {
		return "", p.expectedError(") after weekday")
	}
	return day, nil
}

// Only the immediately following ON/USING belongs to this join.
func (p *Parser) bigQueryLeftUnnest(kind string, r *ast.TableReference) bool {
	return kind == "LEFT" && r.TableFunc != nil && p.IsBigQuery() && strings.EqualFold(r.TableFunc.Name, "UNNEST") && r.TableFunc.NameQuote == 0
}

func (p *Parser) parseBigQueryRange() (ast.Expression, error) {
	lit := &ast.TypedLiteral{Pos: p.currentLocation(), RawBackslash: p.rawStringLiterals}
	p.advance()
	p.advance() // RANGE <
	element := keywordIn(p.wordAt(0), "DATE", "DATETIME", "TIMESTAMP")
	if element == "" {
		return nil, p.expectedError("DATE, DATETIME or TIMESTAMP")
	}
	lit.TypeName = "RANGE<" + element + ">"
	p.advance()
	if !p.matchType(models.TokenTypeGt) || !p.isStringLiteral() {
		return nil, p.expectedError("> and range string")
	}
	lit.Value = p.currentToken.Token.Value
	p.advance()
	return lit, nil
}

func (p *Parser) parseBigQueryWith() (ast.Expression, error) {
	p.advance()
	p.advance() // WITH (
	e := &ast.WithExpression{}
	for p.peekTypeAt(1) == models.TokenTypeAs {
		name := p.parseIdent()
		if name == nil {
			return nil, p.expectedError("binding name")
		}
		p.advance()
		value, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		e.Bindings = append(e.Bindings, ast.WithBinding{Name: name, Value: value})
		if !p.matchType(models.TokenTypeComma) {
			return nil, p.expectedError(", after WITH binding")
		}
	}
	if len(e.Bindings) == 0 {
		return nil, p.expectedError("name AS expression")
	}
	result, err := p.parseExpression()
	if err != nil {
		return nil, err
	}
	e.Result = result
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after WITH expression")
	}
	return e, nil
}

type bigQueryPrivacy struct {
	mode    ast.PrivacyMode
	options []ast.QuerySetting
}

func (p *Parser) parseBigQueryPrivacy() (*bigQueryPrivacy, error) {
	p.advance() // WITH
	var mode ast.PrivacyMode
	switch p.wordAt(0) {
	case "DIFFERENTIAL_PRIVACY":
		mode = ast.DifferentialPrivacy
	case "AGGREGATION_THRESHOLD":
		mode = ast.AggregationThreshold
	default:
		return nil, p.expectedError("DIFFERENTIAL_PRIVACY or AGGREGATION_THRESHOLD")
	}
	p.advance()
	if !p.isUnquotedWord("OPTIONS") {
		return &bigQueryPrivacy{mode: mode}, nil
	}
	p.advance()
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after OPTIONS")
	}
	pairs, err := p.parseSettingPairs()
	if err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after privacy options")
	}
	return &bigQueryPrivacy{mode, pairs}, nil
}
