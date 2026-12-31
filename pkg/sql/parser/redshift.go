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

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// qualifiesBareTable reports whether a QUALIFY written here would directly
// follow a table name that has no alias. Redshift requires the alias then:
// https://docs.aws.amazon.com/redshift/latest/dg/r_QUALIFY_clause.html
func qualifiesBareTable(s *ast.SelectStatement) bool {
	if s.Where != nil || s.GroupBy != nil || s.Having != nil || s.ConnectBy != nil ||
		s.StartWith != nil || (s.Extras != nil && s.Extras.GroupByModifiers.All) {
		return false
	}
	var last *ast.TableReference
	switch {
	case len(s.Joins) > 0:
		j := &s.Joins[len(s.Joins)-1]
		if j.Condition != nil || len(j.Using) > 0 {
			return false
		}
		last = &j.Right
	case len(s.From) > 0:
		last = &s.From[len(s.From)-1]
	default:
		return false
	}
	return last.Name != "" && last.Alias == "" && last.Subquery == nil &&
		last.SetSubquery == nil && last.TableFunc == nil
}

func (p *Parser) redshiftQualifyNeedsAlias() error {
	return goerrors.InvalidSyntaxError(
		"redshift requires a table alias when QUALIFY directly follows FROM (write FROM t AS a QUALIFY ...)",
		p.currentLocation(),
		"",
	)
}

// redshiftHierarchyRefusal refuses the Oracle hierarchical operators that the
// Redshift CONNECT BY page does not list (it has LEVEL and PRIOR). Without
// this, "CONNECT_BY_ROOT name" reads as a column with an alias.
// https://docs.aws.amazon.com/redshift/latest/dg/r_CONNECT_BY_clause.html
func redshiftHierarchyRefusal(s *ast.SelectStatement) error {
	refuse := func(name string, pos models.Location) error {
		return goerrors.UnsupportedFeatureError(strings.ToUpper(name)+" in a redshift hierarchical query", pos, "")
	}
	for _, col := range s.Columns {
		var err error
		ast.Inspect(col, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectStatement:
				// A subquery has its own CONNECT BY scope and is checked separately.
				return false
			case *ast.AliasedExpression:
				// "PRIOR id" and "CONNECT_BY_ROOT name" parse as aliases.
				if id, ok := x.Expr.(*ast.Identifier); ok && id.Table == "" && !id.Quotes.Part(0) &&
					(strings.EqualFold(id.Name, "PRIOR") || strings.EqualFold(id.Name, "CONNECT_BY_ROOT")) {
					err = refuse(id.Name, id.Pos)
				}
			case *ast.FunctionCall:
				if strings.EqualFold(x.Name, "SYS_CONNECT_BY_PATH") {
					err = refuse(x.Name, x.Pos)
				}
			case *ast.Identifier:
				if x.Table == "" && !x.Quotes.Part(0) &&
					(strings.EqualFold(x.Name, "CONNECT_BY_ISLEAF") || strings.EqualFold(x.Name, "CONNECT_BY_ISCYCLE")) {
					err = refuse(x.Name, x.Pos)
				}
			}
			return err == nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// isApproximateAggregate recognizes Redshift APPROXIMATE COUNT and PERCENTILE_DISC.
// https://docs.aws.amazon.com/redshift/latest/dg/r_COUNT.html
func (p *Parser) isApproximateAggregate() bool {
	return p.IsRedshift() && p.isUnquotedWord("APPROXIMATE") &&
		(p.peekValueIs(1, "COUNT") || p.peekValueIs(1, "PERCENTILE_DISC")) && p.peekTypeAt(2) == models.TokenTypeLParen
}

func (p *Parser) parseApproximateAggregate() (ast.Expression, error) {
	p.advance() // APPROXIMATE
	pos := p.currentLocation()
	name := p.currentToken.Token.Value
	p.advance() // COUNT or PERCENTILE_DISC
	call, err := p.parseFunctionCall(name)
	if err != nil {
		return nil, err
	}
	if equalsUpper(name, "PERCENTILE_DISC") {
		if call.Distinct || len(call.Arguments) != 1 || len(call.WithinGroup) != 1 || call.Over != nil || call.Filter != nil || len(call.OrderBy) > 0 {
			return nil, p.expectedError("APPROXIMATE PERCENTILE_DISC(fraction) WITHIN GROUP (ORDER BY expression)")
		}
	} else if !call.Distinct || len(call.Arguments) != 1 || call.Over != nil || call.Filter != nil || len(call.OrderBy) > 0 {
		return nil, goerrors.InvalidSyntaxError("APPROXIMATE is only valid in APPROXIMATE COUNT(DISTINCT expression)", pos, "")
	}
	call.Pos = pos
	call.EnsureExtras().Approximate = true
	return call, nil
}
