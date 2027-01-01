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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) parseCreateTableName(stmt *ast.CreateTableStatement) error {
	if p.clickHouseDDLParameterStart() {
		name, err := p.parseClickHouseDDLName()
		if err == nil {
			stmt.EnsureClickHouse().Name = name
		}
		return err
	}
	from, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameRules(true, true)
	if err != nil {
		return p.qualifiedNameError(err, "table name")
	}
	stmt.Name, stmt.NameQuote = name, quote
	if p.hasLostDelimiter != noted {
		stmt.SetNameDots(p.recoverNameDots(from))
	}
	return nil
}

func (p *Parser) parseDropName(stmt *ast.DropStatement) error {
	if p.clickHouseDDLParameterStart() && clickHouseDropWithSettings(stmt.ObjectType) {
		start := p.currentPos
		if name, err := p.parseClickHouseDDLName(); err == nil {
			stmt.ParameterizedNames = appendAt(stmt.ParameterizedNames, len(stmt.Names), name)
			stmt.Names = append(stmt.Names, "")
			return nil
		}
		p.seek(start) // DROP DATABASE @name is kept as text
	}
	from, noted := p.currentPos, p.hasLostDelimiter
	name, quote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return p.qualifiedNameError(err, "object name")
	}
	stmt.NameQuotes = nameQuoteList(stmt.NameQuotes, len(stmt.Names), quote)
	if p.hasLostDelimiter != noted {
		stmt.SetNameDots(len(stmt.Names), p.recoverNameDots(from))
	}
	stmt.Names = append(stmt.Names, name)
	return nil
}

func (p *Parser) clickHouseDDLParameterStart() bool {
	return p.dialectTyped == dialect.ClickHouse && (p.isType(models.TokenTypePlaceholder) ||
		p.peekTypeAt(1) == models.TokenTypePeriod && p.peekTypeAt(2) == models.TokenTypePlaceholder)
}

func (p *Parser) parseClickHouseDDLName() (*ast.ClickHouseParameterizedName, error) {
	p.marks |= markSourceForms
	name := &ast.ClickHouseParameterizedName{}
	for {
		switch {
		case p.isType(models.TokenTypePlaceholder):
			raw := p.currentToken.Token.Value
			if len(raw) < 5 || raw[0] != '{' || raw[len(raw)-1] != '}' {
				return nil, p.expectedError("{name:Identifier}")
			}
			param, typ, _ := strings.Cut(raw[1:len(raw)-1], ":")
			if typ != "Identifier" || !ast.ValidClickHouseIdentifierParameter(param) {
				return nil, p.expectedError("{name:Identifier}")
			}
			name.Parts = append(name.Parts, &ast.ClickHouseIdentifierParameter{Name: param})
		case p.isIdentifier() || p.isNonReservedKeyword() || len(name.Parts) > 0 && p.isWordToken():
			name.Parts = append(name.Parts, p.currentColumnIdent())
		default:
			return nil, p.expectedError("table name")
		}
		p.advance()
		if !p.matchType(models.TokenTypePeriod) {
			return name, nil
		}
		if len(name.Parts) == 2 {
			return nil, p.expectedError("a database and table name")
		}
	}
}

// A TimeSeries table can ask the engine to supply its default schema.
// An ordinary table still needs a column list or a source.
func inferClickHouseTableSchema(stmt *ast.CreateTableStatement) bool {
	for _, opt := range stmt.Options {
		if opt.Name != "ENGINE" || opt.ValueKind != ast.TableOptionWord {
			continue
		}
		name, _, _ := strings.Cut(opt.Value, "(")
		if name == "TimeSeries" {
			stmt.EnsureClickHouse().ImplicitSchema = true
			return true
		}
	}
	return false
}

func (p *Parser) parseClickHouseCreateTableSource(stmt *ast.CreateTableStatement, requireFunction bool) error {
	p.advance() // AS
	source, err := p.parseClickHouseObjectName()
	if err != nil {
		return p.qualifiedNameError(err, "source table or table function after AS")
	}
	if p.isType(models.TokenTypeLParen) {
		if len(stmt.Options) > 0 || stmt.Engine != nil {
			return p.expectedError("a table function source without an ENGINE clause")
		}
		fn, err := p.parseFunctionCall(source.Name)
		if err != nil {
			return err
		}
		fn.NameQuote = source.Quote
		fn.SetNameDots(source.NameDots())
		p.marks |= markSourceForms
		stmt.EnsureClickHouse().AsFunction = fn
	} else {
		if requireFunction {
			return p.expectedError("( after table function name")
		}
		stmt.AsTable, stmt.SourceQuote = source.Name, source.Quote
		stmt.SetSourceDots(source.NameDots())
	}
	return nil
}

func (p *Parser) parseClickHouseEmptyTableSource(stmt *ast.CreateTableStatement) error {
	p.advance() // EMPTY
	if !p.isType(models.TokenTypeAs) {
		return p.expectedError("AS after EMPTY")
	}
	p.marks |= markSourceForms
	stmt.EnsureClickHouse().Empty = true
	if !p.isSubqueryStartType(p.peekTypeAt(1)) {
		return p.parseClickHouseCreateTableSource(stmt, len(stmt.Columns)+len(stmt.Constraints) > 0)
	}
	p.advance() // AS
	query, err := p.parseQueryExpression("SELECT after EMPTY AS")
	stmt.AsQuery = query
	return err
}

func (p *Parser) parseClickHouseColumnStatistics(c *ast.ColumnConstraint) (bool, error) {
	p.advance() // STATISTICS
	if !p.matchType(models.TokenTypeLParen) {
		return false, p.expectedError("( after STATISTICS")
	}
	types, err := p.parseClickHouseStatisticsTypes()
	if err != nil {
		return false, err
	}
	if !p.matchType(models.TokenTypeRParen) {
		return false, p.expectedError(") after statistics types")
	}
	p.marks |= markSourceForms
	c.Type, c.Expr = "STATISTICS", &ast.TupleExpression{Expressions: types}
	return true, nil
}

func (p *Parser) parseClickHouseProjection(tc *ast.TableConstraint) error {
	p.advance() // PROJECTION
	start, saved := p.currentPos, p.snapshotState()
	err := p.parseClickHouseProjectionBody(tc)
	if err == nil || p.tokens[start+1].Token.Type != models.TokenTypeLParen {
		return err
	}
	// Keep the text of a query that is not modelled, such as
	// SELECT * APPLY groupUniqArray(100).
	p.restoreState(saved)
	p.seek(start)
	tc.Type, tc.IndexName, tc.IndexNameQuote = "PROJECTION", p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	text, textErr := p.parseTypeArgsString()
	if textErr != nil {
		return err
	}
	tc.Text, tc.Exprs = text, nil
	return nil
}

func (p *Parser) parseClickHouseProjectionBody(tc *ast.TableConstraint) error {
	if !p.isIdentifier() && !p.isWordToken() {
		return p.expectedError("projection name")
	}
	tc.Type = "PROJECTION"
	tc.IndexName, tc.IndexNameQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	p.marks |= markSourceForms
	projection := &ast.ClickHouseProjection{}
	var err error
	switch {
	case p.isType(models.TokenTypeLParen):
		projection.Query, err = p.parseParenthesizedQuery("SELECT in projection")
	case p.isType(models.TokenTypeIndex):
		p.advance()
		if projection.Index, err = p.parseExpression(); err != nil {
			return err
		}
		if !p.isUnquotedWord("TYPE") {
			return p.expectedError("TYPE after projection index")
		}
		p.advance()
		if !p.isIdentifier() && !p.isWordToken() {
			return p.expectedError("projection index type")
		}
		projection.IndexType = p.currentColumnIdent()
		p.advance()
	default:
		return p.expectedError("( before projection query")
	}
	if err != nil {
		return err
	}
	tc.Exprs = []ast.Expression{projection}
	if p.isType(models.TokenTypeWith) && p.utilityWord(p.currentPos+1) == "SETTINGS" {
		p.advance() // WITH
		p.advance() // SETTINGS
		if !p.matchType(models.TokenTypeLParen) {
			return p.expectedError("( after WITH SETTINGS")
		}
		projection.Settings, err = p.parseSettingPairs()
		if err != nil {
			return err
		}
		if !p.matchType(models.TokenTypeRParen) {
			return p.expectedError(") after projection settings")
		}
	}
	return nil
}

func (p *Parser) parseClickHouseAddProjection(op *ast.AlterTableOperation) error {
	p.advance() // ADD
	// Parse the projection's modifier separately: IF NOT EXISTS follows
	// PROJECTION, before the name.
	p.advance()
	if p.utilityWord(p.currentPos) == "IF" && p.utilityWord(p.currentPos+1) == "NOT" && p.utilityWord(p.currentPos+2) == "EXISTS" {
		op.IfNotExists = true
		p.advance()
		p.advance()
		p.advance()
	}
	p.marks |= markSourceForms
	op.Type = ast.AddProjection
	op.Constraint = &ast.TableConstraint{}
	if err := p.parseClickHouseProjectionBody(op.Constraint); err != nil {
		return err
	}
	op.ColumnPosition = p.parseAlterColumnPosition()
	return nil
}
