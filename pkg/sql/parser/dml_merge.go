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

// Package parser - dml_merge.go
// MERGE statement parsing (SQL:2003 F312).

package parser

import (
	"fmt"

	goerrors "github.com/ajitpratap0/GoSQLX/pkg/errors"
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// parseMergeStatement parses a MERGE statement (SQL:2003 F312)
// Syntax: MERGE INTO target [AS alias] USING source [AS alias] ON condition
//
//	WHEN MATCHED [AND condition] THEN UPDATE/DELETE
//	WHEN NOT MATCHED [AND condition] THEN INSERT
//	WHEN NOT MATCHED BY SOURCE [AND condition] THEN UPDATE/DELETE
func (p *Parser) parseMergeStatement() (ast.Statement, error) {
	stmt := &ast.MergeStatement{}
	if p.IsSQLServer() && p.isUnquotedWord("TOP") && p.peekTypeAt(1) == models.TokenTypeLParen {
		top, err := p.parseMergeTop()
		if err != nil {
			return nil, err
		}
		stmt.Top = top
	}

	// Parse INTO (optional)
	if p.isType(models.TokenTypeInto) {
		p.advance() // Consume INTO
	}

	// Parse target table
	var tableRef *ast.TableReference
	var err error
	if p.IsPostgreSQL() {
		tableRef, err = p.postgresMergeTarget()
	} else {
		tableRef, err = p.parseTableReference()
	}
	if err != nil {
		return nil, goerrors.WrapError(goerrors.ErrCodeInvalidSyntax, "error parsing MERGE target table", locationOf(err, p.currentLocation()), "", err)
	}
	stmt.TargetTable = *tableRef

	// SQL Server target table hints: MERGE t WITH (HOLDLOCK) AS x ...
	if p.IsSQLServer() && p.isType(models.TokenTypeWith) && p.peekToken().Token.Type == models.TokenTypeLParen {
		hints, err := p.parseTableHints()
		if err != nil {
			return nil, err
		}
		stmt.TargetTable.TableHints = hints
	}

	// Parse optional target alias (AS alias or just alias)
	if p.isType(models.TokenTypeAs) {
		p.advance() // Consume AS
		if p.isReservedTopName() || (!p.isIdentifier() && !p.isNonReservedKeyword()) {
			return nil, p.expectedError("target alias after AS")
		}
		stmt.TargetAliasAS = stmt.Top != nil || p.aliasKeepsAS()
		stmt.TargetAlias = p.currentToken.Token.Value
		stmt.TargetAliasQuote = p.currentNameQuote()
		p.advance()
	} else if p.canBeAlias() && !p.isType(models.TokenTypeUsing) && p.currentToken.Token.Value != "USING" {
		stmt.TargetAlias = p.currentToken.Token.Value
		stmt.TargetAliasQuote = p.currentNameQuote()
		p.advance()
	}

	// Parse USING
	if !p.isType(models.TokenTypeUsing) && p.currentToken.Token.Value != "USING" {
		return nil, p.expectedError("USING")
	}
	p.advance() // Consume USING

	// Parse source: a table, or a derived table (SELECT ...) [AS] alias.
	if p.isType(models.TokenTypeLParen) || p.pgOperators() {
		var sourceRef ast.TableReference
		var err error
		if p.IsPostgreSQL() {
			sourceRef, err = p.postgresMergeSource()
		} else {
			sourceRef, err = p.parseFromTableReference()
		}
		if err != nil {
			return nil, goerrors.WrapError(goerrors.ErrCodeInvalidSyntax, "error parsing MERGE source", locationOf(err, p.currentLocation()), "", err)
		}
		// The renderers write the alias from SourceAlias.
		stmt.SourceAlias, sourceRef.Alias = sourceRef.Alias, ""
		stmt.SourceAliasQuote, sourceRef.AliasQuote = sourceRef.AliasQuote, 0
		stmt.SourceAliasAS, sourceRef.AliasAS = sourceRef.AliasAS, false
		stmt.SourceTable = sourceRef
	} else {
		sourceRef, err := p.parseTableReference()
		if err != nil {
			return nil, goerrors.WrapError(goerrors.ErrCodeInvalidSyntax, "error parsing MERGE source", locationOf(err, p.currentLocation()), "", err)
		}
		stmt.SourceTable = *sourceRef
	}

	// Parse optional source alias
	if p.isType(models.TokenTypeAs) {
		p.advance() // Consume AS
		if p.isReservedTopName() || (!p.isIdentifier() && !p.isNonReservedKeyword()) {
			return nil, p.expectedError("source alias after AS")
		}
		stmt.SourceAliasAS = stmt.Top != nil || p.aliasKeepsAS()
		stmt.SourceAlias = p.currentToken.Token.Value
		stmt.SourceAliasQuote = p.currentNameQuote()
		p.advance()
	} else if stmt.SourceAlias == "" && p.canBeAlias() && !p.isType(models.TokenTypeOn) && p.currentToken.Token.Value != "ON" {
		stmt.SourceAlias = p.currentToken.Token.Value
		stmt.SourceAliasQuote = p.currentNameQuote()
		p.advance()
	}

	if p.duckDB() && p.isType(models.TokenTypeUsing) {
		cols, err := p.parseDuckDBMergeUsing()
		if err != nil {
			return nil, err
		}
		stmt.Using = &ast.MergeUsing{Columns: cols}
	} else {
		// Parse ON condition
		if !p.isType(models.TokenTypeOn) {
			return nil, p.expectedError("ON")
		}
		p.advance() // Consume ON

		onCondition, err := p.parseExpression()
		if err != nil {
			return nil, goerrors.WrapError(goerrors.ErrCodeInvalidSyntax, "error parsing MERGE ON condition", locationOf(err, p.currentLocation()), "", err)
		}
		stmt.OnCondition = onCondition
	}

	if p.IsRedshift() && p.isUnquotedWord("REMOVE") && p.acceptWords("REMOVE", "DUPLICATES") {
		stmt.RemoveDuplicates = true
		return stmt, nil
	}
	// Parse WHEN clauses
	for p.isType(models.TokenTypeWhen) {
		whenClause, err := p.parseMergeWhenClause()
		if err != nil {
			return nil, err
		}
		stmt.WhenClauses = append(stmt.WhenClauses, whenClause)
	}

	if len(stmt.WhenClauses) == 0 {
		return nil, goerrors.MissingClauseError("WHEN", p.currentLocation(), "")
	}

	// Parse optional OUTPUT clause (SQL Server)
	if p.dialect == string(keywords.DialectSQLServer) && equalsUpper(p.currentToken.Token.Value, "OUTPUT") {
		stmt.Output, stmt.OutputInto, err = p.parseDMLOutputClause()
		if err != nil {
			return nil, err
		}
	}

	// PostgreSQL 17: RETURNING
	if p.isReturningKeyword() {
		returning, into, err := p.parseReturningClause(&stmt.ReturningAliases)
		if err != nil {
			return nil, err
		}
		if len(into) > 0 {
			return nil, goerrors.UnsupportedFeatureError("RETURNING ... INTO in MERGE", p.currentLocation(), "")
		}
		stmt.Returning = returning
	}

	return stmt, nil
}

// parseMergeWhenClause parses a WHEN clause in a MERGE statement
func (p *Parser) parseMergeWhenClause() (*ast.MergeWhenClause, error) {
	clause := &ast.MergeWhenClause{}

	p.advance() // Consume WHEN

	// Determine clause type: MATCHED, NOT MATCHED, NOT MATCHED BY SOURCE
	if p.isType(models.TokenTypeMatched) || p.currentToken.Token.Value == "MATCHED" {
		clause.Type = "MATCHED"
		p.advance() // Consume MATCHED
	} else if p.isType(models.TokenTypeNot) {
		p.advance() // Consume NOT
		if !p.isType(models.TokenTypeMatched) && p.currentToken.Token.Value != "MATCHED" {
			return nil, p.expectedError("MATCHED after NOT")
		}
		p.advance() // Consume MATCHED

		// Check for BY SOURCE / BY TARGET
		if p.isType(models.TokenTypeBy) {
			p.advance() // Consume BY
			switch {
			case p.isType(models.TokenTypeSource) || p.isTokenMatch("SOURCE"):
				clause.Type = "NOT_MATCHED_BY_SOURCE"
			case p.isType(models.TokenTypeTarget) || p.isTokenMatch("TARGET"):
				clause.Type = "NOT_MATCHED_BY_TARGET"
			default:
				return nil, p.expectedError("SOURCE or TARGET after BY")
			}
			p.advance() // Consume SOURCE / TARGET
		} else {
			clause.Type = "NOT_MATCHED"
		}
	} else {
		return nil, p.expectedError("MATCHED or NOT MATCHED")
	}

	// Parse optional AND condition
	if p.isType(models.TokenTypeAnd) {
		p.advance() // Consume AND
		condition, err := p.parseExpression()
		if err != nil {
			return nil, goerrors.WrapError(goerrors.ErrCodeInvalidSyntax, "error parsing WHEN condition", locationOf(err, p.currentLocation()), "", err)
		}
		clause.Condition = condition
	}

	// Parse THEN
	if !p.isType(models.TokenTypeThen) {
		return nil, p.expectedError("THEN")
	}
	p.advance() // Consume THEN

	// Parse action (UPDATE, INSERT, DELETE)
	action, err := p.parseMergeAction(clause.Type)
	if err != nil {
		return nil, err
	}
	clause.Action = action

	return clause, nil
}

// parseMergeAction parses the action in a WHEN clause
func (p *Parser) parseMergeAction(clauseType string) (*ast.MergeAction, error) {
	action := &ast.MergeAction{}

	if p.duckDB() {
		if done, err := p.parseDuckDBMergeAction(action); done || err != nil {
			return action, err
		}
	}

	if p.isType(models.TokenTypeUpdate) {
		action.ActionType = "UPDATE"
		p.advance() // Consume UPDATE
		if p.IsSnowflake() && p.isUnquotedWord("ALL") {
			return p.parseSnowflakeAllByName(action, clauseType)
		}

		// Parse SET
		if !p.isType(models.TokenTypeSet) {
			return nil, p.expectedError("SET after UPDATE")
		}
		p.advance() // Consume SET

		// Parse SET clauses
		for {
			columnPos := p.currentLocation()
			setClause, err := p.parseMergeSetTarget()
			if err != nil {
				return nil, err
			}

			compound, err := p.parseAssignmentOperator()
			if err != nil {
				return nil, err
			}

			value, err := p.parseDMLValue()
			if err != nil {
				return nil, goerrors.WrapError(goerrors.ErrCodeInvalidSyntax, "error parsing SET value", locationOf(err, p.currentLocation()), "", err)
			}
			if compound != "" {
				if setClause.Tuple != nil {
					return nil, p.expectedError("a column before " + compound + "=")
				}
				value = ast.NewCompoundAssignment(setClause.ColumnIdentifier(), compound, value, columnPos)
			}
			setClause.Value = value
			action.SetClauses = append(action.SetClauses, setClause)

			if !p.isType(models.TokenTypeComma) {
				break
			}
			p.advance() // Consume comma
		}
		if err := p.parseMergeActionWhere(action, true); err != nil {
			return nil, err
		}
	} else if p.isType(models.TokenTypeInsert) {
		if clauseType == "MATCHED" || clauseType == "NOT_MATCHED_BY_SOURCE" {
			return nil, goerrors.InvalidSyntaxError(fmt.Sprintf("INSERT not allowed in WHEN %s clause", clauseType), p.currentLocation(), "")
		}
		action.ActionType = "INSERT"
		p.advance() // Consume INSERT
		if p.IsSnowflake() && p.isUnquotedWord("ALL") {
			return p.parseSnowflakeAllByName(action, clauseType)
		}

		// Parse optional column list
		if p.isType(models.TokenTypeLParen) {
			p.advance() // Consume (
			for {
				if p.dialectTyped == dialect.Oracle && p.peekTypeAt(1) == models.TokenTypePeriod {
					if err := p.parseCoverageOracleMergeInsertColumn(action); err != nil {
						return nil, err
					}
				} else {
					// The list holds only names, so a keyword is one too, as
					// in the column list of INSERT INTO.
					if !p.isWordToken() {
						return nil, p.expectedError("column name")
					}
					quote := p.aliasNameQuote()
					if p.currentIdentQuote() == 0 && p.isBareReservedWord() {
						quote = quote.WithBareHash(true)
					}
					action.ColumnQuotes = nameQuoteList(action.ColumnQuotes, len(action.Columns), quote)
					action.Columns = append(action.Columns, p.currentToken.Token.Value)
					p.advance()
				}

				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance() // Consume comma
			}
			if !p.isType(models.TokenTypeRParen) {
				return nil, p.expectedError(")")
			}
			p.advance() // Consume )
		}

		if v := p.currentToken.Token.Value; len(v) == len("OVERRIDING") && p.IsPostgreSQL() && p.isTokenMatch("OVERRIDING") {
			p.markPostgreSQLForm()
			var err error
			if action.Overriding, err = p.parseOverridingValue(); err != nil {
				return nil, err
			}
		}

		// Parse VALUES or DEFAULT VALUES
		if p.dialectTyped == dialect.BigQuery && len(action.Columns) == 0 && p.isUnquotedWord("ROW") {
			// BigQuery INSERT ROW: every column of the source row.
			p.advance() // Consume ROW
			action.InsertRow = true
		} else if p.isType(models.TokenTypeDefault) {
			p.advance() // Consume DEFAULT
			if !p.isType(models.TokenTypeValues) {
				return nil, p.expectedError("VALUES after DEFAULT")
			}
			p.advance() // Consume VALUES
			action.DefaultValues = true
		} else if p.isType(models.TokenTypeValues) {
			p.advance() // Consume VALUES
			if !p.isType(models.TokenTypeLParen) {
				return nil, p.expectedError("(")
			}
			p.advance() // Consume (

			for {
				value, err := p.parseDMLValue()
				if err != nil {
					return nil, goerrors.WrapError(goerrors.ErrCodeInvalidSyntax, "error parsing INSERT value", locationOf(err, p.currentLocation()), "", err)
				}
				action.Values = append(action.Values, value)

				if !p.isType(models.TokenTypeComma) {
					break
				}
				p.advance() // Consume comma
			}

			if !p.isType(models.TokenTypeRParen) {
				return nil, p.expectedError(")")
			}
			p.advance() // Consume )
		} else {
			return nil, p.expectedError("VALUES or DEFAULT VALUES")
		}
		if err := p.parseMergeActionWhere(action, false); err != nil {
			return nil, err
		}
	} else if p.isType(models.TokenTypeDelete) {
		if clauseType == "NOT_MATCHED" {
			return nil, goerrors.InvalidSyntaxError("DELETE not allowed in WHEN NOT MATCHED clause", p.currentLocation(), "")
		}
		action.ActionType = "DELETE"
		p.advance() // Consume DELETE
	} else if p.isTokenMatch("DO") && equalsUpper(p.peekToken().Token.Value, "NOTHING") {
		// PostgreSQL 15+: WHEN ... THEN DO NOTHING
		action.ActionType = "DO NOTHING"
		p.advance() // Consume DO
		p.advance() // Consume NOTHING
	} else {
		return nil, p.expectedError("UPDATE, INSERT, DELETE, or DO NOTHING")
	}

	return action, nil
}

// parseMergeSetTarget parses the left side of a MERGE UPDATE SET assignment:
// a possibly qualified column (t.name) or a parenthesized column tuple
// ((a, b) = (s.a, s.b)). The tuple form is PostgreSQL's; Oracle, SQL Server
// and the other engines with MERGE reject it.
func (p *Parser) parseMergeSetTarget() (ast.SetClause, error) {
	if !p.isType(models.TokenTypeLParen) || !p.dialectAllows(dialect.Generic, dialect.PostgreSQL) {
		name, quote, dots, err := p.parseMergeSetColumn()
		clause := ast.SetClause{Column: name, ColumnQuote: quote}
		clause.SetColumnDots(dots)
		return clause, err
	}
	p.advance() // Consume (
	tuple := &ast.SetTuple{}
	clause := ast.SetClause{Tuple: tuple}
	for {
		name, quote, dots, err := p.parseMergeSetColumn()
		if err != nil {
			return clause, err
		}
		tuple.Quotes = nameQuoteList(tuple.Quotes, len(tuple.Columns), quote)
		tuple.SetColumnDots(len(tuple.Columns), dots)
		tuple.Columns = append(tuple.Columns, name)
		if !p.isType(models.TokenTypeComma) {
			break
		}
		p.advance() // Consume ,
	}
	if !p.isType(models.TokenTypeRParen) {
		return clause, p.expectedError(")")
	}
	p.advance() // Consume )
	return clause, nil
}

// parseMergeSetColumn parses one possibly qualified SET column name.
func (p *Parser) parseMergeSetColumn() (string, ast.NameQuote, ast.NameDots, error) {
	if !p.isIdentifier() && !p.canBeAlias() && !p.isWordToken() {
		return "", 0, 0, p.expectedError("column name")
	}
	from := p.currentPos
	// Handle qualified column names (e.g., t.name)
	columnName := p.currentToken.Token.Value
	columnQuote := p.currentNameQuote()
	bareReserved := p.currentIdentQuote() == 0 && p.isBareReservedWord()
	p.advance()

	// Check for qualified name (table.column)
	if p.isType(models.TokenTypePeriod) {
		p.advance() // Consume .
		if !p.isIdentifier() && !p.canBeAlias() {
			return "", 0, 0, p.expectedError("column name after .")
		}
		columnName = fmt.Sprintf("%s.%s", columnName, p.currentToken.Token.Value)
		columnQuote = p.appendNamePart(columnQuote)
		bareReserved = p.currentIdentQuote() == 0 && p.isBareReservedWord()
		p.advance()
	}
	if bareReserved {
		columnQuote = columnQuote.WithBareHash(true)
	}
	return columnName, columnQuote, p.joinedNameDots(columnQuote, from), nil
}

// parseMergeActionWhere parses the Oracle action predicates that follow a
// MERGE UPDATE SET list (WHERE c, then DELETE WHERE c) or a MERGE INSERT
// VALUES list (WHERE c). A WHERE here cannot start anything else: WHEN
// clauses begin with WHEN.
func (p *Parser) parseMergeActionWhere(action *ast.MergeAction, isUpdate bool) error {
	if p.isType(models.TokenTypeWhere) {
		p.advance() // Consume WHERE
		where, err := p.parseExpression()
		if err != nil {
			return err
		}
		action.Where = where
	}
	if isUpdate && p.isType(models.TokenTypeDelete) && p.peekToken().Token.Type == models.TokenTypeWhere {
		p.advance() // Consume DELETE
		p.advance() // Consume WHERE
		where, err := p.parseExpression()
		if err != nil {
			return err
		}
		action.DeleteWhere = where
	}
	return nil
}
