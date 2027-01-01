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

// Package parser - dml_replace.go
// MySQL / MariaDB / SQLite REPLACE statement parsing.

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

// parseReplaceStatement parses a REPLACE statement (the REPLACE token has
// been consumed):
//
//	REPLACE [INTO] t [(cols)] VALUES (...), ... [RETURNING ...]
//	REPLACE [INTO] t [(cols)] SELECT ...         [RETURNING ...]
//	REPLACE [INTO] t SET col = expr, ...         [RETURNING ...]
//
// INTO is optional in MySQL and MariaDB; RETURNING is MariaDB 10.5+.
func (p *Parser) parseReplaceStatement() (ast.Statement, error) {
	modifier := p.mysqlMariaDBReplaceModifier()
	noInto := !p.isType(models.TokenTypeInto)
	if !noInto {
		p.advance() // Consume INTO
	} else if !p.isMySQLFamily() {
		return nil, p.expectedError("INTO")
	}

	from, noted := p.currentPos, p.hasLostDelimiter
	tableName, tableQuote, err := p.parseQualifiedNameQuoted()
	if err != nil {
		return nil, p.qualifiedNameError(err, "table name")
	}
	var dots ast.NameDots
	if p.hasLostDelimiter != noted {
		dots = p.recoverNameDots(from)
	}

	var partitions []*ast.Identifier
	if p.isType(models.TokenTypePartition) && p.dialectTyped.IsMySQLFamily() && p.peekTypeAt(1) == models.TokenTypeLParen {
		partitions, err = p.parseInsertPartitions()
		if err != nil {
			return nil, err
		}
	}
	var columns []ast.Expression
	emptyColumns := false
	if p.isType(models.TokenTypeLParen) && !p.isInsertQueryParenStart() {
		columns, err = p.parseInsertColumnList()
		if err != nil {
			return nil, err
		}
		emptyColumns = len(columns) == 0
	}

	var (
		values    [][]ast.Expression
		query     ast.QueryExpression
		setSyntax bool
		singular  bool
		rowForm   bool
		setColons []bool
	)
	switch {
	case p.isType(models.TokenTypeValues), p.mysqlMariaDBSingularValue():
		singular = !p.isType(models.TokenTypeValues)
		p.advance() // VALUES or VALUE
		values, rowForm, err = p.parseInsertValueRowsForm(p.IsMySQL())
	case p.isSubqueryStart(), p.isInsertQueryParenStart():
		query, err = p.parseInsertQuery()
	case p.isType(models.TokenTypeSet) && len(columns) == 0:
		p.advance() // Consume SET
		var row []ast.Expression
		columns, row, setColons, err = p.parseInsertSetList()
		values = [][]ast.Expression{row}
		setSyntax = true
	default:
		return nil, p.expectedError("VALUES, SELECT, or SET")
	}
	if err != nil {
		return nil, err
	}

	var returning []ast.Expression
	if p.isReturningKeyword() {
		var into []ast.Expression
		returning, into, err = p.parseReturningClause(nil)
		if err != nil {
			return nil, err
		}
		if len(into) > 0 {
			return nil, p.expectedError("end of RETURNING list")
		}
	}

	replStmt := ast.GetReplaceStatement()
	p.notePooledDraw()

	replStmt.TableName, replStmt.TableNameQuote = tableName, tableQuote
	replStmt.SetTableNameDots(dots)
	replStmt.Columns = append(replStmt.Columns, columns...)
	replStmt.Values = append(replStmt.Values, values...)
	replStmt.Query = query
	replStmt.SetSyntax = setSyntax
	replStmt.NoInto, replStmt.EmptyColumnList = noInto, emptyColumns
	replStmt.Returning = returning
	if modifier != "" || len(partitions) > 0 || len(setColons) > 0 || singular || rowForm {
		return &ast.MySQLReplaceStatement{ReplaceStatement: replStmt, Modifier: modifier,
			Partitions: partitions, SetColons: setColons, SingularValue: singular, ValuesRow: rowForm}, nil
	}
	return replStmt, nil
}
