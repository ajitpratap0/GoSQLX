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

func (p *Parser) parseBigQueryViewColumnOptions(s *ast.CreateViewStatement) error {
	opts, err := p.parseTableOptions(bigQueryOptionSpecs, nil)
	if err != nil {
		return err
	}
	for len(s.ColumnOptions) < len(s.Columns)-1 {
		s.ColumnOptions = append(s.ColumnOptions, nil)
	}
	s.ColumnOptions = append(s.ColumnOptions, opts)
	return nil
}

func (p *Parser) parseBigQueryViewLayout(s *ast.CreateMaterializedViewStatement) error {
	if p.matchType(models.TokenTypePartition) {
		if !p.matchType(models.TokenTypeBy) {
			return p.expectedError("BY after PARTITION")
		}
		e, err := p.parseExpression()
		if err != nil {
			return err
		}
		s.PartitionExpr = e
	}
	if p.isUnquotedWord("CLUSTER") {
		p.advance()
		if !p.matchType(models.TokenTypeBy) {
			return p.expectedError("BY after CLUSTER")
		}
		// BigQuery takes bare column names, not Snowflake's (expr, ...) list.
		for {
			column := p.parseIdent()
			if column == nil {
				return p.expectedError("clustering column")
			}
			s.ClusterBy = append(s.ClusterBy, column)
			if !p.matchType(models.TokenTypeComma) {
				break
			}
		}
	}
	return nil
}

// Preserve DROP TABLE function when function is itself the table name.
func (p *Parser) bigQueryFunctionNameFollows() bool {
	switch p.peekTypeAt(2) {
	case models.TokenTypeEOF, models.TokenTypeSemicolon, models.TokenTypeComma, models.TokenTypePeriod:
		return false
	}
	return true
}

func (p *Parser) bigQueryDropStart() bool {
	return p.isUnquotedWord("ALL") || p.isType(models.TokenTypeTable) && p.wordAt(1) == "FUNCTION" && p.bigQueryFunctionNameFollows() ||
		(p.isUnquotedWord("SEARCH") || p.isUnquotedWord("VECTOR")) && p.peekValueIs(1, "INDEX")
}

func (p *Parser) parseBigQueryDrop(s *ast.DropStatement) (ast.Statement, error) {
	if p.isUnquotedWord("ALL") {
		for _, word := range []string{"ALL", "ROW", "ACCESS", "POLICIES"} {
			if !p.isUnquotedWord(word) {
				return nil, p.expectedError(word)
			}
			p.advance()
		}
		s.ObjectType = "ALL ROW ACCESS POLICIES"
	} else {
		s.ObjectType = p.wordAt(0) + " " + p.wordAt(1)
		p.advance()
		p.advance()
		if p.matchType(models.TokenTypeIf) {
			if !p.matchType(models.TokenTypeExists) {
				return nil, p.expectedError("EXISTS")
			}
			s.IfExists = true
		}
		obj, ok := p.decodeObjectName()
		if !ok {
			return nil, p.expectedError("object name")
		}
		s.Names = []string{obj.Name}
		s.NameQuotes = nameQuoteList(nil, 0, obj.Quote)
		if obj.NameDots() != 0 {
			s.SetNameDots(0, obj.NameDots())
		}
		if s.ObjectType == "TABLE FUNCTION" {
			return s, nil
		}
	}
	if !p.matchType(models.TokenTypeOn) {
		return nil, p.expectedError("ON table")
	}
	table, ok := p.decodeObjectName()
	if !ok {
		return nil, p.expectedError("table name after ON")
	}
	s.OnTable, s.OnTableQuote = table.Name, table.Quote
	s.SetOnTableDots(table.NameDots())
	return s, nil
}

func (p *Parser) parseBigQueryIndex(s *ast.CreateIndexStatement, kind string) (*ast.CreateIndexStatement, error) {
	if s.Name == "" || !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("named index and column list")
	}
	if kind == "SEARCH" && p.matchType(models.TokenTypeAll) {
		if !p.isUnquotedWord("COLUMNS") {
			return nil, p.expectedError("COLUMNS after ALL")
		}
		p.advance()
		s.AllColumns = true
	} else {
		for {
			col, err := p.parseIndexElement()
			if err != nil {
				return nil, err
			}
			s.Columns = append(s.Columns, col)
			if kind == "VECTOR" || !p.matchType(models.TokenTypeComma) {
				break
			}
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after index columns")
	}
	var err error
	if kind == "VECTOR" && p.isUnquotedWord("STORING") {
		p.advance()
		s.Storing = true
		s.Include, s.IncludeQuotes, err = p.parseConstraintColumnListQuoted()
		if err != nil {
			return nil, err
		}
	}
	s.Options, err = p.parseTableOptions(bigQueryOptionSpecs, nil)
	return s, err
}

func (p *Parser) parseBigQueryDefaultCollate(op *ast.AlterTableOperation) (*ast.AlterTableOperation, error) {
	p.advance()
	p.advance()
	p.advance()
	if !p.isStringLiteral() {
		return nil, p.expectedError("collation string")
	}
	op.Type = ast.SetDefaultCollate
	op.DefaultValue = p.parseStringLiteralExpr()
	return op, nil
}

func (p *Parser) bigQueryIfNotExists() (bool, error) {
	if !p.matchType(models.TokenTypeIf) {
		return false, nil
	}
	if !p.matchType(models.TokenTypeNot) || !p.matchType(models.TokenTypeExists) {
		return false, p.expectedError("NOT EXISTS")
	}
	return true, nil
}

func (p *Parser) parseBigQueryUndrop() (ast.Statement, error) {
	p.advance()
	if !p.isUnquotedWord("SCHEMA") {
		return nil, p.expectedError("SCHEMA")
	}
	p.advance()
	guard, err := p.bigQueryIfNotExists()
	if err != nil {
		return nil, err
	}
	name, ok := p.decodeObjectName()
	if !ok {
		return nil, p.expectedError("schema name")
	}
	return &ast.UndropSchemaStatement{Name: name, IfNotExists: guard}, nil
}

func (p *Parser) parseBigQueryModel(export bool) (ast.Statement, error) {
	p.advance() // MODEL
	guard := !export && p.matchType(models.TokenTypeIf)
	if guard && !p.matchType(models.TokenTypeExists) {
		return nil, p.expectedError("EXISTS")
	}
	name, ok := p.decodeObjectName()
	if !ok {
		return nil, p.expectedError("model name")
	}
	if !export && !p.matchType(models.TokenTypeSet) {
		return nil, p.expectedError("SET")
	}
	opts, err := p.parseTableOptions(bigQueryOptionSpecs, nil)
	if err != nil {
		return nil, err
	}
	if len(opts) == 0 {
		return nil, p.expectedError("OPTIONS")
	}
	return &ast.ModelOptionsStatement{Name: name, IfExists: guard, Export: export, Options: opts}, nil
}

func (p *Parser) parseBigQueryTableFunction(replace bool) (ast.Statement, error) {
	p.advance() // FUNCTION
	s := &ast.CreateTableFunctionStatement{OrReplace: replace}
	var err error
	if !replace {
		if s.IfNotExists, err = p.bigQueryIfNotExists(); err != nil {
			return nil, err
		}
	}
	name, ok := p.decodeObjectName()
	if !ok {
		return nil, p.expectedError("table function name")
	}
	s.Name = name
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("parameter list")
	}
	if !p.matchType(models.TokenTypeRParen) {
		if s.Parameters, err = p.bigQueryFunctionColumns(models.TokenTypeRParen); err != nil {
			return nil, err
		}
	}
	if p.isUnquotedWord("RETURNS") {
		p.advance()
		if !p.matchType(models.TokenTypeTable) || !p.matchType(models.TokenTypeLt) {
			return nil, p.expectedError("TABLE<")
		}
		if s.Returns, err = p.bigQueryFunctionColumns(models.TokenTypeGt); err != nil {
			return nil, err
		}
	}
	if s.Options, err = p.parseTableOptions(bigQueryOptionSpecs, nil); err != nil {
		return nil, err
	}
	if !p.matchType(models.TokenTypeAs) {
		return nil, p.expectedError("AS query")
	}
	s.Parenthesized = p.matchType(models.TokenTypeLParen)
	if s.Query, err = p.parseSubquery(); err != nil {
		return nil, err
	}
	if s.Parenthesized && !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after table function query")
	}
	return s, nil
}

func (p *Parser) bigQueryFunctionColumns(end models.TokenType) ([]ast.ColumnDef, error) {
	var cols []ast.ColumnDef
	for {
		if !p.isIdentifier() {
			return nil, p.expectedError("name")
		}
		col := ast.ColumnDef{Name: p.currentToken.Token.Value, NameQuote: p.currentNameQuote()}
		p.advance()
		typ, err := p.parseColumnType()
		if err != nil {
			return nil, err
		}
		col.Type = typ
		cols = append(cols, col)
		if p.matchType(end) {
			return cols, nil
		}
		if !p.matchType(models.TokenTypeComma) {
			return nil, p.expectedError("end of column list or comma")
		}
	}
}
