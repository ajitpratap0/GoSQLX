// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) mysqlMariaDBColumnAttribute(c *ast.ColumnConstraint, dataType string) (bool, error) {
	if p.currentToken.Token.Quote != 0 {
		return false, nil
	}
	switch p.wordAt(0) {
	case "KEY":
		c.Type = "KEY"
		p.advance()
	case "ASCII", "UNICODE", "BINARY":
		base, _, _ := strings.Cut(dataType, "(")
		switch strings.ToUpper(base) {
		case "CHAR", "CHARACTER", "VARCHAR", "CHAR VARYING", "CHARACTER VARYING",
			"NCHAR", "NVARCHAR", "NATIONAL CHAR", "NATIONAL CHARACTER", "NATIONAL VARCHAR",
			"TINYTEXT", "TEXT", "MEDIUMTEXT", "LONGTEXT", "ENUM", "SET":
		default:
			return false, nil
		}
		c.Type = p.wordAt(0)
		p.advance()
	case "COLUMN_FORMAT":
		if p.dialectTyped != dialect.MySQL {
			return false, nil
		}
		return true, p.mysqlMariaDBColumnMode(c, "FIXED", "DYNAMIC", "DEFAULT")
	case "STORAGE":
		return true, p.mysqlMariaDBColumnMode(c, "DISK", "MEMORY", "DEFAULT")
	default:
		return false, nil
	}
	return true, nil
}

func (p *Parser) mysqlMariaDBColumnMode(c *ast.ColumnConstraint, modes ...string) error {
	c.Type = p.wordAt(0)
	p.advance()
	for _, mode := range modes {
		if p.isUnquotedWord(mode) {
			c.Value = mode
			p.advance()
			return nil
		}
	}
	return p.expectedError(strings.Join(modes, ", ") + " after " + c.Type)
}

func (p *Parser) mysqlMariaDBIndexName(c *ast.TableConstraint) {
	// Keep the SQL Server key modifiers out of the MySQL grammar. They
	// can still be used as delimited index names.
	if c.Type == "PRIMARY KEY" && (p.isUnquotedWord("CLUSTERED") || p.isUnquotedWord("NONCLUSTERED")) {
		return
	}
	if p.isWordToken() && !p.isUnquotedWord("USING") {
		c.IndexName = p.currentToken.Token.Value
		c.IndexNameQuote = p.currentNameQuote()
		p.advance()
	}
}

func (p *Parser) mysqlMariaDBUnnamedIndexMethod(next models.Token) bool {
	if next.Type != models.TokenTypeUsing || next.Quote != 0 || p.peekAt(3).Token.Type != models.TokenTypeLParen {
		return false
	}
	return p.peekValueIs(2, "BTREE") || p.peekValueIs(2, "HASH") || p.peekValueIs(2, "RTREE")
}

func (p *Parser) mysqlMariaDBDropTablesAt(offset int) bool {
	return p.dialectTyped.IsMySQLFamily() && p.wordAt(offset) == "TABLES"
}

func (p *Parser) mysqlDropIndexOptions(stmt *ast.DropStatement) error {
	for p.isUnquotedWord("ALGORITHM") || p.isUnquotedWord("LOCK") {
		opt := p.mysqlMariaDBOptionHead(p.wordAt(0), 1, true)
		for i := range stmt.IndexOptions {
			if stmt.IndexOptions[i].Name == opt.Name {
				return p.duplicateClauseError(opt.Name)
			}
		}
		mode := p.wordAt(0)
		if opt.Name == "ALGORITHM" && keywordIn(mode, "DEFAULT", "INPLACE", "COPY", "INSTANT") == "" ||
			opt.Name == "LOCK" && keywordIn(mode, "DEFAULT", "NONE", "SHARED", "EXCLUSIVE") == "" {
			return p.expectedError("valid " + opt.Name + " mode")
		}
		opt.Value = mode
		p.advance()
		stmt.IndexOptions = append(stmt.IndexOptions, opt)
	}
	return nil
}

func (p *Parser) mysqlMariaDBCreateIndexMethod(stmt *ast.CreateIndexStatement) error {
	p.advance() // USING
	if stmt.Name == "" || stmt.Kind == "FULLTEXT" || stmt.Kind == "SPATIAL" {
		return p.expectedError("ON after index name")
	}
	switch p.wordAt(0) {
	case "BTREE", "HASH":
	case "RTREE":
		if p.dialectTyped != dialect.MariaDB {
			return p.expectedError("BTREE or HASH")
		}
	default:
		return p.expectedError("index method")
	}
	stmt.Using, stmt.UsingBeforeOn = p.currentToken.Token.Value, true
	p.advance()
	return nil
}

func (p *Parser) mysqlMariaDBIndexOption(stmt *ast.CreateIndexStatement) (ast.TableOption, bool, error) {
	var opt ast.TableOption
	switch {
	case stmt.Kind == "FULLTEXT" && p.isType(models.TokenTypeWith) && p.peekValueIs(1, "PARSER"):
		opt = p.mysqlMariaDBOptionHead("WITH PARSER", 2, false)
		err := p.mysqlMariaDBOptionName(&opt)
		return opt, true, err
	case p.dialectTyped == dialect.MySQL && (p.isUnquotedWord("ENGINE_ATTRIBUTE") || p.isUnquotedWord("SECONDARY_ENGINE_ATTRIBUTE")):
		opt = p.mysqlMariaDBOptionHead(p.wordAt(0), 1, true)
		err := p.mysqlMariaDBOptionString(&opt)
		return opt, true, err
	}
	return opt, false, nil
}

func (p *Parser) mysqlMariaDBCreateTableOption(stmt *ast.CreateTableStatement) (bool, error) {
	offset := 0
	if len(stmt.Options) > 0 && p.isType(models.TokenTypeComma) {
		offset++
	}
	name, words := p.mysqlMariaDBTableOptionAt(offset)
	if name == "" {
		return false, nil
	}
	if offset != 0 {
		p.advance()
	}
	opt, err := p.mysqlMariaDBSpecialTableOption(name, words)
	if err == nil {
		stmt.Options = append(stmt.Options, opt)
	}
	return true, err
}

func (p *Parser) mysqlMariaDBTableOptionAt(offset int) (string, int) {
	switch p.wordAt(offset) {
	case "CONNECTION":
		return "CONNECTION", 1
	case "SECONDARY_ENGINE":
		return "SECONDARY_ENGINE", 1
	case "CHAR":
		if p.wordAt(offset+1) == "SET" {
			return "CHAR SET", 2
		}
	case "DEFAULT":
		if p.wordAt(offset+1) == "CHAR" && p.wordAt(offset+2) == "SET" {
			return "DEFAULT CHAR SET", 3
		}
	}
	return "", 0
}

func (p *Parser) mysqlMariaDBSpecialTableOption(name string, words int) (ast.TableOption, error) {
	opt := p.mysqlMariaDBOptionHead(name, words, true)
	if name == "CONNECTION" {
		err := p.mysqlMariaDBOptionString(&opt)
		return opt, err
	}
	if name == "SECONDARY_ENGINE" && p.isType(models.TokenTypeNull) {
		opt.Value = "NULL"
		p.advance()
		return opt, nil
	}
	err := p.mysqlMariaDBOptionName(&opt)
	return opt, err
}

func (p *Parser) mysqlMariaDBPartitionOptions(def *ast.PartitionDefinition) error {
	// A FROM bound and MySQL partition options use different grammars.
	if def.From != nil {
		return nil
	}
	for {
		name, words, eq := p.wordAt(0), 1, true
		switch name {
		case "ENGINE", "COMMENT", "MAX_ROWS", "MIN_ROWS":
		case "STORAGE":
			if !p.peekValueIs(1, "ENGINE") || p.dialectTyped != dialect.MySQL {
				return nil
			}
			name, words = "STORAGE ENGINE", 2
		case "DATA", "INDEX":
			if !p.peekValueIs(1, "DIRECTORY") {
				return nil
			}
			name, words = name+" DIRECTORY", 2
		case "TABLESPACE":
			// Keep the original leaf for a TABLESPACE that precedes all
			// the extended options.
			if len(def.TableOptions()) == 0 {
				if err := p.mysqlMariaDBPartitionTablespace(def); err != nil {
					return err
				}
				continue
			}
			eq = false
		default:
			return nil
		}
		opt := p.mysqlMariaDBOptionHead(name, words, eq)
		var err error
		switch name {
		case "COMMENT", "DATA DIRECTORY", "INDEX DIRECTORY":
			err = p.mysqlMariaDBOptionString(&opt)
		case "MAX_ROWS", "MIN_ROWS":
			err = p.mysqlMariaDBOptionNumber(&opt)
		default:
			err = p.mysqlMariaDBOptionName(&opt)
		}
		if err != nil {
			return err
		}
		def.AppendTableOption(opt)
	}
}

func (p *Parser) mysqlMariaDBPartitionTablespace(def *ast.PartitionDefinition) error {
	if def.Tablespace != "" {
		return p.duplicateClauseError("TABLESPACE")
	}
	p.advance()
	if !p.isIdentifier() && !p.isNonReservedKeyword() {
		return p.expectedError("tablespace name")
	}
	def.Tablespace = p.currentToken.Token.Value
	p.advance()
	return nil
}

func (p *Parser) mysqlMariaDBOptionHead(name string, words int, allowEquals bool) ast.TableOption {
	opt := ast.TableOption{Name: name, Pos: p.currentLocation(), Form: ast.TableOptionSpaced}
	for i := 0; i < words; i++ {
		p.advance()
	}
	if allowEquals && p.matchType(models.TokenTypeEq) {
		opt.Form = ast.TableOptionEquals
	}
	return opt
}

func (p *Parser) mysqlMariaDBOptionName(opt *ast.TableOption) error {
	if !p.isWordToken() || p.currentToken.Token.Type == models.TokenTypeDoubleQuotedString && !p.isQuotedIdentifierToken() {
		return p.expectedError("name after " + opt.Name)
	}
	opt.Value, opt.ValueQuote = p.currentToken.Token.Value, p.currentNameQuote()
	p.advance()
	return nil
}

func (p *Parser) mysqlMariaDBOptionString(opt *ast.TableOption) error {
	if !p.isStringLiteral() && !p.isType(models.TokenTypeDoubleQuotedString) {
		return p.expectedError("string after " + opt.Name)
	}
	opt.Value, opt.ValueKind = p.currentToken.Token.Value, ast.TableOptionString
	p.advance()
	return nil
}

func (p *Parser) mysqlMariaDBOptionNumber(opt *ast.TableOption) error {
	if _, ok := p.isPlainIntToken(); !p.isType(models.TokenTypeNumber) || !ok {
		return p.expectedError("integer after " + opt.Name)
	}
	opt.Value, opt.ValueKind = p.currentToken.Token.Value, ast.TableOptionNumber
	p.advance()
	return nil
}
