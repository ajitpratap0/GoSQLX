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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) parseSQLServerConstraintTail(t *ast.ConstraintTail) (*ast.ConstraintTail, error) {
	hash := t != nil && t.SQLServer != nil && t.SQLServer.Hash
	with := p.isType(models.TokenTypeWith) && (p.peekTypeAt(1) == models.TokenTypeLParen || p.peekValueIs(1, "FILLFACTOR"))
	if !with && !p.isType(models.TokenTypeOn) {
		if hash {
			return nil, p.expectedError("WITH (BUCKET_COUNT = n) after HASH index")
		}
		return t, nil
	}
	if t == nil {
		t = &ast.ConstraintTail{}
	}
	if t.SQLServer == nil {
		t.SQLServer = &ast.SQLServerConstraintOptions{}
	}
	x := t.SQLServer
	if with {
		p.advance() // WITH
		var err error
		if p.isType(models.TokenTypeLParen) {
			x.With, err = p.parseSQLServerOptionList(false)
		} else {
			var opt ast.SQLServerOption
			opt, err = p.parseSQLServerOption(false)
			x.With, x.LegacyFillfactor = []ast.SQLServerOption{opt}, true
		}
		if err != nil {
			return nil, err
		}
		for _, opt := range x.With {
			if len(opt.Arguments) > 0 {
				return nil, p.expectedError("key constraint option value")
			}
		}
	}
	if hash {
		if len(x.With) != 1 || x.With[0].Name != "BUCKET_COUNT" || x.With[0].ValueKind != ast.TableOptionNumber {
			return nil, p.expectedError("WITH (BUCKET_COUNT = n) after HASH index")
		}
		return t, nil
	}
	if p.matchType(models.TokenTypeOn) {
		n, err := p.parseSQLServerPlacement()
		if err != nil {
			return nil, err
		}
		x.On = n
	}
	return t, nil
}

func (p *Parser) parseSQLServerPlacement() (*ast.SQLServerPlacement, error) {
	if !p.isOptionNameToken(0) {
		return nil, p.expectedError("filegroup or partition scheme name")
	}
	x := &ast.SQLServerPlacement{Name: p.currentToken.Token.Value, Quote: p.aliasNameQuote()}
	p.advance()
	if p.matchType(models.TokenTypeLParen) {
		if !p.isOptionNameToken(0) {
			return nil, p.expectedError("partition column")
		}
		x.PartitionColumn = p.parseColumnName()
		if !p.matchType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after partition column")
		}
	}
	return x, nil
}

func (p *Parser) parseSQLServerOptionList(nested bool) ([]ast.SQLServerOption, error) {
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( before options")
	}
	var opts []ast.SQLServerOption
	for {
		opt, err := p.parseSQLServerOption(nested)
		if err != nil {
			return nil, err
		}
		opts = append(opts, opt)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after options")
	}
	return opts, nil
}

func (p *Parser) parseSQLServerOption(nested bool) (ast.SQLServerOption, error) {
	opt := ast.SQLServerOption{OptionParam: ast.OptionParam{Name: p.wordAt(0), HasValue: true}}
	if opt.Name == "" {
		return opt, p.expectedError("option name")
	}
	p.advance()
	if !p.matchType(models.TokenTypeEq) {
		return opt, p.expectedError("= after option name")
	}
	if !nested && p.isType(models.TokenTypeLParen) && (opt.Name == "BOUNDING_BOX" || opt.Name == "GRIDS") {
		var err error
		opt.Arguments, err = p.parseParenExprList()
		return opt, err
	}
	switch {
	case p.isStringLiteral():
		opt.ValueKind = ast.TableOptionString
	case p.isType(models.TokenTypeNumber):
		if _, ok := p.isPlainIntToken(); !ok {
			return opt, p.expectedError("integer option value")
		}
		opt.ValueKind = ast.TableOptionNumber
	case p.wordAt(0) == "":
		return opt, p.expectedError("option value")
	}
	opt.Value = p.currentToken.Token.Value
	p.advance()
	switch opt.Name {
	case "ONLINE":
		if !nested && p.isType(models.TokenTypeLParen) {
			p.advance()
			if !p.isUnquotedWord("WAIT_AT_LOW_PRIORITY") {
				return opt, p.expectedError("WAIT_AT_LOW_PRIORITY after ONLINE")
			}
			p.advance()
			var err error
			opt.WaitAtLowPriority, err = p.parseSQLServerOptionList(true)
			if err != nil {
				return opt, err
			}
			if !p.matchType(models.TokenTypeRParen) {
				return opt, p.expectedError(") after WAIT_AT_LOW_PRIORITY")
			}
		}
	case "IGNORE_DUP_KEY":
		if !nested && p.isType(models.TokenTypeLParen) && p.peekValueIs(1, "SUPPRESS_MESSAGES") {
			var err error
			if opt.Sub, err = p.parseSQLServerOptionList(true); err != nil {
				return opt, err
			}
		}
	case "MAX_DURATION", "COMPRESSION_DELAY":
		opt.Minutes = p.isUnquotedWord("MINUTES")
		if opt.Minutes {
			p.advance()
		}
	case "DATA_COMPRESSION", "XML_COMPRESSION":
		if p.isType(models.TokenTypeOn) && p.peekValueIs(1, "PARTITIONS") {
			var err error
			opt.Partitions, err = p.parseSQLServerOptionPartitions()
			if err != nil {
				return opt, err
			}
		}
	}
	return opt, nil
}

func (p *Parser) parseSQLServerOptionPartitions() ([]ast.SQLServerPartitionRange, error) {
	p.advance() // ON
	p.advance() // PARTITIONS
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after PARTITIONS")
	}
	var parts []ast.SQLServerPartitionRange
	for {
		if _, ok := p.isPlainIntToken(); !ok {
			return nil, p.expectedError("partition number")
		}
		part := ast.SQLServerPartitionRange{First: p.currentToken.Token.Value}
		p.advance()
		if p.isUnquotedWord("TO") {
			p.advance()
			if _, ok := p.isPlainIntToken(); !ok {
				return nil, p.expectedError("partition number after TO")
			}
			part.Last = p.currentToken.Token.Value
			p.advance()
		}
		parts = append(parts, part)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after partition list")
	}
	return parts, nil
}

// Use the same key-part and storage-clause grammar in CREATE and ALTER.
func (p *Parser) parseAlterConstraintBody(name string, quote ast.NameQuote) (*ast.TableConstraint, error) {
	var c *ast.TableConstraint
	var err error
	if p.dialectTyped != dialect.SQLServer {
		if i := p.legacyClusteringWordAt(); i > 0 {
			return p.parseLegacyClusteredConstraint(i, name, quote)
		}
	}
	if p.isType(models.TokenTypeDefault) && p.alterDialect(dialectSQLServer) {
		c, err = p.parseDefaultForConstraint()
	} else {
		c, err = p.parseTableConstraintMode(p.dialectTyped == dialect.SQLServer || p.dialectTyped.IsMySQLFamily())
	}
	if err == nil && name != "" {
		c.Name, c.NameQuote = name, quote
	}
	return c, err
}

// Older parser entry points outside SQL Server read the unordered key list.
// The SQL Server parser alone adds ordered clustered keys and typed options.
func (p *Parser) legacyClusteringWordAt() int {
	i := p.currentPos
	switch p.currentToken.Token.Type {
	case models.TokenTypePrimary:
		i += 2
	case models.TokenTypeUnique:
		i++
	default:
		return 0
	}
	if w := p.utilityWord(i); w == "CLUSTERED" || w == "NONCLUSTERED" {
		return i
	}
	return 0
}

func (p *Parser) parseLegacyClusteredConstraint(i int, name string, quote ast.NameQuote) (*ast.TableConstraint, error) {
	c := &ast.TableConstraint{Name: name, NameQuote: quote, Cluster: p.utilityWord(i), Type: "UNIQUE"}
	if p.isType(models.TokenTypePrimary) {
		c.Type = "PRIMARY KEY"
		p.advance()
	}
	p.advance() // KEY or UNIQUE
	p.advance() // CLUSTERED / NONCLUSTERED
	var err error
	c.Columns, c.ColumnQuotes, err = p.parseConstraintColumnListQuoted()
	return c, err
}
