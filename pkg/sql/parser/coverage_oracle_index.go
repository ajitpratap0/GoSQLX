// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"github.com/ajitpratap0/GoSQLX/pkg/models"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
)

func (p *Parser) parseCoverageOracleIndexOptions(stmt *ast.CreateIndexStatement, opts []ast.TableOption) ([]ast.TableOption, error) {
	for {
		word := p.wordAt(0)
		if word == "" {
			return opts, nil
		}
		switch word {
		case "LOCAL", "GLOBAL":
			loc := p.currentLocation()
			p.advance()
			opts = append(opts, ast.TableOption{Name: word, Form: ast.TableOptionFlag, Pos: loc})
			if stmt.OptionsBeforePartitioning != 0 {
				return opts, p.expectedError("a single index partitioning clause")
			}
			placement := len(opts)
			if word == "GLOBAL" && p.takeWords("PARTITION", "BY") {
				if p.wordAt(0) != "HASH" && p.wordAt(0) != "RANGE" {
					return opts, p.expectedError("RANGE or HASH after GLOBAL PARTITION BY")
				}
				pb, err := p.parseCoverageOraclePartitionKey()
				if err != nil {
					return opts, err
				}
				stmt.Partitioning = pb
				stmt.OptionsBeforePartitioning = placement
				if pb.Type == "HASH" && pb.Partitions != nil {
					if p.wordAt(0) == "STORE" {
						opt, err := p.parseCoverageOracleStoreIn()
						if err != nil {
							return opts, err
						}
						opts = append(opts, opt)
					}
					continue
				}
				if !p.isType(models.TokenTypeLParen) {
					return opts, p.expectedError("partition definitions")
				}
			}
			if word == "LOCAL" && p.wordAt(0) == "STORE" {
				opt, err := p.parseCoverageOracleStoreIn()
				if err != nil {
					return opts, err
				}
				opts = append(opts, opt)
			}
			if p.isType(models.TokenTypeLParen) && p.wordAt(1) == "PARTITION" {
				defs, err := p.parseCoverageOracleIndexPartitions()
				if err != nil {
					return opts, err
				}
				stmt.PartitionDefs = defs
				stmt.OptionsBeforePartitioning = placement
			} else if stmt.Partitioning != nil {
				return opts, p.expectedError("partition definitions")
			}
		default:
			opt, ok, err := p.parseCoverageOracleIndexAttribute(word, false)
			if err != nil {
				return opts, err
			}
			if !ok {
				// Retain the shared index options already supported here.
				spec := p.matchOptionSpec(p.indexSpecs())
				if spec == nil {
					return opts, nil
				}
				opt, err = p.parseOptionSpec(spec)
				if err != nil {
					return opts, err
				}
				if !ast.OptionRenderable(&opt) {
					return opts, p.expectedError("valid index option")
				}
			}
			opts = append(opts, opt)
		}
	}
}

func (p *Parser) parseCoverageOracleIndexPartitions() ([]ast.PartitionDefinition, error) {
	p.advance() // (
	var defs []ast.PartitionDefinition
	for {
		def, err := p.parsePartitionDefinition()
		if err != nil {
			return nil, err
		}
		defs = append(defs, *def)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after index partitions")
	}
	return defs, nil
}

func (p *Parser) parseCoverageOracleStoreIn() (ast.TableOption, error) {
	opt := ast.TableOption{Name: "STORE IN", Form: ast.TableOptionArgs, Pos: p.currentLocation()}
	if !p.takeWords("STORE", "IN") || !p.matchType(models.TokenTypeLParen) {
		return opt, p.expectedError("STORE IN (tablespaces)")
	}
	for {
		if !p.isIdentifier() {
			return opt, p.expectedError("tablespace name")
		}
		opt.Args = append(opt.Args, p.parseCoverageOracleIdentifier())
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return opt, p.expectedError(") after tablespaces")
	}
	return opt, nil
}

// parseCoverageOracleIndexAttribute serves both CREATE INDEX and the physical
// attributes of a constraint's USING INDEX clause.
func (p *Parser) parseCoverageOracleIndexAttribute(word string, constraint bool) (ast.TableOption, bool, error) {
	opt := ast.TableOption{Name: word, Form: ast.TableOptionFlag, Pos: p.currentLocation()}
	switch word {
	case "PCTFREE", "INITRANS", "MAXTRANS":
		p.advance()
		if err := p.parseCoverageOracleIndexNumber(&opt); err != nil {
			return opt, true, err
		}
	case "TABLESPACE":
		p.advance()
		if !p.isIdentifier() {
			return opt, true, p.expectedError("tablespace name")
		}
		if p.isQuotedIdentifierToken() {
			opt.Form = ast.TableOptionExpression
			opt.Args = []ast.Expression{p.parseCoverageOracleIdentifier()}
		} else {
			opt.Form, opt.Value = ast.TableOptionSpaced, p.currentToken.Token.Value
			p.advance()
		}
	case "STORAGE":
		opt.Form = ast.TableOptionStorage
		var err error
		opt.Sub, err = p.parseCoverageOracleStorage()
		return opt, true, err
	case "COMPRESS":
		p.advance()
		if p.takeWords("ADVANCED") {
			opt.Name = "COMPRESS ADVANCED"
			switch p.wordAt(0) {
			case "LOW", "HIGH":
				opt.Name += " " + p.wordAt(0)
				p.advance()
			}
		} else if p.isType(models.TokenTypeNumber) {
			if err := p.parseCoverageOracleIndexNumber(&opt); err != nil {
				return opt, true, err
			}
		}
	case "PARALLEL":
		p.advance()
		if p.isType(models.TokenTypeNumber) {
			if err := p.parseCoverageOracleIndexNumber(&opt); err != nil {
				return opt, true, err
			}
		}
	case "LOGGING", "NOLOGGING", "NOCOMPRESS", "NOPARALLEL":
		p.advance()
	case "ANNOTATIONS":
		if constraint || !p.coverageOracleAnnotationsAhead() {
			return opt, false, nil
		}
		var err error
		opt, err = p.parseCoverageOracleAnnotationOption()
		return opt, true, err
	case "COMPUTE":
		if !p.takeWords("COMPUTE", "STATISTICS") {
			return opt, false, nil
		}
		opt.Name = "COMPUTE STATISTICS"
	case "NOSORT", "ONLINE", "REVERSE", "VISIBLE", "INVISIBLE", "UNUSABLE":
		if constraint {
			return opt, false, nil
		}
		p.advance()
	default:
		return opt, false, nil
	}
	return opt, true, nil
}

func (p *Parser) parseCoverageOracleIndexNumber(opt *ast.TableOption) error {
	if _, ok := p.isPlainIntToken(); !ok {
		return p.expectedError("integer after " + opt.Name)
	}
	opt.Form = ast.TableOptionSpaced
	opt.ValueKind = ast.TableOptionNumber
	opt.Value = p.currentToken.Token.Value
	p.advance()
	return nil
}

func (p *Parser) parseCoverageOracleUsingIndex(u *ast.ConstraintUsingIndex) (bool, error) {
	if p.isType(models.TokenTypeLParen) {
		p.advance()
		if !p.matchType(models.TokenTypeCreate) {
			return true, p.expectedError("CREATE INDEX after USING INDEX (")
		}
		unique := p.matchType(models.TokenTypeUnique)
		if !p.takeWords("INDEX") {
			return true, p.expectedError("INDEX")
		}
		idx, err := p.parseCreateIndex(unique, "")
		if err != nil {
			return true, err
		}
		if !p.matchType(models.TokenTypeRParen) {
			return true, p.expectedError(") after CREATE INDEX")
		}
		u.Index = idx
		return true, nil
	}
	for {
		opt, ok, err := p.parseCoverageOracleIndexAttribute(p.wordAt(0), true)
		if err != nil {
			return true, err
		}
		if !ok {
			return len(u.Options) != 0, nil
		}
		u.Options = append(u.Options, opt)
	}
}

func (p *Parser) parseCoverageOraclePartitionKey() (*ast.PartitionBy, error) {
	pb := &ast.PartitionBy{Type: p.wordAt(0)}
	p.advance() // HASH, RANGE or LIST
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after partition method")
	}
	var ids []ast.Expression
	var quoted bool
	for {
		if !p.isIdentifier() {
			return nil, p.expectedError("partition key column")
		}
		quoted = quoted || p.isQuotedIdentifierToken()
		id := p.parseCoverageOracleIdentifier()
		ids = append(ids, id)
		pb.Columns = append(pb.Columns, id.Name)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after partition key")
	}
	if quoted {
		pb.Columns, pb.Expressions = nil, ids
	}
	if pb.Type == "HASH" && p.takeWords("PARTITIONS") {
		if n, ok := p.isPlainIntToken(); !ok || n == 0 {
			return nil, p.expectedError("positive integer after PARTITIONS")
		}
		var err error
		pb.Partitions, err = p.parseNumericLit()
		if err != nil {
			return nil, err
		}
	}
	return pb, nil
}

// STORAGE parameters use an integer, a size literal or a fixed keyword.
func (p *Parser) parseCoverageOracleStorage() ([]ast.OptionParam, error) {
	p.advance() // STORAGE
	if !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("( after STORAGE")
	}
	var params []ast.OptionParam
	for {
		name := p.wordAt(0)
		if !mviewLogStorageParams[name] {
			return nil, p.expectedError("STORAGE parameter")
		}
		p.advance()
		if name == "FREELIST" {
			if !p.takeWords("GROUPS") {
				return nil, p.expectedError("GROUPS after FREELIST")
			}
			name = "FREELIST GROUPS"
		}
		value, err := p.parseCoverageOracleStorageValue(name)
		if err != nil {
			return nil, err
		}
		params = append(params, ast.OptionParam{Name: name, Value: value, HasValue: true})
		if p.matchType(models.TokenTypeRParen) {
			return params, nil
		}
	}
}

func (p *Parser) parseCoverageOracleStorageValue(name string) (string, error) {
	word := p.wordAt(0)
	switch name {
	case "BUFFER_POOL":
		if word == "KEEP" || word == "RECYCLE" || word == "DEFAULT" {
			p.advance()
			return word, nil
		}
		return "", p.expectedError("KEEP, RECYCLE or DEFAULT after BUFFER_POOL")
	case "FLASH_CACHE", "CELL_FLASH_CACHE":
		if word == "KEEP" || word == "NONE" || word == "DEFAULT" {
			p.advance()
			return word, nil
		}
		return "", p.expectedError("KEEP, NONE or DEFAULT after " + name)
	case "MAXEXTENTS", "MAXSIZE":
		if word == "UNLIMITED" {
			p.advance()
			return word, nil
		}
	}
	if _, ok := p.isPlainIntToken(); !ok {
		return "", p.expectedError("integer after " + name)
	}
	value := p.currentToken.Token.Value
	intToken := p.currentToken
	p.advance()
	if (name == "INITIAL" || name == "NEXT" || name == "MAXSIZE") && tokensAdjacent(intToken, p.currentToken) {
		switch unit := p.wordAt(0); unit {
		case "K", "M", "G", "T", "P", "E":
			value += unit
			p.advance()
		}
	}
	return value, nil
}

// Metadata can delimit a name even when case folding would preserve it.
func (p *Parser) parseCoverageOracleIdentifier() *ast.Identifier {
	quote := p.currentIdentQuote()
	id := p.parseColumnName()
	if quote != 0 {
		id.Quotes = ast.QuotedName(quote)
	}
	return id
}
