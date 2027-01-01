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

// parseSQLServerDropIndexes starts after the already-parsed first ON table.
func (p *Parser) parseSQLServerDropIndexes(stmt *ast.DropStatement) error {
	table := ast.ObjectName{Name: stmt.OnTable, Quote: stmt.OnTableQuote}
	table.SetNameDots(stmt.OnTableDots())
	x := &ast.SQLServerDropIndexes{}
	stmt.SQLServerIndexes = x
	for {
		target := ast.SQLServerDropIndexTarget{Table: table}
		if table.Name != "" && p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
			p.advance()
			var err error
			target.Options, err = p.parseSQLServerDropIndexOptions()
			if err != nil {
				return err
			}
		}
		x.Targets = append(x.Targets, target)
		if !p.matchType(models.TokenTypeComma) {
			return nil
		}
		name, err := p.parseSQLServerObjectName("index name")
		if err != nil {
			return err
		}
		n := len(stmt.Names)
		stmt.NameQuotes = nameQuoteList(stmt.NameQuotes, n, name.Quote)
		if name.NameDots() != 0 {
			stmt.SetNameDots(n, name.NameDots())
		}
		stmt.Names = append(stmt.Names, name.Name)
		table = ast.ObjectName{}
		if p.matchType(models.TokenTypeOn) {
			table, err = p.parseSQLServerObjectName("table name after ON")
			if err != nil {
				return err
			}
		}
	}
}

func (p *Parser) parseSQLServerDropIndexOptions() ([]ast.SQLServerOption, error) {
	p.advance() // (
	var opts []ast.SQLServerOption
	for {
		var opt ast.SQLServerOption
		var err error
		switch p.wordAt(0) {
		case "MOVE":
			p.advance()
			if !p.isUnquotedWord("TO") {
				return nil, p.expectedError("TO after MOVE")
			}
			p.advance()
			opt.Name = "MOVE TO"
			opt.Placement, err = p.parseSQLServerPlacement()
		case "FILESTREAM_ON":
			p.advance()
			opt.Name = "FILESTREAM_ON"
			opt.Placement, err = p.parseSQLServerPlacement()
		case "ONLINE", "MAXDOP":
			opt, err = p.parseSQLServerOption(true)
			if err == nil && (opt.Name == "ONLINE" && !sqlServerOnOff(&opt) ||
				opt.Name == "MAXDOP" && opt.ValueKind != ast.TableOptionNumber) {
				return nil, p.expectedError("ONLINE = ON or OFF, or MAXDOP = n")
			}
		default:
			return nil, p.expectedError("ONLINE, MAXDOP, MOVE TO or FILESTREAM_ON")
		}
		if err != nil {
			return nil, err
		}
		opts = append(opts, opt)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after DROP INDEX options")
	}
	return opts, nil
}
