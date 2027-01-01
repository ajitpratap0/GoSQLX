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

func (p *Parser) sqlServerXMLIndexAhead() bool {
	return p.isUnquotedWord("XML") && p.peekTypeAt(1) == models.TokenTypeIndex ||
		p.isType(models.TokenTypePrimary) && p.wordAt(1) == "XML" && p.peekTypeAt(2) == models.TokenTypeIndex
}

func (p *Parser) parseSQLServerXMLIndex() (ast.Statement, error) {
	kind := "XML"
	if p.matchType(models.TokenTypePrimary) {
		kind = "PRIMARY XML"
	}
	p.advance() // XML
	p.advance() // INDEX
	return p.parseCreateIndex(false, kind)
}

func (p *Parser) parseSQLServerSpecialIndex(stmt *ast.CreateIndexStatement, kind string) (*ast.CreateIndexStatement, error) {
	if stmt.Unique || stmt.Concurrently || stmt.IfNotExists || stmt.Only || stmt.Name == "" {
		return nil, p.expectedError("SQL Server " + kind + " index name and table")
	}
	cols, quotes, err := p.parseConstraintColumnListQuoted()
	if err != nil {
		return nil, err
	}
	if len(cols) != 1 {
		return nil, p.expectedError("one " + kind + " index column")
	}
	stmt.Kind = kind
	stmt.Columns = []ast.IndexColumn{{Column: cols[0], ColumnQuote: nameQuoteAt(quotes, 0)}}
	x := &ast.SQLServerIndexOptions{}
	stmt.SQLServer = x
	switch {
	case kind == "XML":
		if !p.takeWords("USING", "XML", "INDEX") {
			return nil, p.expectedError("USING XML INDEX after secondary XML index column")
		}
		x.PrimaryXML, err = p.parseSQLServerObjectName("primary XML index name")
		if err != nil {
			return nil, err
		}
		if !p.matchType(models.TokenTypeFor) {
			return nil, p.expectedError("FOR after primary XML index name")
		}
		switch p.wordAt(0) {
		case "PATH", "VALUE", "PROPERTY":
			x.XMLKind = p.wordAt(0)
			p.advance()
		case "":
			// A secondary selective XML index names one promoted path.
			if !p.matchType(models.TokenTypeLParen) {
				return nil, p.expectedError("PATH, VALUE or PROPERTY after FOR")
			}
			if !p.isIdentifier() && !p.isNonReservedKeyword() && !p.isWordToken() {
				return nil, p.expectedError("path name after FOR (")
			}
			x.XMLPath = p.currentColumnIdent()
			p.advance()
			if !p.matchType(models.TokenTypeRParen) {
				return nil, p.expectedError(") after path name")
			}
		default:
			return nil, p.expectedError("PATH, VALUE or PROPERTY after FOR")
		}
	case kind == "SPATIAL" && p.matchType(models.TokenTypeUsing):
		switch p.wordAt(0) {
		case "GEOMETRY_GRID", "GEOMETRY_AUTO_GRID", "GEOGRAPHY_GRID", "GEOGRAPHY_AUTO_GRID":
			x.Tessellation = p.wordAt(0)
			p.advance()
		default:
			return nil, p.expectedError("spatial tessellation scheme")
		}
	}
	if p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
		p.advance()
		x.With, err = p.parseSQLServerOptionList(false)
		if err != nil {
			return nil, err
		}
		for _, opt := range x.With {
			switch opt.Name {
			case "BOUNDING_BOX":
				if kind != "SPATIAL" || len(opt.Arguments) != 4 {
					return nil, p.expectedError("four BOUNDING_BOX coordinates on a spatial index")
				}
			case "GRIDS":
				if kind != "SPATIAL" || len(opt.Arguments) < 1 || len(opt.Arguments) > 4 {
					return nil, p.expectedError("one to four GRIDS levels on a spatial index")
				}
			}
		}
	}
	if kind == "SPATIAL" && p.matchType(models.TokenTypeOn) {
		x.On, err = p.parseSQLServerPlacement()
		if err != nil {
			return nil, err
		}
		if x.On.PartitionColumn != nil {
			return nil, p.expectedError("spatial index filegroup")
		}
	}
	return stmt, nil
}
