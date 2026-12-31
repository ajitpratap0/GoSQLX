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
)

func (p *Parser) parseSQLServerXMLNodes(ref *ast.TableReference) error {
	if !strings.HasPrefix(ref.Name, "@") || !p.peekValueIs(1, "NODES") || !p.isSQLServerMethodCall() {
		return nil
	}
	variable := &ast.Identifier{Name: ref.Name, Pos: p.currentLocation()}
	call, err := p.parseMethodCall(variable, true)
	if err != nil {
		return err
	}
	if len(call.Args) != 1 {
		return p.expectedError("one XQuery argument to nodes()")
	}
	if x, ok := call.Args[0].(*ast.LiteralValue); !ok || !strings.EqualFold(x.Type, "STRING") {
		return p.expectedError("XQuery string literal")
	}
	sqlServerTableSource(ref).Method = call
	return nil
}

func (p *Parser) parseSQLServerOpenRowsetSchema(ref *ast.TableReference) error {
	call := ref.TableFunc
	if call.NameQuote != 0 || !equalsUpper(call.Name, "OPENROWSET") || len(call.Arguments) == 0 {
		return nil
	}
	if bulk, ok := call.Arguments[0].(*ast.KeywordArgument); !ok || bulk.Keyword != "BULK" {
		return nil
	}
	// A schema starts with a column name and type. Leave existing
	// OPENROWSET table hints to the table-hint parser.
	if p.peekTypeAt(1) != models.TokenTypeLParen || !p.isOptionNameToken(2) || !p.isOptionNameToken(3) {
		return nil
	}
	cols, err := p.parseSQLServerRowsetSchema(true)
	if err != nil {
		return err
	}
	sqlServerTableSource(ref).Schema = cols
	return nil
}

// parseSQLServerRowsetSchema reads WITH (name type, ...). The BULK variant
// also allows a collation, a source field ordinal, and a column path.
func (p *Parser) parseSQLServerRowsetSchema(bulk bool) ([]ast.SQLServerRowsetColumn, error) {
	if !p.matchType(models.TokenTypeWith) || !p.matchType(models.TokenTypeLParen) {
		return nil, p.expectedError("WITH (column_name data_type, ...)")
	}
	var cols []ast.SQLServerRowsetColumn
	for {
		if !p.isOptionNameToken(0) {
			return nil, p.expectedError("rowset column name")
		}
		col := ast.SQLServerRowsetColumn{Name: p.parseColumnName()}
		var err error
		if col.Type, err = p.parseDataType(); err != nil {
			return nil, err
		}
		if bulk {
			if p.matchType(models.TokenTypeCollate) {
				col.Collation, err = p.parseSQLServerObjectName("collation name")
				if err != nil {
					return nil, err
				}
			}
			if p.isType(models.TokenTypeNumber) {
				if col.Ordinal, err = p.sqlServerPartitionNumber(); err != nil {
					return nil, err
				}
			}
			if p.isStringLiteral() {
				col.Path = p.parseStringLiteralExpr()
			}
		}
		cols = append(cols, col)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after rowset schema")
	}
	return cols, nil
}
