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

// sqlServerCopySourceAhead distinguishes a load from the other dialects'
// stage and query forms. The optional target column mappings can contain
// parenthesized expressions.
func (p *Parser) sqlServerCopySourceAhead() bool {
	depth := 0
	for i := p.currentPos + 2; i < len(p.tokens); i++ {
		switch p.tokens[i].Token.Type {
		case models.TokenTypeLParen:
			depth++
		case models.TokenTypeRParen:
			depth--
			if depth < 0 {
				return false
			}
		case models.TokenTypeSemicolon, models.TokenTypeEOF:
			return false
		case models.TokenTypeFrom:
			if depth == 0 {
				t := p.tokenAt(i - p.currentPos + 1).Token.Type
				return t == models.TokenTypeSingleQuotedString || t == models.TokenTypeString
			}
		}
	}
	return false
}

// SQL Server's dialect includes the COPY INTO load form used by Azure
// Synapse and Fabric. Sources are quoted external paths.
func (p *Parser) parseSQLServerCopy() (ast.Statement, error) {
	s := &ast.CopyIntoStatement{SQLServer: &ast.SQLServerCopySource{}}
	s.Pos = p.currentLocation()
	p.advance() // COPY
	p.advance() // INTO
	var err error
	if s.Into, err = p.parseSQLServerObjectName("COPY INTO target table"); err != nil {
		return nil, err
	}
	if p.matchType(models.TokenTypeLParen) {
		if err := p.parseSQLServerCopyColumns(s); err != nil {
			return nil, err
		}
	}
	if !p.matchType(models.TokenTypeFrom) {
		return nil, p.expectedError("FROM after COPY INTO target")
	}
	for {
		if !p.isStringLiteral() {
			return nil, p.expectedError("quoted external path after COPY INTO FROM")
		}
		s.SQLServer.Locations = append(s.SQLServer.Locations, p.parseStringLiteralExpr())
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if p.isType(models.TokenTypeWith) && p.peekTypeAt(1) == models.TokenTypeLParen {
		p.advance()
		if s.Options, err = p.parseSQLServerCopyOptions(); err != nil {
			return nil, err
		}
	}
	s.End = p.tokens[p.currentPos-1].End
	return s, nil
}

func (p *Parser) parseSQLServerCopyColumns(s *ast.CopyIntoStatement) error {
	for {
		if !p.isOptionNameToken(0) {
			return p.expectedError("COPY INTO target column")
		}
		from := p.currentPos
		col := p.parseColumnName()
		name := ast.ObjectName{Name: col.Name, Quote: col.Quotes}
		if strings.IndexByte(col.Name, '.') >= 0 {
			name.SetNameDots(p.recoverNameDots(from))
		}
		s.Columns = append(s.Columns, name)
		m := ast.SQLServerCopyColumn{}
		var err error
		if p.matchType(models.TokenTypeDefault) {
			if m.Default, err = p.parseExpression(); err != nil {
				return err
			}
		}
		if p.isType(models.TokenTypeNumber) {
			if n, ok := p.isPlainIntToken(); !ok || n < 1 {
				return p.expectedError("positive source field number")
			}
			if m.Ordinal, err = p.sqlServerPartitionNumber(); err != nil {
				return err
			}
		}
		s.SQLServer.ColumnMappings = append(s.SQLServer.ColumnMappings, m)
		if !p.matchType(models.TokenTypeComma) {
			break
		}
	}
	if !p.matchType(models.TokenTypeRParen) {
		return p.expectedError(") after COPY INTO columns")
	}
	return nil
}

func (p *Parser) parseSQLServerCopyOptions() ([]ast.StatementOption, error) {
	p.advance() // (
	var opts []ast.StatementOption
	for {
		name := p.wordAt(0)
		opt := ast.StatementOption{Name: name}
		p.advance()
		if !p.matchType(models.TokenTypeEq) {
			return nil, p.expectedError("= after COPY INTO option name")
		}
		var err error
		switch name {
		case "CREDENTIAL", "ERRORFILE_CREDENTIAL":
			opt.Options, err = p.parseSQLServerCopyCredential()
			opt.CommaSeparated = true
		case "FIRSTROW", "MAXERRORS":
			if _, ok := p.isPlainIntToken(); !ok {
				return nil, p.expectedError("integer COPY INTO option value")
			}
			opt.Expr, err = p.parsePrimaryExpression()
		case "FILE_TYPE", "ERRORFILE", "COMPRESSION", "FIELDQUOTE",
			"FIELDTERMINATOR", "ROWTERMINATOR", "DATEFORMAT", "ENCODING", "IDENTITY_INSERT":
			if !p.isStringLiteral() {
				return nil, p.expectedError("string COPY INTO option value")
			}
			if name == "FILE_TYPE" {
				v := p.currentToken.Token.Value
				if !strings.EqualFold(v, "CSV") && !strings.EqualFold(v, "PARQUET") && !strings.EqualFold(v, "ORC") {
					return nil, p.expectedError("CSV, PARQUET or ORC file type")
				}
			}
			opt.Expr = p.parseStringLiteralExpr()
		default:
			return nil, p.expectedError("COPY INTO load option")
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
		return nil, p.expectedError(") after COPY INTO options")
	}
	return opts, nil
}

func (p *Parser) parseSQLServerCopyCredential() ([]ast.StatementOption, error) {
	if !p.matchType(models.TokenTypeLParen) || !p.isUnquotedWord("IDENTITY") {
		return nil, p.expectedError("(IDENTITY = '...') for COPY INTO credential")
	}
	p.advance()
	if !p.matchType(models.TokenTypeEq) || !p.isStringLiteral() {
		return nil, p.expectedError("= followed by a quoted credential identity")
	}
	opts := []ast.StatementOption{{Name: "IDENTITY", Expr: p.parseStringLiteralExpr()}}
	if p.matchType(models.TokenTypeComma) {
		if !p.isUnquotedWord("SECRET") {
			return nil, p.expectedError("SECRET after credential identity")
		}
		p.advance()
		if !p.matchType(models.TokenTypeEq) || !p.isStringLiteral() {
			return nil, p.expectedError("= followed by a quoted credential secret")
		}
		opts = append(opts, ast.StatementOption{Name: "SECRET", Expr: p.parseStringLiteralExpr()})
	}
	if !p.matchType(models.TokenTypeRParen) {
		return nil, p.expectedError(") after COPY INTO credential")
	}
	return opts, nil
}
