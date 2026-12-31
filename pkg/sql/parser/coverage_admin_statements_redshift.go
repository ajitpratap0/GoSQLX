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

func (p *Parser) redshiftAdministrativeKind(verb, word string, i int) string {
	switch word {
	case "IDENTITY":
		if p.wordAt(i+1) == "PROVIDER" {
			switch verb {
			case "CREATE":
				return "CREATE IDENTITY PROVIDER"
			case "ALTER":
				return "ALTER IDENTITY PROVIDER"
			case "DROP":
				return "DROP IDENTITY PROVIDER"
			}
		}
	case "MASKING":
		if verb == "ALTER" && p.dialectTyped == dialect.Redshift && p.wordAt(i+1) == "POLICY" {
			return "ALTER MASKING POLICY"
		}
	case "RLS":
		if p.wordAt(i+1) == "POLICY" {
			switch verb {
			case "ALTER":
				return "ALTER RLS POLICY"
			case "DROP":
				return "DROP RLS POLICY"
			}
		}
	case "EXTERNAL":
		if verb == "ALTER" && p.wordAt(i+1) == "SCHEMA" {
			return "ALTER EXTERNAL SCHEMA"
		}
	case "SYSTEM":
		if verb == "ALTER" && p.dialectTyped == dialect.Redshift && p.wordAt(i+1) == "SET" {
			switch p.wordAt(i + 2) {
			case "DATA_CATALOG_AUTO_MOUNT", "METADATA_SECURITY", "AUTO_MV":
				return "ALTER SYSTEM"
			}
		}
	case "PROCEDURE", "FUNCTION":
		if verb == "ALTER" && p.dialectTyped == dialect.Redshift {
			return "ALTER " + word
		}
	}
	return ""
}

func (p *Parser) parseRedshiftAdministrativeDescription() (ast.Statement, error) {
	switch {
	case p.isUnquotedWord("IDENTITY") && p.wordAt(1) == "PROVIDER":
		return p.parseAdministrativeUtility("DESC IDENTITY PROVIDER", p.currentPos-1, p.currentPos+2)
	case p.isUnquotedWord("DATASHARE") && p.peekTypeAt(1) != models.TokenTypeEOF && p.peekTypeAt(1) != models.TokenTypeSemicolon:
		p.seek(p.currentPos - 1)
		return p.redshiftDatashare()
	}
	return nil, nil
}

func (p *Parser) parseDatashareOrigin(s *ast.DatashareStatement) (ast.Statement, error) {
	if !p.acceptWords("OF") {
		return s, nil
	}
	if p.acceptWords("ACCOUNT") {
		if !p.isStringLiteral() {
			return nil, p.expectedError("account ID string")
		}
		s.OriginAccount = p.parseStringLiteralExpr()
	}
	if !p.acceptWords("NAMESPACE") || !p.isStringLiteral() {
		return nil, p.expectedError("NAMESPACE and a namespace ID string")
	}
	s.OriginNamespace = p.parseStringLiteralExpr()
	return s, nil
}

func (p *Parser) parseRefreshDependencyMode() ast.RefreshDependencyMode {
	switch p.wordAt(0) {
	case "CASCADE":
		p.advance()
		return ast.RefreshCascade
	case "RESTRICT":
		p.advance()
		return ast.RefreshRestrict
	}
	return ast.RefreshDefault
}

var redshiftAdministrativeForms = []utilityForm{
	{"CREATE IDENTITY PROVIDER", dialectRedshift, `CREATE IDENTITY PROVIDER <id> TYPE {AZURE NAMESPACE <str> PARAMETERS <str>
		| AWSIDC NAMESPACE <str> APPLICATION_ARN <str> IAM_ROLE <str>}`},
	{"ALTER IDENTITY PROVIDER", dialectRedshift, `ALTER IDENTITY PROVIDER <id> {ENABLE | DISABLE | {{NAMESPACE | PARAMETERS | APPLICATION_ARN | IAM_ROLE} <str>}... [ENABLE | DISABLE]}`},
	{"DROP IDENTITY PROVIDER", dialectRedshift, `DROP IDENTITY PROVIDER <id> [CASCADE | RESTRICT]`},
	{"DESC IDENTITY PROVIDER", dialectRedshift, `DESC IDENTITY PROVIDER <id>`},
	{"ALTER SYSTEM", dialectRedshift, `ALTER SYSTEM SET {DATA_CATALOG_AUTO_MOUNT | METADATA_SECURITY | AUTO_MV} {= | TO} {ON | OFF | TRUE | FALSE}`},
	{"ALTER MASKING POLICY", dialectRedshift, `ALTER MASKING POLICY <id> USING ( <expr> )`},
	{"ALTER RLS POLICY", dialectRedshift, `ALTER RLS POLICY <id> [WITH ( {<id> <type>},... )] [AS <id>] USING ( <expr> )`},
	{"DROP RLS POLICY", dialectRedshift, `DROP RLS POLICY $IFX <id> [CASCADE | RESTRICT]`},
	{"ALTER EXTERNAL SCHEMA", dialectRedshift, `ALTER EXTERNAL SCHEMA <id> OWNER TO <id>`},
	{"ALTER PROCEDURE", dialectRedshift, `ALTER PROCEDURE <name> ( [{[<id>] [IN | OUT | INOUT] <type>},...] )
		{OWNER TO {CURRENT_USER | SESSION_USER | <id>} | RENAME TO <id> | SET SCHEMA <id>}`},
	{"ALTER FUNCTION", dialectRedshift, `ALTER FUNCTION <name> ( [<type>,...] ) {OWNER TO {CURRENT_USER | SESSION_USER | <id>} | RENAME TO <id> | SET SCHEMA <id>}`},
	{"DROP GROUP", dialectRedshift, `DROP GROUP <id>`},
	{"DROP GROUP", dialectPostgres, `DROP GROUP $IFX <id>,...`},
	{"ALTER GROUP", dialectRedshift | dialectPostgres, `ALTER GROUP <id> {{ADD | DROP} USER <id>,... | RENAME TO <id>}`},
}
