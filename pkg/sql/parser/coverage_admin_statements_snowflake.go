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

func (p *Parser) snowflakeAdministrativeKind(verb, word string, i int) string {
	if verb == "ALTER" {
		switch word {
		case "TAG":
			return "ALTER TAG"
		case "MASKING":
			if p.wordAt(i+1) == "POLICY" {
				return "ALTER MASKING POLICY"
			}
		case "ROW":
			if p.wordAt(i+1) == "ACCESS" && p.wordAt(i+2) == "POLICY" {
				return "ALTER ROW ACCESS POLICY"
			}
		case "FILE":
			if p.wordAt(i+1) == "FORMAT" {
				return "ALTER FILE FORMAT"
			}
		case "STORAGE", "SECURITY", "API", "NOTIFICATION":
			if p.wordAt(i+1) == "INTEGRATION" {
				return "ALTER " + word + " INTEGRATION"
			}
		case "ALERT":
			return "ALTER ALERT"
		case "ICEBERG":
			if p.wordAt(i+1) == "TABLE" {
				return "ALTER ICEBERG TABLE"
			}
		case "FAILOVER":
			if p.wordAt(i+1) == "GROUP" {
				return "ALTER FAILOVER GROUP"
			}
		}
	}
	if verb == "CREATE" {
		switch word {
		case "FAILOVER", "REPLICATION":
			if p.wordAt(i+1) == "GROUP" {
				return "CREATE " + word + " GROUP"
			}
		case "SESSION":
			if p.wordAt(i+1) == "POLICY" {
				return "CREATE SESSION POLICY"
			}
		case "CONNECTION":
			return "CREATE CONNECTION"
		case "INTERACTIVE":
			if p.wordAt(i+1) == "WAREHOUSE" {
				return "CREATE INTERACTIVE WAREHOUSE"
			}
		}
	}
	return ""
}

func (p *Parser) parseSnowflakeDescribeTransaction(keyword string) (ast.Statement, error) {
	p.advance()
	if !p.isType(models.TokenTypeNumber) || !isDecimalDigitString(p.currentToken.Token.Value) {
		return nil, p.expectedError("transaction ID")
	}
	id, err := p.parsePrimaryExpression()
	if err != nil {
		return nil, err
	}
	stmt := ast.GetDescribeStatement()
	p.notePooledDraw()
	stmt.Keyword, stmt.ObjectKind, stmt.Source = keyword, "TRANSACTION", id
	return stmt, nil
}

// parseSnowflakeDescribeDetails recognizes the suffix, so bare names keep
// the ordinary DESCRIBE parse and a function's signature gets its own fields.
func (p *Parser) parseSnowflakeDescribeDetails(keyword, kind string) (ast.Statement, error) {
	if kind != "TABLE" && kind != "FUNCTION" && kind != "PROCEDURE" {
		return nil, nil
	}
	end := p.nameEnd(p.currentPos)
	if end == p.currentPos {
		return nil, nil
	}
	if kind == "TABLE" {
		if p.utilityWord(end) != "TYPE" {
			return nil, nil
		}
	} else if p.tokenAt(end-p.currentPos).Token.Type != models.TokenTypeLParen {
		return nil, nil
	}

	name, ok := p.decodeObjectName()
	if !ok {
		return nil, p.expectedError("described object name")
	}
	details := &ast.DescribeObjectDetails{Name: name}
	if kind == "TABLE" {
		p.advance() // TYPE
		if !p.matchType(models.TokenTypeEq) {
			return nil, p.expectedError("= after TYPE")
		}
		switch details.TableType = p.wordAt(0); details.TableType {
		case "COLUMNS", "STAGE":
			p.advance()
		default:
			return nil, p.expectedError("COLUMNS or STAGE")
		}
	} else {
		p.advance() // (
		details.ParameterTypes = []string{}
		if !p.isType(models.TokenTypeRParen) {
			for {
				dataType, err := p.parseDataType()
				if err != nil {
					return nil, err
				}
				details.ParameterTypes = append(details.ParameterTypes, dataType)
				if !p.matchType(models.TokenTypeComma) {
					break
				}
			}
		}
		if !p.matchType(models.TokenTypeRParen) {
			return nil, p.expectedError(") after routine argument types")
		}
	}
	stmt := ast.GetDescribeStatement()
	p.notePooledDraw()
	stmt.Keyword, stmt.ObjectKind, stmt.Details = keyword, kind, details
	return stmt, nil
}

func (p *Parser) parseSnowflakeTruncateMaterializedView() (*ast.TruncateStatement, error) {
	p.advance() // MATERIALIZED
	p.advance() // VIEW
	stmt := &ast.TruncateStatement{MaterializedView: true, IfExists: p.acceptWords("IF", "EXISTS")}
	name, ok := p.decodeObjectName()
	if !ok {
		return nil, p.expectedError("materialized view name")
	}
	stmt.Tables = []string{name.Name}
	stmt.TableQuotes = nameQuoteList(nil, 0, name.Quote)
	if name.NameDots() != 0 {
		stmt.SetTableDots(0, name.NameDots())
	}
	return stmt, nil
}

const snowflakeReplicationObjects = `{ACCOUNT_PARAMETERS | DATABASES | INTEGRATIONS | NETWORK_POLICIES | RESOURCE_MONITORS | ROLES | SHARES | USERS | WAREHOUSES},...`

const snowflakeReplicationAllowed = `{{ALLOWED_DATABASES | ALLOWED_SHARES} = <name>,...
	| ALLOWED_INTEGRATION_TYPES = {SECURITY_INTEGRATIONS | API_INTEGRATIONS | STORAGE_INTEGRATIONS | NOTIFICATION_INTEGRATIONS},...}`

const snowflakeReplicationOptions = `{OBJECT_TYPES = ` + snowflakeReplicationObjects + ` | ALLOWED_ACCOUNTS = <name>,... | ` + snowflakeReplicationAllowed + `
	| REPLICATION_SCHEDULE = <str> | ERROR_INTEGRATION = <name>}`

var snowflakeAdministrativeForms = []utilityForm{
	{"ALTER TAG", dialectSnowflake, `ALTER TAG $IFX <name> {RENAME TO <name> | {ADD | DROP} ALLOWED_VALUES <str>,...
		| SET MASKING POLICY <name>,... [FORCE] | UNSET MASKING POLICY <name>,...
		| SET {ALLOWED_VALUES <str>,... | PROPAGATE = {ON_DEPENDENCY | ON_DATA_MOVEMENT | ON_DEPENDENCY_AND_DATA_MOVEMENT} | ON_CONFLICT = {ALLOWED_VALUES_SEQUENCE | <str>} | COMMENT = <str>}...
		| UNSET {ALLOWED_VALUES | PROPAGATE | ON_CONFLICT | COMMENT},...}`},
	{"ALTER MASKING POLICY|ALTER ROW ACCESS POLICY", dialectSnowflake, `ALTER {MASKING | ROW ACCESS} POLICY $IFX <name> {RENAME TO <name> | SET BODY '->' <expr> | SET TAG {<name> = <str>},... | UNSET TAG <name>,... | SET COMMENT = <str> | UNSET COMMENT}`},
	{"ALTER FILE FORMAT", dialectSnowflake, `ALTER FILE FORMAT $IFX <name> {RENAME TO <name> | SET {{COMPRESSION | BINARY_FORMAT | DATE_FORMAT | TIME_FORMAT | TIMESTAMP_FORMAT} = <val>
		| {RECORD_DELIMITER | FIELD_DELIMITER | ESCAPE | ESCAPE_UNENCLOSED_FIELD | FIELD_OPTIONALLY_ENCLOSED_BY} = {<str> | NONE}
		| {ENCODING | FILE_EXTENSION | COMMENT} = <str> | SKIP_HEADER = <num> | NULL_IF = ( [<str>,...] )
		| {PARSE_HEADER | SKIP_BLANK_LINES | TRIM_SPACE | ERROR_ON_COLUMN_COUNT_MISMATCH | REPLACE_INVALID_CHARACTERS | SKIP_BYTE_ORDER_MARK | EMPTY_FIELD_AS_NULL
		| MULTI_LINE | STRIP_OUTER_ARRAY | STRIP_NULL_VALUES | ALLOW_DUPLICATE | IGNORE_UTF8_ERRORS | ENABLE_OCTAL | USE_LOGICAL_TYPE | USE_VECTORIZED_SCANNER | BINARY_AS_TEXT
		| PRESERVE_SPACE | STRIP_OUTER_ELEMENT | DISABLE_AUTO_CONVERT} = {TRUE | FALSE}}...}`},
	{"ALTER STORAGE INTEGRATION", dialectSnowflake, `ALTER STORAGE INTEGRATION $IFX <name> {SET {ENABLED = {TRUE | FALSE}
		| {STORAGE_AWS_ROLE_ARN | STORAGE_AWS_EXTERNAL_ID | COMMENT} = <str> | STORAGE_ALLOWED_LOCATIONS = ( <str>,... )
		| STORAGE_BLOCKED_LOCATIONS = ( [<str>,...] )}... | UNSET COMMENT}`},
	{"ALTER SECURITY INTEGRATION", dialectSnowflake, `ALTER SECURITY INTEGRATION $IFX <name> {SET {{ENABLED | OAUTH_ISSUE_REFRESH_TOKENS | OAUTH_ENFORCE_PKCE} = {TRUE | FALSE}
		| EXTERNAL_OAUTH_ANY_ROLE_MODE = {DISABLE | ENABLE | ENABLE_FOR_PRIVILEGE}
		| {OAUTH_REDIRECT_URI | EXTERNAL_OAUTH_ISSUER | SAML2_ISSUER | SAML2_SSO_URL | SAML2_X509_CERT | COMMENT} = <str>
		| OAUTH_REFRESH_TOKEN_VALIDITY = <num> | EXTERNAL_OAUTH_AUDIENCE_LIST = ( <str>,... )}... | UNSET COMMENT}`},
	{"ALTER API INTEGRATION", dialectSnowflake, `ALTER API INTEGRATION $IFX <name> {SET {ENABLED = {TRUE | FALSE} | {API_AWS_ROLE_ARN | API_KEY | COMMENT} = <str>
		| API_ALLOWED_PREFIXES = ( <str>,... ) | API_BLOCKED_PREFIXES = ( [<str>,...] )}... | UNSET {API_KEY | COMMENT}}`},
	{"ALTER NOTIFICATION INTEGRATION", dialectSnowflake, `ALTER NOTIFICATION INTEGRATION $IFX <name> {SET {ENABLED = {TRUE | FALSE}
		| {ALLOWED_RECIPIENTS | DEFAULT_RECIPIENTS} = ( <str>,... ) | {DEFAULT_SUBJECT | WEBHOOK_URL | WEBHOOK_BODY_TEMPLATE | COMMENT} = <str>
		| WEBHOOK_SECRET = <name> | WEBHOOK_HEADERS = ( {<str> = <str>},... )}... | UNSET COMMENT}`},
	{"ALTER ALERT", dialectSnowflake, `ALTER ALERT $IFX <name> {RESUME | SUSPEND | SET {WAREHOUSE = <name> | {SCHEDULE | COMMENT} = <str>}...
		| UNSET {WAREHOUSE | SCHEDULE | COMMENT},... | MODIFY CONDITION EXISTS ( <query> ) | MODIFY ACTION <query>}`},
	{"ALTER ICEBERG TABLE", dialectSnowflake, `ALTER ICEBERG TABLE $IFX <name> {RENAME TO <name> | REFRESH [<str>]
		| SET {COMMENT = <str> | {DATA_RETENTION_TIME_IN_DAYS | MAX_DATA_EXTENSION_TIME_IN_DAYS} = <num> | CHANGE_TRACKING = {TRUE | FALSE}}...
		| UNSET {COMMENT | DATA_RETENTION_TIME_IN_DAYS | MAX_DATA_EXTENSION_TIME_IN_DAYS | CHANGE_TRACKING},...
		| ADD [COLUMN] $INX <id> <type> [COMMENT <str>] | DROP [COLUMN] $IFX <id> | RENAME COLUMN <id> TO <id>}`},
	{"ALTER FAILOVER GROUP", dialectSnowflake, `ALTER FAILOVER GROUP $IFX <name> {REFRESH | PRIMARY | RENAME TO <name> | SUSPEND | RESUME
		| SET ` + snowflakeReplicationOptions + `... | UNSET {REPLICATION_SCHEDULE | ERROR_INTEGRATION},...}`},
	{"CREATE FAILOVER GROUP|CREATE REPLICATION GROUP", dialectSnowflake, `CREATE [OR REPLACE] {FAILOVER | REPLICATION} GROUP $INX <name> {AS REPLICA OF <name>
		| OBJECT_TYPES = ` + snowflakeReplicationObjects + ` [` + snowflakeReplicationAllowed + `]... ALLOWED_ACCOUNTS = <name>,...
		[IGNORE EDITION CHECK] [REPLICATION_SCHEDULE = <str>] [ERROR_INTEGRATION = <name>]}`},
	{"CREATE SESSION POLICY", dialectSnowflake, `CREATE [OR REPLACE] SESSION POLICY $INX <name> [{{SESSION_IDLE_TIMEOUT_MINS | SESSION_UI_IDLE_TIMEOUT_MINS} = <num> | COMMENT = <str>}]...`},
	{"CREATE CONNECTION", dialectSnowflake, `CREATE CONNECTION $INX <name> [AS REPLICA OF <name> | COMMENT = <str>]`},
	{"CREATE INTERACTIVE WAREHOUSE", dialectSnowflake, `CREATE [OR REPLACE] INTERACTIVE WAREHOUSE $INX <id> [WAREHOUSE_SIZE = <val>] [COMMENT = <str>]`},
}
