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
	"github.com/ajitpratap0/GoSQLX/pkg/sql/ast"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

func (p *Parser) postgresAdministrativeKind(verb, word string, i int) string {
	switch word {
	case "OWNED":
		if verb == "DROP" {
			return "DROP OWNED"
		}
	case "GROUP":
		if verb == "CREATE" {
			return "CREATE GROUP"
		}
	case "PUBLICATION":
		if verb == "ALTER" {
			return "ALTER PUBLICATION"
		}
	case "SUBSCRIPTION":
		if verb == "ALTER" {
			return "ALTER SUBSCRIPTION"
		}
	case "FOREIGN":
		if verb == "ALTER" && p.wordAt(i+1) == "TABLE" {
			return "ALTER FOREIGN TABLE"
		}
	case "TEXT":
		if verb == "ALTER" && p.wordAt(i+1) == "SEARCH" && p.wordAt(i+2) == "CONFIGURATION" {
			return "ALTER TEXT SEARCH CONFIGURATION"
		}
	case "USER":
		if verb == "ALTER" && p.wordAt(i+1) == "MAPPING" && p.wordAt(i+2) == "FOR" {
			return "ALTER USER MAPPING"
		}
	case "EVENT":
		if verb == "ALTER" && p.wordAt(i+1) == "TRIGGER" {
			return "ALTER EVENT TRIGGER"
		}
	case "DEFAULT":
		if verb == "CREATE" && p.wordAt(i+1) == "CONVERSION" {
			return "CREATE DEFAULT CONVERSION"
		}
	case "CONVERSION":
		if verb == "CREATE" {
			return "CREATE CONVERSION"
		}
	}
	return ""
}

func (p *Parser) parseCursorDeclaration() (ast.Statement, bool, error) {
	if p.dialectTyped == dialect.PostgreSQL || p.dialectTyped == dialect.Redshift {
		start := p.currentPos
		stmt, err := p.parseAdministrativeUtility("DECLARE", start, start+1)
		if err == nil && p.foreignGoogleSQLDeclare(start, p.currentPos) {
			return nil, true, p.expectedError("BigQuery for a variable declaration")
		}
		return stmt, true, err
	}
	return p.parseVerbatimArgs("DECLARE")
}

var postgresAdministrativeForms = []utilityForm{
	{"DROP OWNED", dialectPostgres, `DROP OWNED BY {CURRENT_ROLE | CURRENT_USER | SESSION_USER | <id>},... [CASCADE | RESTRICT]`},
	{"CREATE GROUP", dialectPostgres, `CREATE GROUP <id> [[WITH] {SUPERUSER | NOSUPERUSER | CREATEDB | NOCREATEDB | CREATEROLE | NOCREATEROLE | INHERIT | NOINHERIT | LOGIN | NOLOGIN | REPLICATION | NOREPLICATION | BYPASSRLS | NOBYPASSRLS
		| CONNECTION LIMIT <num> | [ENCRYPTED] PASSWORD {<str> | NULL} | VALID UNTIL <str> | {IN ROLE | IN GROUP | ROLE | ADMIN | USER} <id>,... | SYSID <num>}...]`},
	{"ALTER PUBLICATION", dialectPostgres, `ALTER PUBLICATION <id> {{ADD | SET} {TABLE {[ONLY] <name> [*] [<cols>] [WHERE ( <expr> )]},... | TABLES IN SCHEMA {CURRENT_SCHEMA | <id>},...},...
		| DROP {TABLE {[ONLY] <name> [*]},... | TABLES IN SCHEMA {CURRENT_SCHEMA | <id>},...},...
		| SET ( {PUBLISH = <str> | PUBLISH_VIA_PARTITION_ROOT = {TRUE | FALSE} | PUBLISH_GENERATED_COLUMNS = {NONE | STORED | <str>}},... )
		| OWNER TO {CURRENT_ROLE | CURRENT_USER | SESSION_USER | <id>} | RENAME TO <id>}`},
	{"ALTER SUBSCRIPTION", dialectPostgres, `ALTER SUBSCRIPTION <id> {CONNECTION <str> | {SET | ADD | DROP} PUBLICATION <id>,... [WITH ( {REFRESH [= {TRUE | FALSE}] | COPY_DATA [= {TRUE | FALSE}]},... )]
		| REFRESH PUBLICATION [WITH ( COPY_DATA [= {TRUE | FALSE}] )] | ENABLE | DISABLE
		| SET ( {SLOT_NAME = {NONE | <val>} | SYNCHRONOUS_COMMIT = <val> | STREAMING = <val> | ORIGIN = <val>
		| {BINARY | DISABLE_ON_ERROR | PASSWORD_REQUIRED | RUN_AS_OWNER | FAILOVER} [= {TRUE | FALSE}]},... )
		| SKIP ( LSN = {NONE | <str>} ) | OWNER TO {CURRENT_ROLE | CURRENT_USER | SESSION_USER | <id>} | RENAME TO <id>}`},
	{"ALTER FOREIGN TABLE", dialectPostgres, `ALTER FOREIGN TABLE $IFX [ONLY] <name> [*] {ADD [COLUMN] $INX <id> <type> [COLLATE <name>] [NOT NULL | NULL | DEFAULT <expr> | [CONSTRAINT <id>] CHECK ( <expr> )]...
		| DROP [COLUMN] $IFX <id> [CASCADE | RESTRICT]
		| ALTER [COLUMN] <id> {[SET DATA] TYPE <type> [COLLATE <name>] | SET DEFAULT <expr> | DROP DEFAULT | {SET | DROP} NOT NULL
		| SET STATISTICS <num> | SET <eqopts> | RESET <cols> | OPTIONS ( {[ADD | SET] <id> <str> | DROP <id>},... )}
		| ADD [CONSTRAINT <id>] CHECK ( <expr> ) [NO INHERIT] [NOT VALID] | DROP CONSTRAINT $IFX <id> [CASCADE | RESTRICT]
		| VALIDATE CONSTRAINT <id> | [NO] INHERIT <name> | OWNER TO {CURRENT_ROLE | CURRENT_USER | SESSION_USER | <id>}
		| OPTIONS ( {[ADD | SET] <id> <str> | DROP <id>},... )},...`},
	{"ALTER FOREIGN TABLE", dialectPostgres, `ALTER FOREIGN TABLE $IFX {[ONLY] <name> [*] RENAME [COLUMN] <id> TO <id> | <name> {RENAME TO <id> | SET SCHEMA <id>}}`},
	{"ALTER TEXT SEARCH CONFIGURATION", dialectPostgres, `ALTER TEXT SEARCH CONFIGURATION <name> {ADD MAPPING FOR <id>,... WITH <name>,...
		| ALTER MAPPING {FOR <id>,... WITH <name>,... | [FOR <id>,...] REPLACE <name> WITH <name>}
		| DROP MAPPING $IFX FOR <id>,... | OWNER TO {CURRENT_ROLE | CURRENT_USER | SESSION_USER | <id>} | RENAME TO <id> | SET SCHEMA <id>}`},
	{"ALTER USER MAPPING", dialectPostgres, `ALTER USER MAPPING FOR {USER | CURRENT_ROLE | CURRENT_USER | SESSION_USER | PUBLIC | <id>} SERVER <id> OPTIONS ( {[ADD | SET] <id> <str> | DROP <id>},... )`},
	{"ALTER EVENT TRIGGER", dialectPostgres, `ALTER EVENT TRIGGER <id> {DISABLE | ENABLE [REPLICA | ALWAYS] | OWNER TO {CURRENT_ROLE | CURRENT_USER | SESSION_USER | <id>} | RENAME TO <id>}`},
	{"DECLARE", dialectPostgres, `DECLARE <id> [BINARY] [ASENSITIVE | INSENSITIVE] [[NO] SCROLL] CURSOR [{WITH | WITHOUT} HOLD] FOR <query>`},
	{"DECLARE", dialectRedshift, `DECLARE <id> CURSOR FOR <query>`},
	{"CREATE DEFAULT CONVERSION|CREATE CONVERSION", dialectPostgres, `CREATE [DEFAULT] CONVERSION <name> FOR <str> TO <str> FROM <name>`},
}
