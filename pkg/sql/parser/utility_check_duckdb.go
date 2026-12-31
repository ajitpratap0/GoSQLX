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

// duckdbUtilityForms are the statement forms of DuckDB.
// https://duckdb.org/docs/stable/sql/statements/overview
var duckdbUtilityForms = []utilityForm{
	{"SET", dialectDuckDB, `SET [SESSION | GLOBAL] <name> {= | TO} {DEFAULT | <expr>}`},
	{"SET", dialectDuckDB, `SET VARIABLE <id> {= | TO} {DEFAULT | <expr>}`},
	{"SET", dialectDuckDB, `SET [SESSION | GLOBAL] {TIME ZONE | SCHEMA} {LOCAL | DEFAULT | <val>}`},
	{"RESET", dialectDuckDB, `RESET {[SESSION | LOCAL | GLOBAL] <name> | VARIABLE <id>}`},
	{"SHOW", dialectDuckDB, `SHOW {[ALL] TABLES | TABLES FROM <name> | DATABASES | SCHEMAS | VARIABLES | [<name>]}`},
	{"SHOW|DESCRIBE|DESC|SUMMARIZE", dialectDuckDB, `{SHOW | DESCRIBE | DESC | SUMMARIZE} {<query> | <name> | <str> | [TABLE] {<name> | <str>}}`},
	{"DESCRIBE", dialectDuckDB, `DESCRIBE`},
	{"USE", dialectDuckDB, `USE {<name> | <str>}`},
	{"PRAGMA", dialectDuckDB, `PRAGMA <id> [= <expr> | ( [<expr>,...] )]`},
	{"CALL", dialectDuckDB, `CALL <name> ( [$DUCKARG,...] )`},
	{"COPY", dialectDuckDB, `COPY {{<name> [<cols>] | <str>} {FROM | TO} | ( <query> ) TO} {<val> | ( <expr> )} [[WITH] $DUCKOPTS]`},
	{"COPY", dialectDuckDB, `COPY FROM DATABASE <id> TO <id> [( {SCHEMA | DATA} )]`},
	{"EXPORT", dialectDuckDB, `EXPORT DATABASE [<id> TO] <str> [$DUCKOPTS]`},
	{"IMPORT", dialectDuckDB, `IMPORT DATABASE <str>`},
	{"ATTACH", dialectDuckDB, `ATTACH [OR REPLACE] [DATABASE] $INX <expr> [AS <id>] [$DUCKOPTS]`},
	{"DETACH", dialectDuckDB, `DETACH [DATABASE] $IFX <id>`},
	{"INSTALL|FORCE", dialectDuckDB, `[FORCE] INSTALL [AND LOAD] <val> [FROM <val>] [VERSION <str>]`},
	{"LOAD", dialectDuckDB, `LOAD <val>`},
	{"CONNECT", dialectDuckDB, `CONNECT <val>`},
	{"DISCONNECT", dialectDuckDB, `DISCONNECT`},
	{"CREATE EXTENSION", dialectDuckDB, `CREATE EXTENSION REPOSITORY <id> WITH PREFIX <str> [USING PUBLIC KEY <str>]`},
	{"DROP EXTENSION", dialectDuckDB, `DROP EXTENSION REPOSITORY $IFX <id>`},
	{"UPDATE EXTENSIONS", dialectDuckDB, `UPDATE EXTENSIONS [<cols>]`},
	{"CHECKPOINT|FORCE", dialectDuckDB, `[FORCE] CHECKPOINT [<id>]`},
	{"VACUUM", dialectDuckDB, `VACUUM [ANALYZE] [<name> [<cols>]]`},
	{"ANALYZE", dialectDuckDB, `ANALYZE [<name> [<cols>]]`},
	{"PREPARE", dialectDuckDB, `PREPARE <id> AS <query>`},
	{"EXECUTE", dialectDuckDB, `EXECUTE <id> [( [$DUCKARG,...] )]`},
	{"DEALLOCATE", dialectDuckDB, `DEALLOCATE [PREPARE] <id>`},
	{"COMMENT", dialectDuckDB, `COMMENT ON {TABLE | COLUMN | VIEW | INDEX | SEQUENCE | TYPE | MACRO | MACRO TABLE | FUNCTION} <name> IS {<str> | NULL}`},
	{"CREATE SCHEMA", dialectDuckDB, `CREATE [OR REPLACE] SCHEMA $INX <name>`},
	{"CREATE SEQUENCE", dialectDuckDB, `CREATE [OR REPLACE] [TEMP | TEMPORARY] SEQUENCE $INX {<name> | <str>} [$DUCKSEQ]...`},
	{"ALTER SEQUENCE", dialectDuckDB, `ALTER SEQUENCE $IFX <name> {OWNED BY <name> | SET SCHEMA <id>}`},
	{"CREATE TYPE", dialectDuckDB, `CREATE [OR REPLACE] [TEMP | TEMPORARY] TYPE $INX <name> AS {<type> | ENUM ( [<str>,...] ) | ENUM ( <query> )}`},
	{"CREATE MACRO", dialectDuckDB, `CREATE [OR REPLACE] [TEMP | TEMPORARY] {MACRO | FUNCTION} $INX <name> $DUCKMACRO,...`},
	{"CREATE SECRET", dialectDuckDB, `CREATE [OR REPLACE] [TEMP | TEMPORARY | PERSISTENT] SECRET $INX [<name>] [IN <id>] $DUCKOPTS`},
	{"DROP SEQUENCE|DROP TYPE|DROP SCHEMA", dialectDuckDB, `DROP {SEQUENCE | TYPE | SCHEMA} $IFX <name> [CASCADE | RESTRICT]`},
	{"DROP MACRO", dialectDuckDB, `DROP {MACRO | FUNCTION} [TABLE] $IFX <name> [CASCADE | RESTRICT]`},
	{"CREATE TRIGGER", dialectDuckDB, `CREATE [OR REPLACE] TRIGGER $INX <id> {BEFORE | AFTER} {INSERT | DELETE | UPDATE [OF <id>,...]} ON <name>
		[REFERENCING {{OLD | NEW} TABLE [AS] <id>}...] FOR EACH {ROW | STATEMENT} <query>`},
	{"DROP TRIGGER", dialectDuckDB, `DROP TRIGGER $IFX <id> ON <name>`},
	{"DROP SECRET", dialectDuckDB, `DROP [TEMP | TEMPORARY | PERSISTENT] SECRET $IFX <id> [FROM <id>]`},
	{"ALTER VIEW", dialectDuckDB, `ALTER VIEW $IFX <name> RENAME TO <id>`},
	{"ALTER TABLE", dialectDuckDB, `{SET {SORTED BY ( {<expr> [ASC | DESC] [NULLS {FIRST | LAST}]},... ) | PARTITIONED BY ( <expr>,... ) | <eqopts>} | RESET {SORTED BY | PARTITIONED BY | <opts>}}`},
	{"ALTER TABLE", dialectDuckDB, `ADD [COLUMN] $INX <name> <type> [DEFAULT <expr>]`},
	{"ALTER TABLE", dialectDuckDB, `DROP [COLUMN] $IFX <name> [CASCADE | RESTRICT]`},
	{"ALTER TABLE", dialectDuckDB, `RENAME [COLUMN] <name> TO <id>`},
	{"ALTER TABLE", dialectDuckDB, `ALTER [COLUMN] <name> {[SET DATA] TYPE [<type>] [USING <expr>] | {SET | DROP} NOT NULL | SET DEFAULT <expr> | DROP DEFAULT}`},
}
