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

// postgresUtilityForms are the statement forms of PostgreSQL and Redshift.
var postgresUtilityForms = []utilityForm{
	{"SET", dialectPostgres | dialectRedshift, `SET [SESSION | LOCAL] <name> {= | TO} {DEFAULT | ON | {<val> | <num>},...}`},
	{"SET", dialectPostgres | dialectRedshift, `SET [SESSION | LOCAL] TIME ZONE {LOCAL | DEFAULT | <val> | INTERVAL <str> [HOUR TO MINUTE]}`},
	{"SET", dialectPostgres | dialectRedshift, `SET [SESSION | LOCAL] {NAMES | SCHEMA | ROLE | SESSION AUTHORIZATION} {<val> | NONE | DEFAULT}`},
	{"SET", dialectPostgres, `SET [SESSION | LOCAL] XML OPTION {DOCUMENT | CONTENT}`},
	{"SET", dialectPostgres | dialectRedshift, `SET [SESSION CHARACTERISTICS AS] TRANSACTION {$TXNMODE [,]}...`},
	{"SET", dialectPostgres, `SET TRANSACTION SNAPSHOT <str>`},
	{"SET", dialectPostgres, `SET CONSTRAINTS {ALL | <name>,...} {DEFERRED | IMMEDIATE}`},
	{"RESET", dialectPostgres | dialectRedshift, `RESET {ALL | ROLE | TIME ZONE | SESSION AUTHORIZATION | TRANSACTION ISOLATION LEVEL | <name>}`},
	{"SHOW", dialectPostgres | dialectRedshift, `SHOW {ALL | TIME ZONE | TRANSACTION ISOLATION LEVEL | SESSION AUTHORIZATION | <name>}`},
	{"SHOW", dialectRedshift, `SHOW {TABLES FROM SCHEMA <name> | SCHEMAS FROM DATABASE <id> | DATABASES | COLUMNS FROM TABLE <name> | GRANTS {ON | FOR} [<id>] <name>} [LIKE <str>] [LIMIT <num>]`},
	{"SHOW", dialectRedshift, `SHOW {TABLE | VIEW | EXTERNAL TABLE | PROCEDURE} <name> [$PGARGS]`},
	{"USE", dialectRedshift, `USE <id>`},
	{"TABLE", dialectPostgres, `TABLE [ONLY] <name> [*] [ORDER BY {<expr> [ASC | DESC] [NULLS {FIRST | LAST}]},...] [LIMIT {ALL | <expr>}] [OFFSET <expr> [ROW | ROWS]] [FETCH {FIRST | NEXT} [<num>] {ROW | ROWS} ONLY]`},
	{"COMMENT", dialectPostgres | dialectRedshift | dialectOracle | dialectSnowflake, `COMMENT $IFX ON {TABLE | COLUMN | VIEW | MATERIALIZED VIEW | INDEX | INDEXTYPE | SEQUENCE | SCHEMA | DATABASE | EXTENSION | TYPE | DOMAIN | ROLE | USER
		| TABLESPACE | COLLATION | CONVERSION | [FOREIGN] {TABLE | SERVER | DATA WRAPPER} | [PROCEDURAL] LANGUAGE | PUBLICATION | SUBSCRIPTION | STATISTICS
		| ACCESS METHOD | EVENT TRIGGER | TEXT SEARCH {CONFIGURATION | DICTIONARY | PARSER | TEMPLATE} | LARGE OBJECT | EDITION | MINING MODEL
		| WAREHOUSE | STAGE | STREAM | TASK | PIPE | TAG | FILE FORMAT | SHARE | INTEGRATION | {MASKING | ROW ACCESS | NETWORK} POLICY
		| {FUNCTION | PROCEDURE | ROUTINE | AGGREGATE}} {<name> | <num>} [$PGARGS] IS {<str> | NULL}`},
	{"COMMENT", dialectPostgres | dialectRedshift, `COMMENT ON {CONSTRAINT | TRIGGER | RULE | POLICY} <id> ON [DOMAIN] <name> IS {<str> | NULL}`},
	{"COMMENT", dialectPostgres, `COMMENT ON {CAST ( <type> AS <type> ) | TRANSFORM FOR <type> LANGUAGE <id>} IS {<str> | NULL}`},
	{"LOCK", dialectPostgres | dialectRedshift | dialectOracle, `LOCK [TABLE] {[ONLY] <name> [*]},... [IN {ACCESS SHARE | ROW SHARE | ROW EXCLUSIVE | SHARE UPDATE EXCLUSIVE | SHARE UPDATE | SHARE | SHARE ROW EXCLUSIVE
		| EXCLUSIVE | ACCESS EXCLUSIVE} MODE] [NOWAIT | WAIT <num>]`},
	{"PREPARE", dialectPostgres | dialectRedshift, `PREPARE <id> [( <type>,... )] AS <query>`},
	{"PREPARE", dialectPostgres, `PREPARE TRANSACTION <str>`},
	{"EXECUTE", dialectPostgres | dialectRedshift, `EXECUTE <id> [( <expr>,... )]`},
	{"DEALLOCATE", dialectPostgres | dialectRedshift, `DEALLOCATE [PREPARE] {ALL | <id>}`},
	{"FETCH|MOVE", dialectPostgres | dialectRedshift, `{FETCH | MOVE} [NEXT | PRIOR | FIRST | LAST | {ABSOLUTE | RELATIVE} <num> | <num> | ALL | {FORWARD | BACKWARD} [<num> | ALL]] [FROM | IN] <id>`},
	{"CLOSE", dialectPostgres | dialectRedshift, `CLOSE {ALL | <id>}`},
	{"CHECKPOINT", dialectPostgres, `CHECKPOINT`},
	{"DISCARD", dialectPostgres, `DISCARD {ALL | PLANS | SEQUENCES | TEMP | TEMPORARY}`},
	{"CLUSTER", dialectPostgres, `CLUSTER [VERBOSE | <opts>] [<name> [USING <id>]]`},
	{"REINDEX", dialectPostgres, `REINDEX [<opts>] {INDEX | TABLE | SCHEMA | DATABASE | SYSTEM} [CONCURRENTLY] [<name>]`},
	{"LOAD", dialectPostgres, `LOAD <str>`},
	{"REASSIGN", dialectPostgres, `REASSIGN OWNED BY <id>,... TO <id>`},
	{"SECURITY", dialectPostgres, `SECURITY LABEL [FOR <val>] ON {TABLE | COLUMN | SCHEMA | DATABASE | ROLE | SEQUENCE | VIEW | MATERIALIZED VIEW | TYPE | DOMAIN | FUNCTION | PROCEDURE} <name> [$PGARGS] IS {<str> | NULL}`},
	{"IMPORT", dialectPostgres, `IMPORT FOREIGN SCHEMA <id> [{LIMIT TO | EXCEPT} ( <name>,... )] FROM SERVER <id> INTO <id> [OPTIONS <opts>]`},
	{"CREATE SCHEMA", dialectPostgres | dialectRedshift, `CREATE SCHEMA $INX {<name> [AUTHORIZATION <id>] | AUTHORIZATION <id>} [QUOTA {UNLIMITED | <num> [MB | GB | TB]}]`},
	{"ALTER SCHEMA", dialectPostgres | dialectRedshift, `ALTER SCHEMA <id> {RENAME TO <id> | OWNER TO <id> | QUOTA {UNLIMITED | <num> [MB | GB | TB]}}`},
	{"CREATE DATABASE", dialectPostgres | dialectRedshift, `CREATE DATABASE <id> [[WITH] {{OWNER | TEMPLATE | ENCODING | STRATEGY | LOCALE | LC_COLLATE | LC_CTYPE | ICU_LOCALE | LOCALE_PROVIDER | TABLESPACE | ALLOW_CONNECTIONS | CONNECTION LIMIT | IS_TEMPLATE | OID | COLLATE} [=] <val>}...]`},
	{"ALTER DATABASE", dialectPostgres | dialectRedshift, `ALTER DATABASE <id> {RENAME TO <id> | OWNER TO <id> | SET TABLESPACE <id> | REFRESH COLLATION VERSION | SET <name> {= | TO} {DEFAULT | ON | <val>,...} | SET <name> FROM CURRENT
		| RESET {ALL | <name>} | [WITH] {{ALLOW_CONNECTIONS | CONNECTION LIMIT | IS_TEMPLATE} [=] <val>}...}`},
	{"DROP DATABASE", dialectPostgres | dialectRedshift, `DROP DATABASE $IFX <id> [[WITH] ( FORCE ) | FORCE]`},
	{"DROP SCHEMA|DROP SEQUENCE|DROP EXTENSION|DROP TYPE|DROP DOMAIN|DROP COLLATION|DROP CONVERSION|DROP STATISTICS|DROP PUBLICATION|DROP SUBSCRIPTION|DROP SERVER|DROP LANGUAGE|DROP ACCESS METHOD|DROP EVENT TRIGGER|DROP FOREIGN TABLE|DROP FOREIGN", dialectPostgres | dialectRedshift, `DROP {SCHEMA | SEQUENCE | EXTENSION | TYPE | DOMAIN | COLLATION | CONVERSION | STATISTICS | PUBLICATION | SUBSCRIPTION | SERVER | [PROCEDURAL] LANGUAGE | ACCESS METHOD
		| EVENT TRIGGER | FOREIGN TABLE | FOREIGN DATA WRAPPER} $IFX <name>,... [CASCADE | RESTRICT]`},
	{"DROP ROLE|DROP USER|DROP TABLESPACE|DROP GROUP", dialectPostgres | dialectRedshift, `DROP {ROLE | USER | GROUP | TABLESPACE} $IFX <id>,...`},
	{"DROP TRIGGER|DROP RULE|DROP POLICY", dialectPostgres, `DROP {TRIGGER | RULE | POLICY} $IFX <id> ON <name> [CASCADE | RESTRICT]`},
	{"DROP FUNCTION|DROP PROCEDURE|DROP ROUTINE|DROP AGGREGATE", dialectPostgres | dialectRedshift, `DROP {FUNCTION | PROCEDURE | ROUTINE | AGGREGATE} $IFX {<name> [$PGARGS]},... [CASCADE | RESTRICT]`},
	{"DROP CAST", dialectPostgres, `DROP CAST $IFX ( <type> AS <type> ) [CASCADE | RESTRICT]`},
	{"CREATE EXTENSION", dialectPostgres, `CREATE EXTENSION $INX <id> [WITH] [SCHEMA <id> | VERSION <val> | CASCADE]...`},
	{"ALTER EXTENSION", dialectPostgres, `ALTER EXTENSION <id> {UPDATE [TO <val>] | SET SCHEMA <id> | {ADD | DROP} <id>... <name> [$PGARGS]}`},
	{"CREATE TYPE", dialectPostgres | dialectRedshift, `CREATE TYPE <name> [AS {ENUM ( [<str>,...] ) | RANGE <eqopts> | ( [{<id> <type> [COLLATE <name>]},...] )} | <opts>]`},
	{"ALTER TYPE", dialectPostgres, `ALTER TYPE <name> {OWNER TO <id> | RENAME TO <id> | SET SCHEMA <id> | RENAME {VALUE <str> TO <str> | ATTRIBUTE <id> TO <id>} [CASCADE | RESTRICT]
		| ADD VALUE $INX <str> [{BEFORE | AFTER} <str>] | SET <eqopts>
		| {ADD ATTRIBUTE <id> <type> [COLLATE <name>] | DROP ATTRIBUTE $IFX <id> | ALTER ATTRIBUTE <id> [SET DATA] TYPE <type> [COLLATE <name>]} [CASCADE | RESTRICT]}`},
	{"CREATE DOMAIN", dialectPostgres, `CREATE DOMAIN <name> [AS] <type> [COLLATE <name>] [DEFAULT <expr> | [CONSTRAINT <id>] {NOT NULL | NULL | CHECK ( <expr> )}]...`},
	{"ALTER DOMAIN", dialectPostgres, `ALTER DOMAIN <name> {{SET DEFAULT <expr> | DROP DEFAULT | {SET | DROP} NOT NULL | ADD [CONSTRAINT <id>] CHECK ( <expr> ) [NOT VALID]
		| DROP CONSTRAINT $IFX <id> [CASCADE | RESTRICT] | RENAME CONSTRAINT <id> TO <id> | VALIDATE CONSTRAINT <id>} | OWNER TO <id> | RENAME TO <id> | SET SCHEMA <id>}`},
	{"CREATE SEQUENCE", dialectPostgres, `CREATE [TEMP | TEMPORARY | UNLOGGED] SEQUENCE $INX <name> [$PGSEQ]...`},
	{"ALTER SEQUENCE", dialectPostgres, `ALTER SEQUENCE $IFX <name> {$PGSEQ... | OWNER TO <id> | RENAME TO <id> | SET SCHEMA <id> | SET {LOGGED | UNLOGGED}}`},
	{"CREATE ROLE|CREATE USER", dialectPostgres | dialectRedshift, `CREATE {ROLE | USER} <id> [WITH] [$PGROLE]...`},
	{"ALTER ROLE|ALTER USER", dialectPostgres | dialectRedshift, `ALTER {ROLE | USER} {<id> | ALL} {[WITH] $PGROLE... | RENAME TO <id> | [IN DATABASE <id>] {SET <name> {{= | TO} {DEFAULT | ON | <val>,...} | FROM CURRENT} | RESET {ALL | <name>}}}`},
	{"CREATE USER", dialectPostgres, `CREATE USER MAPPING $INX FOR {USER | CURRENT_USER | CURRENT_ROLE | PUBLIC | <id>} SERVER <id> [OPTIONS <opts>]`},
	{"CREATE TABLESPACE", dialectPostgres, `CREATE TABLESPACE <id> [OWNER <id>] LOCATION <str> [WITH <eqopts>]`},
	{"ALTER TABLESPACE", dialectPostgres, `ALTER TABLESPACE <id> {RENAME TO <id> | OWNER TO <id> | SET <eqopts> | RESET <cols>}`},
	{"CREATE POLICY", dialectPostgres, `CREATE POLICY <id> ON <name> [AS {PERMISSIVE | RESTRICTIVE}] [FOR {ALL | SELECT | INSERT | UPDATE | DELETE}] [TO <id>,...] [USING ( <expr> )] [WITH CHECK ( <expr> )]`},
	{"CREATE RULE", dialectPostgres, `CREATE [OR REPLACE] RULE <id> AS ON {SELECT | INSERT | UPDATE | DELETE} TO <name> [WHERE <expr>] DO [ALSO | INSTEAD] {NOTHING | <query>}`},
	{"CREATE STATISTICS", dialectPostgres, `CREATE STATISTICS [$INX <name>] [( {NDISTINCT | DEPENDENCIES | MCV},... )] ON <expr>,... FROM <name>`},
	{"CREATE COLLATION", dialectPostgres, `CREATE COLLATION $INX <name> {<eqopts> | FROM <name>}`},
	{"CREATE CAST", dialectPostgres, `CREATE CAST ( <type> AS <type> ) {WITH FUNCTION <name> [$PGARGS] | WITHOUT FUNCTION | WITH INOUT} [AS ASSIGNMENT | AS IMPLICIT]`},
	{"CREATE AGGREGATE", dialectPostgres, `CREATE [OR REPLACE] AGGREGATE <name> {( * ) | $PGARGS} <eqopts>`},
	{"CREATE LANGUAGE", dialectPostgres, `CREATE [OR REPLACE] [TRUSTED] [PROCEDURAL] LANGUAGE <id> [HANDLER <name> [INLINE <name>] [VALIDATOR <name>]]`},
	{"CREATE PUBLICATION", dialectPostgres, `CREATE PUBLICATION <id> [FOR {ALL TABLES | {TABLE {[ONLY] <name> [*] [<cols>] [WHERE ( <expr> )]},... | TABLES IN SCHEMA <id>,...},...}] [WITH <eqopts>]`},
	{"CREATE SUBSCRIPTION", dialectPostgres, `CREATE SUBSCRIPTION <id> CONNECTION <str> PUBLICATION <id>,... [WITH <opts>]`},
	{"CREATE SERVER", dialectPostgres, `CREATE SERVER $INX <id> [TYPE <str>] [VERSION <str>] FOREIGN DATA WRAPPER <id> [OPTIONS <opts>]`},
	{"ALTER SERVER", dialectPostgres, `ALTER SERVER <id> {[VERSION <str>] OPTIONS <opts> | VERSION <str> | OWNER TO <id> | RENAME TO <id>}`},
	{"CREATE FOREIGN", dialectPostgres, `CREATE FOREIGN DATA WRAPPER <id> [HANDLER <name> | NO HANDLER | VALIDATOR <name> | NO VALIDATOR]... [OPTIONS <opts>]`},
	{"CREATE FOREIGN TABLE", dialectPostgres, `CREATE FOREIGN TABLE $INX <name> ( [{<id> <type> [OPTIONS <opts> | COLLATE <name> | NOT NULL | NULL | DEFAULT <expr> | CHECK ( <expr> )]...},...] )
		[INHERITS ( <name>,... )] SERVER <id> [OPTIONS <opts>]`},
	{"ALTER INDEX", dialectPostgres | dialectRedshift, `ALTER INDEX $IFX <name> {RENAME TO <id> | SET TABLESPACE <id> [NOWAIT] | ATTACH PARTITION <name> | [NO] DEPENDS ON EXTENSION <id> | SET <eqopts> | RESET <cols>
		| ALTER [COLUMN] <num> SET STATISTICS <num>}`},
	{"ALTER VIEW|ALTER MATERIALIZED|ALTER MATERIALIZED VIEW", dialectPostgres | dialectRedshift, `ALTER [MATERIALIZED] VIEW $IFX <name> {ALTER [COLUMN] <id> {SET DEFAULT <expr> | DROP DEFAULT} | OWNER TO <id> | RENAME [COLUMN] <id> TO <id> | RENAME TO <id>
		| SET SCHEMA <id> | SET TABLESPACE <id> | CLUSTER ON <id> | SET <opts> | RESET <cols> | AUTO REFRESH {YES | NO}}`},
	{"ALTER SYSTEM", dialectPostgres, `ALTER SYSTEM {SET <name> {= | TO} {DEFAULT | ON | <val>,...} | RESET {ALL | <name>}}`},
	{"ALTER TABLE", dialectPostgres | dialectRedshift, `{ENABLE | DISABLE | FORCE | NO FORCE} ROW LEVEL SECURITY`},
	{"ALTER TABLE", dialectPostgres, `{ENABLE | DISABLE} {[REPLICA | ALWAYS] TRIGGER {ALL | USER | <id>} | [REPLICA | ALWAYS] RULE <id>}`},
	{"ALTER TABLE", dialectPostgres | dialectRedshift, `OWNER TO <id>`},
	{"ALTER TABLE", dialectPostgres, `{VALIDATE CONSTRAINT <id> | ALTER CONSTRAINT <id> $PGDEFER | CLUSTER ON <id> | [NO] INHERIT <name>}`},
	{"ALTER TABLE", dialectPostgres, `SET {WITHOUT CLUSTER | WITHOUT OIDS | LOGGED | UNLOGGED | ACCESS METHOD <id> | TABLESPACE <id> [NOWAIT] | SCHEMA <id> | <opts>}`},
	{"ALTER TABLE", dialectPostgres, `{RESET <cols> | REPLICA IDENTITY {DEFAULT | FULL | NOTHING | USING INDEX <id>}}`},
	{"ALTER TABLE", dialectPostgres, `ATTACH PARTITION <name> {DEFAULT | FOR VALUES {IN ( <expr>,... ) | FROM ( <expr>,... ) TO ( <expr>,... ) | WITH ( MODULUS <num> , REMAINDER <num> )}}`},
	{"ALTER TABLE", dialectPostgres, `DETACH PARTITION <name> [CONCURRENTLY | FINALIZE]`},
	{"ALTER TABLE", dialectPostgres | dialectRedshift, `ADD [CONSTRAINT <id>] {CHECK ( <expr> ) [NO INHERIT] | {UNIQUE [NULLS [NOT] DISTINCT] | PRIMARY KEY} {<cols> [INCLUDE <cols>] [WITH <eqopts>] [USING INDEX TABLESPACE <id>] | USING INDEX <id>}
		| EXCLUDE [USING <id>] ( {<expr> [ASC | DESC] WITH {= | '&&' | '<>'}},... ) [WHERE ( <expr> )] | FOREIGN KEY <cols> REFERENCES <name> [<cols>] [$REFACT]...} $PGDEFER [NOT VALID] $PGDEFER`},
	{"ALTER TABLE", dialectRedshift, `APPEND FROM <name> [IGNOREEXTRA | FILLTARGET]`},
	{"ALTER TABLE", dialectRedshift, `SET {LOCATION <str> | FILE FORMAT <id> | TABLE PROPERTIES <opts>}`},
	{"UNLOAD", dialectRedshift, `UNLOAD ( <str> ) TO <str> {$RSAUTH | [FORMAT [AS]] {CSV | PARQUET | JSON} | PARTITION BY <cols> [INCLUDE] | MANIFEST [VERBOSE] | HEADER | DELIMITER [AS] <str> | FIXEDWIDTH [AS] <str>
		| ENCRYPTED [AUTO] | KMS_KEY_ID <str> | BZIP2 | GZIP | ZSTD | ADDQUOTES | NULL [AS] <str> | ESCAPE | ALLOWOVERWRITE | CLEANPATH | PARALLEL [ON | OFF | TRUE | FALSE]
		| MAXFILESIZE [AS] <num> [MB | GB] | ROWGROUPSIZE [AS] <num> [MB | GB] | REGION [AS] <str> | EXTENSION <str>}...`},
	{"COPY", dialectRedshift, `COPY <name> [<cols>] FROM <str> {$RSAUTH | [FORMAT [AS]] {CSV [QUOTE [AS] <str>] | PARQUET | ORC | SHAPEFILE | AVRO [[AS] <str>] | JSON [[AS] <str>]} | DELIMITER [AS] <str>
		| FIXEDWIDTH [AS] <str> | MANIFEST | ENCRYPTED | BZIP2 | GZIP | LZOP | ZSTD | REGION [AS] <str> | IGNOREHEADER [AS] <num> | DATEFORMAT [AS] <str> | TIMEFORMAT [AS] <str>
		| NULL [AS] <str> | ACCEPTANYDATE | ACCEPTINVCHARS [[AS] <str>] | BLANKSASNULL | EMPTYASNULL | ENCODING [AS] <id> | ESCAPE | EXPLICIT_IDS | FILLRECORD | IGNOREALLERRORS
		| IGNOREBLANKLINES | REMOVEQUOTES | ROUNDEC | TRIMBLANKS | TRUNCATECOLUMNS | COMPROWS <num> | COMPUPDATE [ON | OFF | TRUE | FALSE | PRESET] | MAXERROR [AS] <num> | NOLOAD
		| STATUPDATE [ON | OFF | TRUE | FALSE] | READRATIO <num> | SSH}...`},
	{"CREATE EXTERNAL", dialectRedshift, `CREATE EXTERNAL SCHEMA $INX <id> FROM <id>... DATABASE <str> [SCHEMA <str> | URI <str> | PORT <num> | REGION <str> | IAM_ROLE {DEFAULT | <str>} | SECRET_ARN <str> | CREATE EXTERNAL DATABASE IF NOT EXISTS]...`},
	{"CREATE EVENT TRIGGER", dialectPostgres, `CREATE EVENT TRIGGER <id> ON {DDL_COMMAND_START | DDL_COMMAND_END | TABLE_REWRITE | SQL_DROP | LOGIN} [WHEN {<id> IN ( <str>,... ) [AND]}...] EXECUTE {FUNCTION | PROCEDURE} <name> ( )`},
	{"CREATE TEXT SEARCH|CREATE TEXT", dialectPostgres, `CREATE TEXT SEARCH {CONFIGURATION | DICTIONARY | PARSER | TEMPLATE} <name> <eqopts>`},
	{"ALTER TABLE", dialectPostgres, `ALTER [COLUMN] <id> {SET {STORAGE | COMPRESSION} <id> | SET STATISTICS {<num> | DEFAULT} | SET <eqopts> | RESET <cols> | DROP EXPRESSION $IFX | SET EXPRESSION AS ( <expr> )
		| ADD GENERATED {ALWAYS | BY DEFAULT} AS IDENTITY [( {SEQUENCE NAME <name> | LOGGED | UNLOGGED | $PGSEQ}... )] | {SET GENERATED {ALWAYS | BY DEFAULT} | SET $PGSEQ | RESTART [[WITH] <num>]}... | DROP IDENTITY $IFX}`},
	{"CREATE EXTERNAL TABLE", dialectRedshift, `CREATE EXTERNAL TABLE <name> ( {<id> <type>},... ) [PARTITIONED BY ( {<id> <type>},... )] [ROW FORMAT {DELIMITED {{FIELDS | LINES} TERMINATED BY <str>}... | SERDE <str> [WITH SERDEPROPERTIES <opts>]}]
		STORED AS {<id> | INPUTFORMAT <str> OUTPUTFORMAT <str>} LOCATION <str> [TABLE PROPERTIES ( {<str> = <str>},... )]`},
}
