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

// snowflakeUtilityForms are the statement forms of Snowflake.
var snowflakeUtilityForms = []utilityForm{
	{"SET", dialectSnowflake, `SET {<id> = <expr> | <cols> = <expr>}`},
	{"UNSET", dialectSnowflake, `UNSET {<id> | <cols>}`},
	{"USE", dialectSnowflake, `USE [ROLE | WAREHOUSE | DATABASE | SCHEMA] <name>`},
	{"USE", dialectSnowflake, `USE SECONDARY ROLES {ALL | NONE | <id>,...}`},
	{"SHOW", dialectSnowflake, `SHOW [TERSE] {TABLES | [MATERIALIZED] VIEWS | SCHEMAS | DATABASES | COLUMNS | WAREHOUSES | USERS | ROLES | DATABASE ROLES | TASKS | STAGES | STREAMS | PIPES | SEQUENCES | FILE FORMATS | [USER | EXTERNAL] FUNCTIONS
		| [USER] PROCEDURES | {DYNAMIC | EXTERNAL | HYBRID | ICEBERG | EVENT} TABLES | {MASKING | ROW ACCESS | NETWORK | SESSION | PASSWORD | AGGREGATION | PROJECTION} POLICIES | TAGS | SHARES | OBJECTS | SECRETS | ALERTS
		| [API | STORAGE | SECURITY | NOTIFICATION | CATALOG | EXTERNAL ACCESS] INTEGRATIONS | RESOURCE MONITORS | LOCKS | TRANSACTIONS | VARIABLES | REGIONS | STREAMLITS | NOTEBOOKS | SERVICES | COMPUTE POOLS | IMAGE REPOSITORIES
		| {PRIMARY | IMPORTED | EXPORTED | UNIQUE} KEYS | INDEXES | CHANNELS | EXTERNAL VOLUMES | GIT REPOSITORIES | MODELS | CONNECTIONS | ORGANIZATION ACCOUNTS} [HISTORY] [LIKE <str>] [IN {ACCOUNT | {DATABASE | SCHEMA | TABLE | VIEW | APPLICATION} [<name>] | <name>}]
		[STARTS WITH <str>] [LIMIT <num> [FROM <str>]]`},
	{"SHOW", dialectSnowflake, `SHOW [FUTURE] GRANTS [ON {ACCOUNT | <id> [<id>]  [<id>] <name> [$PGARGS]} | {TO | OF} {ROLE | DATABASE ROLE | USER | SHARE} <name> | IN {SCHEMA | DATABASE} <name>]`},
	{"SHOW", dialectSnowflake, `SHOW PARAMETERS [LIKE <str>] [{IN | FOR} {SESSION | ACCOUNT | {USER | WAREHOUSE | DATABASE | SCHEMA | TASK | TABLE} [<name>]}]`},
	{"EXECUTE", dialectSnowflake, `EXECUTE IMMEDIATE {<expr> | '$' <id>} [USING ( <id>,... )]`},
	{"EXECUTE", dialectSnowflake, `EXECUTE IMMEDIATE FROM <stage>`},
	{"EXECUTE", dialectSnowflake, `EXECUTE {TASK <name> [RETRY LAST] | ALERT <name>}`},
	{"LIST", dialectSnowflake, `{LIST | LS} <stage> [PATTERN = <str>]`},
	{"REMOVE", dialectSnowflake, `{REMOVE | RM} <stage> [PATTERN = <str>]`},
	{"PUT", dialectSnowflake, `PUT <stage> <stage> [$SFOPT]...`},
	{"GET", dialectSnowflake, `GET <stage> <stage> [$SFOPT]...`},
	{"UNDROP", dialectSnowflake, `UNDROP {TABLE | SCHEMA | DATABASE | ACCOUNT | DYNAMIC TABLE | EXTERNAL VOLUME | ICEBERG TABLE | TAG | NOTEBOOK | VIEW} <name>`},
	{"COPY", dialectSnowflake, `COPY INTO {<name> [<cols>] | <stage>} FROM {<name> | <stage> | ( <query> )} [PARTITION BY <expr>] [FILES = ( <str>,... ) | PATTERN = <str> | HEADER = <val> | VALIDATION_MODE = <val> | FILE_FORMAT = {<opts> | <val>} | $SFOPT]...`},
	{"CREATE DATABASE|CREATE SCHEMA", dialectSnowflake, `CREATE [OR REPLACE] [TRANSIENT] {DATABASE | SCHEMA} $INX <name> [CLONE <name> [$SFAT]] [WITH MANAGED ACCESS] [$SFTAG | $SFOPT]...`},
	{"CREATE DATABASE", dialectSnowflake, `CREATE [OR REPLACE] DATABASE $INX <id> {FROM SHARE <name> | AS REPLICA OF <name>} [$SFOPT]...`},
	{"ALTER DATABASE|ALTER SCHEMA", dialectSnowflake, `ALTER {DATABASE | SCHEMA} $IFX <name> {RENAME TO <name> | SWAP WITH <name> | SET $SFSET | UNSET $SFUNSET | {ENABLE | DISABLE} MANAGED ACCESS | REFRESH | PRIMARY | {ENABLE | DISABLE} {REPLICATION | FAILOVER} TO ACCOUNTS <name>,...}`},
	{"CREATE SEQUENCE", dialectSnowflake, `CREATE [OR REPLACE] SEQUENCE $INX <name> [WITH] [START [WITH] [=] <num> | INCREMENT [BY] [=] <num> | ORDER | NOORDER | COMMENT = <str>]...`},
	{"ALTER SEQUENCE", dialectSnowflake, `ALTER SEQUENCE $IFX <name> {RENAME TO <name> | [SET] {INCREMENT [BY] [=] <num> | ORDER | NOORDER | COMMENT = <str>}... | UNSET COMMENT}`},
	{"CREATE FILE FORMAT", dialectSnowflake, `CREATE [OR REPLACE] [TEMP | TEMPORARY | VOLATILE] FILE FORMAT $INX <name> [$SFOPT]...`},
	{"CREATE STAGE", dialectSnowflake, `CREATE [OR REPLACE] [TEMP | TEMPORARY] STAGE $INX <name> [CLONE <name>] [URL = <str> | FILE_FORMAT = {<opts> | <val>} | $SFTAG | $SFOPT]...`},
	{"ALTER STAGE", dialectSnowflake, `ALTER STAGE $IFX <name> {RENAME TO <name> | SET {FILE_FORMAT = {<opts> | <val>} | $SFOPT}... | SET $SFSET | UNSET $SFUNSET | REFRESH [SUBPATH = <str>]}`},
	{"CREATE STREAM", dialectSnowflake, `CREATE [OR REPLACE] STREAM $INX <name> [$SFTAG] [COPY GRANTS] {ON {TABLE | VIEW | EXTERNAL TABLE | STAGE | DYNAMIC TABLE} <name> [$SFAT] [$SFOPT]... | CLONE <name>}`},
	{"CREATE PIPE", dialectSnowflake, `CREATE [OR REPLACE] PIPE $INX <name> [$SFOPT]... AS <query>`},
	{"CREATE DYNAMIC TABLE", dialectSnowflake, `CREATE [OR REPLACE] [TRANSIENT] DYNAMIC [ICEBERG] TABLE $INX <name> [<cols>] [CLUSTER BY ( <expr>,... ) | $SFTAG | $SFOPT]... AS <query>`},
	{"CREATE WAREHOUSE", dialectSnowflake, `CREATE [OR REPLACE] WAREHOUSE $INX <id> [WITH] [$SFTAG | $SFOPT]...`},
	{"ALTER WAREHOUSE", dialectSnowflake, `ALTER WAREHOUSE $IFX [<id>] {SUSPEND | RESUME [IF SUSPENDED] | ABORT ALL QUERIES | RENAME TO <id> | SET $SFSET | UNSET $SFUNSET}`},
	{"CREATE ROLE", dialectSnowflake, `CREATE [OR REPLACE] ROLE $INX <id> [COMMENT = <str> | $SFTAG]...`},
	{"ALTER ROLE", dialectSnowflake, `ALTER ROLE $IFX <id> {RENAME TO <id> | SET $SFSET | UNSET $SFUNSET}`},
	{"CREATE USER", dialectSnowflake, `CREATE [OR REPLACE] USER $INX <id> [$SFTAG | $SFOPT]...`},
	{"ALTER USER", dialectSnowflake, `ALTER USER $IFX [<id>] {RENAME TO <id> | RESET PASSWORD | ABORT ALL QUERIES | SET $SFSET | UNSET $SFUNSET | {ADD | REMOVE} DELEGATED AUTHORIZATION OF ROLE <id> {TO | FROM} SECURITY INTEGRATION <id>}`},
	{"CREATE TAG", dialectSnowflake, `CREATE [OR REPLACE] TAG $INX <name> [ALLOWED_VALUES <str>,... | COMMENT = <str>]...`},
	{"CREATE MASKING POLICY", dialectSnowflake, `CREATE [OR REPLACE] MASKING POLICY $INX <name> AS ( {<id> <type>},... ) RETURNS <type> '->' <expr> [$SFOPT]...`},
	{"CREATE ROW", dialectSnowflake, `CREATE [OR REPLACE] ROW ACCESS POLICY $INX <name> AS ( {<id> <type>},... ) RETURNS BOOLEAN '->' <expr> [COMMENT = <str>]`},
	{"CREATE NETWORK POLICY|CREATE RESOURCE MONITOR|CREATE SHARE|CREATE SECRET", dialectSnowflake, `CREATE [OR REPLACE] {NETWORK POLICY | RESOURCE MONITOR | SHARE | SECRET} $INX <name> [WITH] [$SFOPT]... [TRIGGERS {ON <num> PERCENT DO {SUSPEND | SUSPEND_IMMEDIATE | NOTIFY}}...]`},
	{"CREATE STORAGE INTEGRATION|CREATE API INTEGRATION|CREATE NOTIFICATION INTEGRATION|CREATE SECURITY INTEGRATION|CREATE INTEGRATION", dialectSnowflake, `CREATE [OR REPLACE] [STORAGE | API | NOTIFICATION | SECURITY] INTEGRATION $INX <id> $SFOPT...`},
	{"CREATE EXTERNAL TABLE", dialectSnowflake, `CREATE [OR REPLACE] EXTERNAL TABLE $INX <name> [( {<id> <type> [AS {( <expr> ) | <expr>}] [NOT NULL]},... )] [PARTITION BY ( <expr>,... ) | [WITH] LOCATION = <stage> | FILE_FORMAT = {<opts> | <val>} | COPY GRANTS | $SFTAG | $SFOPT]...`},
	{"ALTER TASK|ALTER PIPE|ALTER STREAM|ALTER INTEGRATION|ALTER SHARE|ALTER NETWORK|ALTER RESOURCE|ALTER DYNAMIC|ALTER EXTERNAL", dialectSnowflake, `ALTER {TASK | PIPE | STREAM | [STORAGE | API | NOTIFICATION | SECURITY] INTEGRATION | SHARE | NETWORK POLICY | RESOURCE MONITOR | {DYNAMIC | EXTERNAL} TABLE} $IFX <name>
		{SUSPEND | RESUME | REFRESH [<str> | PREFIX = <str>] | RENAME TO <name> | SWAP WITH <name> | SET $SFSET | UNSET $SFUNSET | {ADD | REMOVE} {AFTER <name>,... | ACCOUNTS = <name>,... | FILES ( <str>,... )}
		| MODIFY {AS <query> | WHEN <expr>} | CLUSTER BY ( <expr>,... ) | DROP CLUSTERING KEY}`},
	{"ALTER SESSION|ALTER ACCOUNT", dialectSnowflake, `ALTER {SESSION | ACCOUNT} {SET $SFSET | UNSET $SFUNSET}`},
	{"ALTER VIEW", dialectSnowflake, `ALTER VIEW $IFX <name> {RENAME TO <name> | SET $SFSET | SET SECURE | UNSET $SFUNSET | UNSET SECURE | $SFPOLICY
		| {ALTER | MODIFY} [COLUMN] <id> {{SET | UNSET} MASKING POLICY [<name> [USING <cols>] [FORCE]] | COMMENT <str> | {SET | UNSET} TAG {<name> [= <str>]},...}}`},
	{"DROP DATABASE|DROP SCHEMA|DROP SEQUENCE|DROP FILE FORMAT|DROP STAGE|DROP STREAM|DROP TASK|DROP PIPE|DROP DYNAMIC TABLE|DROP EXTERNAL TABLE|DROP WAREHOUSE|DROP ROLE|DROP USER|DROP TAG|DROP MASKING POLICY|DROP ROW|DROP NETWORK POLICY|DROP RESOURCE MONITOR|DROP SHARE|DROP SECRET|DROP INTEGRATION|DROP ALERT|DROP DATABASE ROLE", dialectSnowflake, `DROP {DATABASE | SCHEMA | SEQUENCE | FILE FORMAT | STAGE | STREAM | TASK | PIPE | DYNAMIC TABLE | EXTERNAL TABLE | WAREHOUSE | ROLE | USER | TAG | MASKING POLICY | ROW ACCESS POLICY | NETWORK POLICY
		| RESOURCE MONITOR | SHARE | SECRET | INTEGRATION | ALERT} $IFX <name> [CASCADE | RESTRICT]`},
	{"DROP FUNCTION|DROP PROCEDURE", dialectSnowflake, `DROP {FUNCTION | PROCEDURE} $IFX <name> {( ) | ( <type>,... )}`},
	{"ALTER TABLE", dialectSnowflake, `{CLUSTER BY ( <expr>,... ) | SWAP WITH <name> | SET $SFSET | UNSET $SFUNSET | {SUSPEND | RESUME} RECLUSTER | DROP CLUSTERING KEY | $SFPOLICY
		| {ADD | DROP} SEARCH OPTIMIZATION [ON {<expr>},...]}`},
	{"ALTER TABLE", dialectSnowflake, `{ALTER | MODIFY} [COLUMN] <id> {{SET | UNSET} MASKING POLICY [<name> [USING <cols>] [FORCE]] | SET TAG {<name> = <str>},... | UNSET TAG <name>,... | COMMENT <str>}`},
	{"USE", dialectSnowflake, `USE [ROLE | WAREHOUSE | DATABASE | SCHEMA] IDENTIFIER ( <expr> )`},
}
