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

// clickhouseUtilityForms are the statement forms of ClickHouse.
var clickhouseUtilityForms = []utilityForm{
	{"SET", dialectClickHouse, `SET {<name> = <expr>},...`},
	{"SET", dialectClickHouse, `SET {ROLE {DEFAULT | NONE | ALL [EXCEPT <id>,...] | <id>,...} | DEFAULT ROLE {NONE | ALL [EXCEPT <id>,...] | <id>,...} TO <id>,...}`},
	{"USE", dialectClickHouse, `USE [DATABASE] <id>`},
	{"SHOW", dialectClickHouse, `SHOW [FULL] [TEMPORARY] {TABLES | DICTIONARIES} [{FROM | IN} <id>] [[NOT] {LIKE | ILIKE} <str> | WHERE <expr>] [LIMIT <expr>] $CHTAIL`},
	{"SHOW", dialectClickHouse, `SHOW {DATABASES | CLUSTERS | [CHANGED] SETTINGS | FUNCTIONS | MERGES} [[NOT] {LIKE | ILIKE} <str>] [LIMIT <expr>] $CHTAIL`},
	{"SHOW", dialectClickHouse, `SHOW [EXTENDED] [FULL] {COLUMNS | FIELDS} {FROM | IN} <name> [{FROM | IN} <id>] [[NOT] {LIKE | ILIKE} <str> | WHERE <expr>] [LIMIT <expr>] $CHTAIL`},
	{"SHOW", dialectClickHouse, `SHOW [EXTENDED] {INDEX | INDEXES | INDICES | KEYS} {FROM | IN} <name> [{FROM | IN} <id>] [WHERE <expr>] $CHTAIL`},
	{"SHOW", dialectClickHouse, `SHOW CREATE {[TEMPORARY] TABLE | DICTIONARY | VIEW | DATABASE | USER | ROLE | [ROW] POLICY | QUOTA | [SETTINGS] PROFILE} <name> [ON <name>] $CHTAIL`},
	{"SHOW", dialectClickHouse, `SHOW CREATE <name> $CHTAIL`},
	{"SHOW", dialectClickHouse, `SHOW {PROCESSLIST | PRIVILEGES | GRANTS [FOR <id>,...] | USERS | [CURRENT | ENABLED] ROLES | [SETTINGS] PROFILES | [ROW] POLICIES [ON <name>]
		| QUOTAS | [CURRENT] QUOTA | ACCESS | ENGINES | FILESYSTEM CACHES | SETTING <id> | CLUSTER <val>} $CHTAIL`},
	{"EXISTS", dialectClickHouse, `EXISTS [TEMPORARY] [TABLE | DICTIONARY | DATABASE | VIEW] <name> $CHTAIL`},
	{"KILL", dialectClickHouse, `KILL {QUERY | MUTATION | PART_MOVE_TO_SHARD | TRANSACTION} [ON CLUSTER <val>] WHERE <expr> [SYNC | ASYNC | TEST] [FORMAT <id>]`},
	{"OPTIMIZE", dialectClickHouse, `OPTIMIZE TABLE <name> $ONC [PARTITION {ID <str> | <expr>}] [FINAL | FORCE] [DEDUPLICATE [BY {* [EXCEPT {<id> | <cols>}] | <expr>,...}]] [CLEANUP] $CHSET`},
	{"RENAME", dialectClickHouse, `RENAME {TABLE | DICTIONARY | DATABASE} {$IFX <name> TO <name>},... $ONC`},
	{"EXCHANGE", dialectClickHouse, `EXCHANGE {TABLES | DICTIONARIES} <name> AND <name> $ONC`},
	{"SYSTEM", dialectClickHouse, `SYSTEM RELOAD {{DICTIONARIES | MODELS | FUNCTIONS | EMBEDDED DICTIONARIES | CONFIG | USERS | ASYNCHRONOUS METRICS} $ONC | {DICTIONARY | MODEL | FUNCTION} $ONC <name>}`},
	{"SYSTEM", dialectClickHouse, `SYSTEM {DROP | CLEAR} {DNS | MARK | UNCOMPRESSED | INDEX MARK | INDEX UNCOMPRESSED | PRIMARY INDEX | COMPILED EXPRESSION | QUERY | QUERY CONDITION
		| MMAP | FILESYSTEM | PAGE | SCHEMA | FORMAT SCHEMA | S3 CLIENT | ICEBERG METADATA | AVRO SCHEMA} CACHE [FOR <id>] $ONC`},
	{"SYSTEM", dialectClickHouse, `SYSTEM DROP REPLICA <str> [FROM {TABLE <name> | DATABASE <id> | ZKPATH <str>}]`},
	{"SYSTEM", dialectClickHouse, `SYSTEM FLUSH {LOGS $ONC [<name>,...] | DISTRIBUTED $ONC <name> $CHSET | ASYNC INSERT QUEUE $ONC}`},
	{"SYSTEM", dialectClickHouse, `SYSTEM {START | STOP} {MERGES | TTL MERGES | MOVES | FETCHES | REPLICATED SENDS | REPLICATION QUEUES | DISTRIBUTED SENDS | PULLING REPLICATION LOG | CLEANUP}
		$ONC [ON VOLUME <name> | <name>]`},
	{"SYSTEM", dialectClickHouse, `SYSTEM {START | STOP} {LISTEN $ONC {QUERIES {ALL | DEFAULT | CUSTOM} | <id> [SECURE] | CUSTOM <str>} | THREAD FUZZER | [REPLICATED] VIEW <name> | VIEWS}`},
	{"SYSTEM", dialectClickHouse, `SYSTEM {REFRESH | WAIT | CANCEL} VIEW <name>`},
	{"SYSTEM", dialectClickHouse, `SYSTEM SYNC {REPLICA $ONC $IFX <name> [STRICT | PULL | LIGHTWEIGHT [FROM <str>,...]] | DATABASE REPLICA <id> | FILE CACHE | TRANSACTION LOG}`},
	{"SYSTEM", dialectClickHouse, `SYSTEM {RESTART REPLICA $ONC <name> | RESTORE REPLICA $ONC <name> | RESTART REPLICAS | SHUTDOWN | KILL | UNFREEZE WITH NAME <val>}`},
	{"ATTACH|DETACH", dialectClickHouse, `{ATTACH [TEMPORARY] {TABLE | DICTIONARY | DATABASE | VIEW} $INX <name> [UUID <str>] [FROM <str>] $ONC [ENGINE = <expr>]
		| DETACH [TEMPORARY] {TABLE | DICTIONARY | DATABASE | VIEW} $IFX <name> $ONC [PERMANENTLY] [SYNC | NO DELAY]}`},
	{"CHECK", dialectClickHouse, `CHECK {TABLE <name> [{PARTITION {ALL | ID <str> | <expr>} | PART <str>}] | ALL TABLES} $CHTAIL`},
	{"CHECK", dialectClickHouse, `CHECK GRANT {<id>...},... ON {* | <name>} [. *]`},
	{"BACKUP|RESTORE", dialectClickHouse, `{BACKUP | RESTORE} {[TEMPORARY] {TABLE | DICTIONARY | VIEW | DATABASE} <name> [AS <name>] [{PARTITION | PARTITIONS} <expr>,...] | ALL [EXCEPT {TABLE | TABLES | DATABASE | DATABASES} <name>,...]},...
		$ONC {TO | FROM} <expr> $CHSET [ASYNC | SYNC]`},
	{"UNDROP", dialectClickHouse, `UNDROP TABLE <name> [UUID <str>] $ONC`},
	{"CREATE DATABASE", dialectClickHouse, `CREATE DATABASE $INX <id> $ONC [ENGINE = {<id> | <expr>}] $CHSET [COMMENT <str>]`},
	{"ALTER DATABASE", dialectClickHouse, `ALTER DATABASE <id> $ONC MODIFY {SETTING {<id> = <expr>},... | COMMENT <str>}`},
	{"DROP DATABASE|DROP DICTIONARY|DROP FUNCTION", dialectClickHouse, `DROP {DATABASE | DICTIONARY | FUNCTION} $IFX <name> $ONC [SYNC | NO DELAY]`},
	{"DROP USER|DROP ROLE|DROP QUOTA|DROP SETTINGS PROFILE|DROP PROFILE|DROP NAMED COLLECTION", dialectClickHouse, `DROP {USER | ROLE | QUOTA | [SETTINGS] PROFILE | NAMED COLLECTION} $IFX <id>,... $ONC [FROM <id>]`},
	{"DROP POLICY|DROP ROW POLICY", dialectClickHouse, `DROP [ROW] POLICY $IFX <id>,... ON <name>,... $ONC [FROM <id>]`},
	{"CREATE DICTIONARY", dialectClickHouse, `CREATE [OR REPLACE] DICTIONARY $INX <name> $ONC
		( {<id> <type> [{DEFAULT | EXPRESSION} <expr> | HIERARCHICAL | INJECTIVE | IS_OBJECT_ID | BIDIRECTIONAL]...},... ) PRIMARY KEY {<id>,... | <cols>}
		{SOURCE ( <id> ( [{<id> {<val> | TABLE | DEFAULT} | <id> ( [{<id> <val>}...] )}...] ) ) | LAYOUT ( <id> ( [{<id> <val>}...] ) ) | LIFETIME ( {<num> | {MIN | MAX} <num> {MIN | MAX} <num>} )
		| RANGE ( MIN <id> MAX <id> ) | SETTINGS ( {<id> = <expr>},... ) | COMMENT <str>}...`},
	{"CREATE POLICY|CREATE ROW POLICY", dialectClickHouse, `CREATE [ROW] POLICY [IF NOT EXISTS | OR REPLACE] <id> $ONC ON {<name> | <id> . *},... [IN <id>] [AS {PERMISSIVE | RESTRICTIVE}] [FOR SELECT]
		[USING <expr>] [AS {PERMISSIVE | RESTRICTIVE}] [TO $CHWHO]`},
	{"ALTER ROW|ALTER ROW POLICY", dialectClickHouse, `ALTER [ROW] POLICY $IFX <id> $ONC ON <name> [RENAME TO <id>] [AS {PERMISSIVE | RESTRICTIVE}] [FOR SELECT] [USING {NONE | <expr>}] [TO $CHWHO]`},
	{"CREATE USER", dialectClickHouse, `CREATE USER [IF NOT EXISTS | OR REPLACE] <account>,... $ONC [$CHUSER]...`},
	{"ALTER USER", dialectClickHouse, `ALTER USER $IFX <account> [RENAME TO <id>] $ONC [$CHUSER | {ADD | DROP} HOST $CHHOST,...]...`},
	{"CREATE ROLE", dialectClickHouse, `CREATE ROLE [IF NOT EXISTS | OR REPLACE] <id>,... $ONC [IN <id>] [SETTINGS $CHSETS,...]`},
	{"ALTER ROLE", dialectClickHouse, `ALTER ROLE $IFX <id> [RENAME TO <id>] $ONC [SETTINGS $CHSETS,...]`},
	{"CREATE QUOTA|ALTER QUOTA", dialectClickHouse, `{CREATE QUOTA [IF NOT EXISTS | OR REPLACE] <id> | ALTER QUOTA $IFX <id> [RENAME TO <id>]} $ONC [NOT KEYED | KEYED BY <id>,...]
		[{FOR [RANDOMIZED] INTERVAL <num> <id> {MAX {<id> = <val>},... | NO LIMITS | TRACKING ONLY}},...] [TO $CHWHO]`},
	{"CREATE PROFILE|CREATE SETTINGS PROFILE|ALTER PROFILE|ALTER SETTINGS PROFILE|ALTER SETTINGS", dialectClickHouse, `{CREATE [SETTINGS] PROFILE [IF NOT EXISTS | OR REPLACE] <id> | ALTER [SETTINGS] PROFILE $IFX <id> [RENAME TO <id>]} $ONC
		[SETTINGS $CHSETS,...] [TO $CHWHO]`},
	{"CREATE NAMED COLLECTION", dialectClickHouse, `CREATE NAMED COLLECTION $INX <id> $ONC AS {<id> = <expr> [[NOT] OVERRIDABLE]},...`},
	{"ALTER TABLE", dialectClickHouse, `{MODIFY TTL $CHTTL,... | REMOVE TTL | MATERIALIZE TTL [IN PARTITION {ID <str> | <expr>}] | MODIFY SETTING {<id> = <expr>},... | RESET SETTING <id>,...
		| MODIFY COMMENT <str> | MODIFY ORDER BY <expr> | MODIFY SAMPLE BY <expr> | REMOVE SAMPLE BY | MODIFY QUERY <query> | COMMENT COLUMN $IFX <id> <str>}`},
	{"ALTER TABLE", dialectClickHouse, `ADD {INDEX | KEY} $INX <id> <expr> TYPE {<id> | <expr>} [GRANULARITY <num>] [FIRST | AFTER <id>]`},
	{"ALTER TABLE", dialectClickHouse, `{DROP | CLEAR | MATERIALIZE} {INDEX | PROJECTION | STATISTICS | COLUMN} $IFX {<name> | <cols>} [IN PARTITION {ID <str> | <expr>}]`},
	{"ALTER TABLE", dialectClickHouse, `ADD PROJECTION $INX <id> ( <query> ) [FIRST | AFTER <id>]`},
	{"ALTER TABLE", dialectClickHouse, `{DROP | DETACH | ATTACH | FORGET} [DETACHED] {PARTITION {ALL | ID <str> | <expr>} | PART <str>} [FROM <name>]`},
	{"ALTER TABLE", dialectClickHouse, `REPLACE {PARTITION {ALL | ID <str> | <expr>} | PART <str>} FROM <name>`},
	{"ALTER TABLE", dialectClickHouse, `MOVE {PARTITION {ALL | ID <str> | <expr>} | PART <str>} TO {TABLE <name> | DISK <str> | VOLUME <str>}`},
	{"ALTER TABLE", dialectClickHouse, `{FREEZE | UNFREEZE} [PARTITION {ALL | ID <str> | <expr>}] [WITH NAME <val>]`},
	{"ALTER TABLE", dialectClickHouse, `FETCH {PARTITION {ALL | ID <str> | <expr>} | PART <str>} FROM <str>`},
}
