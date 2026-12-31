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

// mysqlUtilityForms are the statement forms of MySQL and MariaDB.
var mysqlUtilityForms = []utilityForm{
	{"LOAD", dialectMySQLFamily, `LOAD {DATA | XML} [LOW_PRIORITY | CONCURRENT] [LOCAL] INFILE <str> [REPLACE | IGNORE] INTO TABLE <name>
		[PARTITION <cols>] [{CHARACTER SET | CHARSET} <id>] [ROWS IDENTIFIED BY <str>]
		[{FIELDS | COLUMNS} {TERMINATED BY <str> | [OPTIONALLY] ENCLOSED BY <str> | ESCAPED BY <str>}...]
		[LINES {STARTING BY <str> | TERMINATED BY <str>}...]
		[IGNORE <num> {LINES | ROWS}] [( {<id> | <var>},... )] [SET {<name> = <expr>},...]`},
	{"LOAD", dialectMySQLFamily, `LOAD INDEX INTO CACHE {<name> [{INDEX | KEY} <cols>] [IGNORE LEAVES]},...`},
	{"CACHE", dialectMySQLFamily, `CACHE INDEX {<name> [{INDEX | KEY} <cols>]},... IN <id>`},
	{"SET", dialectMySQLFamily, `SET {[GLOBAL | SESSION | LOCAL | PERSIST | PERSIST_ONLY] {<name> | <var>} {= | ':='} {<expr> | <val> | ON | BINARY | ALL | DEFAULT}},...`},
	{"SET", dialectMySQLFamily, `SET NAMES {DEFAULT | <val> [COLLATE <val>]}`},
	{"SET", dialectMySQLFamily, `SET {CHARACTER SET | CHARSET} {DEFAULT | <val>}`},
	{"SET", dialectMySQLFamily, `SET [GLOBAL | SESSION | LOCAL] TRANSACTION $TXNMODE,...`},
	{"SET", dialectMySQLFamily, `SET ROLE {DEFAULT | NONE | ALL [EXCEPT <account>,...] | <account>,...}`},
	{"SET", dialectMySQLFamily, `SET DEFAULT ROLE {NONE | ALL | <account>,...} [{TO | FOR} <account>,...]`},
	{"SET", dialectMySQLFamily, `SET PASSWORD [FOR <account>] {= {<str> | PASSWORD ( <str> )} | TO RANDOM} [REPLACE <str>] [RETAIN CURRENT PASSWORD]`},
	{"SET", dialectMySQL, `SET RESOURCE GROUP <id> [FOR <num>,...]`},
	{"SET", dialectMariaDB, `SET STATEMENT {<name> = <expr>},... FOR <query>`},
	{"USE", dialectMySQLFamily, `USE <id>`},
	{"SHOW", dialectMySQLFamily, `SHOW [EXTENDED] [FULL] {TABLES | EVENTS | TRIGGERS} [{FROM | IN} <id>] $LIKE`},
	{"SHOW", dialectMySQLFamily, `SHOW {TABLE STATUS | OPEN TABLES | PACKAGE STATUS | PACKAGE BODY STATUS} [{FROM | IN} <id>] $LIKE`},
	{"SHOW", dialectMySQLFamily, `SHOW [EXTENDED] [FULL] {COLUMNS | FIELDS} {FROM | IN} <name> [{FROM | IN} <id>] $LIKE`},
	{"SHOW", dialectMySQLFamily, `SHOW [EXTENDED] {INDEX | INDEXES | KEYS} {FROM | IN} <name> [{FROM | IN} <id>] [WHERE <expr>]`},
	{"SHOW", dialectMySQLFamily, `SHOW {DATABASES | SCHEMAS | COLLATION | CHARACTER SET | CHARSET | FUNCTION STATUS | PROCEDURE STATUS} $LIKE`},
	{"SHOW", dialectMySQLFamily, `SHOW [GLOBAL | SESSION | LOCAL] {VARIABLES | STATUS} $LIKE`},
	{"SHOW", dialectMySQLFamily, `SHOW CREATE {{DATABASE | SCHEMA} $INX | TABLE | VIEW | FUNCTION | PROCEDURE | TRIGGER | EVENT | SEQUENCE | PACKAGE [BODY] | SERVER} <name>`},
	{"SHOW", dialectMySQLFamily, `SHOW CREATE USER [<account>]`},
	{"SHOW", dialectMySQLFamily, `SHOW GRANTS [FOR <account> [USING <account>,...]]`},
	{"SHOW", dialectMySQLFamily, `SHOW [FULL] PROCESSLIST`},
	{"SHOW", dialectMySQLFamily, `SHOW {WARNINGS | ERRORS} [LIMIT <num> [{, | OFFSET} <num>]]`},
	{"SHOW", dialectMySQLFamily, `SHOW COUNT ( * ) {WARNINGS | ERRORS}`},
	{"SHOW", dialectMySQLFamily, `SHOW ENGINE <id> {STATUS | MUTEX | LOGS}`},
	{"SHOW", dialectMySQLFamily, `SHOW {[STORAGE] ENGINES | PLUGINS | PLUGINS SONAME {<val> | LIKE <str>} | PRIVILEGES | PROFILES | AUTHORS | CONTRIBUTORS | LOCALES}`},
	{"SHOW", dialectMySQLFamily, `SHOW PROFILE [{ALL | BLOCK IO | CONTEXT SWITCHES | CPU | IPC | MEMORY | PAGE FAULTS | SOURCE | SWAPS},...] [FOR QUERY <num>] [LIMIT <num> [OFFSET <num>]]`},
	{"SHOW", dialectMySQLFamily, `SHOW {{MASTER | BINARY} LOGS | {MASTER | BINARY LOG | BINLOG} STATUS | {SLAVE HOSTS | REPLICA HOSTS | REPLICAS}}`},
	{"SHOW", dialectMySQLFamily, `SHOW [ALL] {SLAVE | SLAVES | REPLICA | REPLICAS} [<str>] STATUS [FOR CHANNEL <str>]`},
	{"SHOW", dialectMySQLFamily, `SHOW {BINLOG | RELAYLOG} EVENTS [IN <str>] [FROM <num>] [LIMIT <num> [{, | OFFSET} <num>]] [FOR CHANNEL <str>]`},
	{"SHOW", dialectMySQLFamily, `SHOW EXPLAIN FOR <num>`},
	{"SHOW", dialectMySQLFamily, `SHOW {FUNCTION | PROCEDURE} CODE <name>`},
	{"LOCK", dialectMySQLFamily, `LOCK {TABLE | TABLES} {<name> [[AS] <id>] {READ [LOCAL] | [LOW_PRIORITY] WRITE [CONCURRENT]}},... [WAIT <num> | NOWAIT]`},
	{"LOCK", dialectMySQL, `LOCK INSTANCE FOR BACKUP`},
	{"UNLOCK", dialectMySQLFamily, `UNLOCK {TABLE | TABLES | INSTANCE}`},
	{"ANALYZE|OPTIMIZE|REPAIR", dialectMySQLFamily, `{ANALYZE | OPTIMIZE | REPAIR} [NO_WRITE_TO_BINLOG | LOCAL] {TABLE | TABLES} <name>,... [WAIT <num> | NOWAIT] [QUICK | EXTENDED | USE_FRM]...`},
	{"ANALYZE", dialectMySQLFamily, `ANALYZE [NO_WRITE_TO_BINLOG | LOCAL] TABLE <name> {UPDATE HISTOGRAM ON <id>,... [WITH <num> BUCKETS | USING DATA <str>] | DROP HISTOGRAM ON <id>,...}`},
	{"ANALYZE", dialectMariaDB, `ANALYZE [NO_WRITE_TO_BINLOG | LOCAL] TABLE {<name> [PERSISTENT FOR {ALL | COLUMNS {ALL | <cols> | ( )} INDEXES {ALL | <cols> | ( )}}]},...`},
	{"CHECK", dialectMySQLFamily, `CHECK {TABLE | TABLES} <name>,... [FOR UPGRADE | QUICK | FAST | MEDIUM | EXTENDED | CHANGED]...`},
	{"CHECK", dialectMariaDB, `CHECK VIEW <name>`},
	{"CHECKSUM", dialectMySQLFamily, `CHECKSUM {TABLE | TABLES} <name>,... [QUICK | EXTENDED]`},
	{"KILL", dialectMySQLFamily, `KILL [HARD | SOFT] [CONNECTION | QUERY [ID]] {<num> | <var> | USER <account>}`},
	{"FLUSH", dialectMySQLFamily, `FLUSH [NO_WRITE_TO_BINLOG | LOCAL] {PRIVILEGES | [BINARY | ENGINE | ERROR | GENERAL | SLOW] LOGS | HOSTS | [GLOBAL | SESSION] STATUS | USER_RESOURCES
		| OPTIMIZER_COSTS | QUERY CACHE | DES_KEY_FILE | SSL | RELAY LOGS [FOR CHANNEL <str>]},...`},
	{"FLUSH", dialectMySQLFamily, `FLUSH [NO_WRITE_TO_BINLOG | LOCAL] {TABLE | TABLES} [<name>,...] [WITH READ LOCK [AND DISABLE CHECKPOINT] | FOR EXPORT]`},
	{"RENAME", dialectMySQLFamily, `RENAME {TABLE | TABLES} $IFX {<name> [WAIT <num> | NOWAIT] TO <name>},...`},
	{"RENAME", dialectMySQLFamily, `RENAME USER {<account> TO <account>},...`},
	{"PREPARE", dialectMySQLFamily, `PREPARE <id> FROM {<str> | <var>}`},
	{"PREPARE", dialectMariaDB, `PREPARE <id> FROM <expr>`},
	{"EXECUTE", dialectMySQLFamily, `EXECUTE <id> [USING {<var> | <expr>},...]`},
	{"EXECUTE", dialectMariaDB, `EXECUTE IMMEDIATE <expr> [USING <expr>,...]`},
	{"DEALLOCATE|DROP PREPARE", dialectMySQLFamily, `{DEALLOCATE | DROP} PREPARE <id>`},
	{"RESET", dialectMySQLFamily, `RESET {MASTER [TO <num>] | BINARY LOGS AND GTIDS [TO <num>] | QUERY CACHE | {SLAVE | REPLICA} [ALL] [FOR CHANNEL <str>]},...`},
	{"RESET", dialectMySQL, `RESET PERSIST [$IFX <name>]`},
	{"PURGE", dialectMySQLFamily, `PURGE {BINARY | MASTER} LOGS {TO <str> | BEFORE <expr>}`},
	{"XA", dialectMySQLFamily, `XA {{START | BEGIN} $XID [JOIN | RESUME] | END $XID [SUSPEND [FOR MIGRATE]] | PREPARE $XID | COMMIT $XID [ONE PHASE] | ROLLBACK $XID | RECOVER [CONVERT XID | FORMAT = <str>]}`},
	{"BACKUP", dialectMariaDB, `BACKUP {STAGE {START | FLUSH | BLOCK_DDL | BLOCK_COMMIT | END} | LOCK <name> | UNLOCK}`},
	{"HANDLER", dialectMySQLFamily, `HANDLER <name> {OPEN [[AS] <id>] | CLOSE}`},
	{"HANDLER", dialectMySQLFamily, `HANDLER <name> READ [<id>] {FIRST | NEXT | PREV | LAST | {= | '<=' | '>=' | '<' | '>'} ( <expr>,... )} [WHERE <expr>] [LIMIT <num>]`},
	{"TABLE", dialectMySQLFamily, `TABLE <name> [ORDER BY {<expr> [ASC | DESC]},...] [LIMIT <num> [{, | OFFSET} <num>]]`},
	{"BINLOG", dialectMySQLFamily, `BINLOG <str>`},
	{"INSTALL|UNINSTALL", dialectMySQLFamily, `{INSTALL PLUGIN $INX <id> SONAME <str> | INSTALL SONAME <str> | UNINSTALL PLUGIN $IFX <id> | UNINSTALL SONAME $IFX <str> | {INSTALL | UNINSTALL} COMPONENT <str>,...}`},
	{"SHUTDOWN", dialectMySQLFamily, `SHUTDOWN [WAIT FOR ALL {SLAVES | REPLICAS}]`},
	{"START|STOP", dialectMySQLFamily, `{START | STOP} {[ALL] {SLAVE | SLAVES | REPLICA | REPLICAS} [<str>] [{IO_THREAD | SQL_THREAD},...] [FOR CHANNEL <str>] | GROUP_REPLICATION}`},
	{"CREATE DATABASE|CREATE SCHEMA", dialectMySQLFamily, `CREATE [OR REPLACE] {DATABASE | SCHEMA} $INX <id> [$MYDBOPT]...`},
	{"ALTER DATABASE|ALTER SCHEMA", dialectMySQLFamily, `ALTER {DATABASE | SCHEMA} [<id>] $MYDBOPT...`},
	{"DROP DATABASE|DROP SCHEMA", dialectMySQLFamily, `DROP {DATABASE | SCHEMA} $IFX <id>`},
	{"CREATE USER", dialectMySQLFamily, `CREATE [OR REPLACE] USER $INX {<account> [$MYAUTH]},... [$MYUSEROPT]...`},
	{"ALTER USER", dialectMySQLFamily, `ALTER USER $IFX {<account> [$MYAUTH]},... [$MYUSEROPT]...`},
	{"ALTER USER", dialectMySQLFamily, `ALTER USER $IFX <account> DEFAULT ROLE {NONE | ALL | <account>,...}`},
	{"CREATE ROLE", dialectMySQLFamily, `CREATE [OR REPLACE] ROLE $INX <account>,... [WITH ADMIN <account>]`},
	{"DROP USER|DROP ROLE", dialectMySQLFamily, `DROP {USER | ROLE} $IFX <account>,...`},
	{"DROP TRIGGER|DROP PROCEDURE|DROP FUNCTION|DROP EVENT|DROP SERVER|DROP PACKAGE|DROP PACKAGE BODY", dialectMySQLFamily, `DROP {TRIGGER | PROCEDURE | FUNCTION | EVENT | SERVER | PACKAGE [BODY]} $IFX <name>`},
	{"CREATE SERVER", dialectMySQLFamily, `CREATE [OR REPLACE] SERVER $INX <id> FOREIGN DATA WRAPPER <val> OPTIONS <opts>`},
	{"ALTER SERVER", dialectMySQLFamily, `ALTER SERVER <id> OPTIONS <opts>`},
	{"CREATE TABLESPACE", dialectMySQLFamily, `CREATE [UNDO] TABLESPACE <id> [ADD DATAFILE <str>] [$MYTSOPT]...`},
	{"ALTER TABLESPACE", dialectMySQLFamily, `ALTER [UNDO] TABLESPACE <id> {{ADD | DROP} DATAFILE <str> | RENAME TO <id> | SET {ACTIVE | INACTIVE}} [$MYTSOPT]...`},
	{"DROP TABLESPACE", dialectMySQLFamily, `DROP [UNDO] TABLESPACE <id> [ENGINE [=] <id>]`},
	{"CREATE RESOURCE", dialectMySQL, `CREATE RESOURCE GROUP <id> TYPE [=] {SYSTEM | USER} [VCPU [=] {<num> [- <num>]},...] [THREAD_PRIORITY [=] <num>] [ENABLE | DISABLE]`},
	{"DROP RESOURCE", dialectMySQL, `DROP RESOURCE GROUP <id> [FORCE]`},
	{"ALTER VIEW", dialectMySQLFamily, `ALTER [ALGORITHM = {UNDEFINED | MERGE | TEMPTABLE}] [DEFINER = <account>] [SQL SECURITY {DEFINER | INVOKER}] VIEW <name> [<cols>]
		AS <query> [WITH [CASCADED | LOCAL] CHECK OPTION]`},
	{"CREATE VIEW", dialectMySQLFamily, `CREATE [OR REPLACE] [ALGORITHM = {UNDEFINED | MERGE | TEMPTABLE}] [DEFINER = <account>] [SQL SECURITY {DEFINER | INVOKER}] VIEW $INX <name> [<cols>]
		AS <query> [WITH [CASCADED | LOCAL] CHECK OPTION]`},
	{"ALTER TABLE", dialectMySQLFamily, `ADD {{INDEX | KEY} $INX [<id>] | {FULLTEXT | SPATIAL} [INDEX | KEY] $INX [<id>] | [CONSTRAINT [<id>]] {UNIQUE [INDEX | KEY] $INX [<id>] | PRIMARY KEY}} [USING {BTREE | HASH | RTREE}] $MYKEYS [$MYIDXOPT]...`},
	{"ALTER TABLE", dialectMySQLFamily, `ADD [CONSTRAINT [<id>]] FOREIGN KEY $INX [<id>] <cols> REFERENCES <name> <cols> [$REFACT]...`},
	{"ALTER TABLE", dialectMySQLFamily, `ADD [CONSTRAINT [<id>]] CHECK ( <expr> ) [NOT ENFORCED | ENFORCED]`},
	{"ALTER TABLE", dialectMySQLFamily, `{{ENGINE | AUTO_INCREMENT | ROW_FORMAT | INSERT_METHOD | MAX_ROWS | MIN_ROWS | PACK_KEYS | DELAY_KEY_WRITE | CHECKSUM | AVG_ROW_LENGTH
		| KEY_BLOCK_SIZE | ENCRYPTION | COMPRESSION | STATS_PERSISTENT | STATS_AUTO_RECALC | STATS_SAMPLE_PAGES | PASSWORD | CONNECTION | COMMENT
		| [DEFAULT] {CHARSET | CHARACTER SET | COLLATE}} [=] {<val> | DEFAULT} | UNION [=] ( <name>,... ) | TABLESPACE <id>}...`},
	{"ALTER TABLE", dialectMySQLFamily, `{ALGORITHM [=] {DEFAULT | INSTANT | INPLACE | NOCOPY | COPY} | LOCK [=] {DEFAULT | NONE | SHARED | EXCLUSIVE}}`},
	{"ALTER TABLE", dialectMySQLFamily, `CONVERT TO {CHARACTER SET | CHARSET} {DEFAULT | <val>} [COLLATE [=] <val>]`},
	{"ALTER TABLE", dialectMySQLFamily, `{{ENABLE | DISABLE} KEYS | FORCE | {DISCARD | IMPORT} [PARTITION {ALL | <id>,...}] TABLESPACE | {WITH | WITHOUT} VALIDATION}`},
	{"ALTER TABLE", dialectMySQLFamily, `RENAME {INDEX | KEY} $IFX <id> TO <id>`},
	{"ALTER TABLE", dialectMySQLFamily, `ALTER {INDEX $IFX <id> {VISIBLE | INVISIBLE | IGNORED | NOT IGNORED} | {CHECK | CONSTRAINT} <id> [NOT] ENFORCED}`},
	{"ALTER TABLE", dialectMySQLFamily, `ORDER BY {<name> [ASC | DESC]},...`},
	{"ALTER TABLE", dialectMySQLFamily, `ADD PARTITION $INX [LOCAL | NO_WRITE_TO_BINLOG] {( $MYPART,... ) | PARTITIONS <num>}`},
	{"ALTER TABLE", dialectMySQLFamily, `{DROP PARTITION $IFX <id>,... | TRUNCATE PARTITION {ALL | <id>,...} | COALESCE PARTITION [LOCAL | NO_WRITE_TO_BINLOG] <num> | REMOVE PARTITIONING
		| {ANALYZE | CHECK | OPTIMIZE | REBUILD | REPAIR} PARTITION [LOCAL | NO_WRITE_TO_BINLOG] {ALL | <id>,...} [QUICK | FAST | MEDIUM | EXTENDED | CHANGED | USE_FRM]}`},
	{"ALTER TABLE", dialectMySQLFamily, `REORGANIZE PARTITION [LOCAL | NO_WRITE_TO_BINLOG] [<id>,... INTO ( $MYPART,... )]`},
	{"ALTER TABLE", dialectMySQLFamily, `EXCHANGE PARTITION <id> WITH TABLE <name> [{WITH | WITHOUT} VALIDATION]`},
	{"ALTER TABLE", dialectMariaDB, `CONVERT {PARTITION <id> TO TABLE <name> | TABLE <name> TO $MYPART} [{WITH | WITHOUT} VALIDATION]`},
	{"ALTER TABLE", dialectMariaDB, `{ADD | DROP} SYSTEM VERSIONING`},
	{"ALTER TABLE", dialectMariaDB, `{ADD PERIOD FOR <id> ( <id> , <id> ) | DROP PERIOD FOR <id>}`},
	{"DO", dialectMySQLFamily, `DO <expr>,...`},
	{"CHANGE", dialectMySQLFamily, `CHANGE {MASTER [<str>] | REPLICATION SOURCE} TO {<id> = {<val> | ( [<num>,...] )}},... [FOR CHANNEL <str>]`},
	{"CHANGE", dialectMySQLFamily, `CHANGE REPLICATION FILTER {<id> = ( [{<val> | ( <val> , <val> )},...] )},... [FOR CHANNEL <str>]`},
}
