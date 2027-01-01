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

// sqlserverUtilityForms are the statement forms of SQL Server.
var sqlserverUtilityForms = []utilityForm{
	{"SET", dialectSQLServer, `SET {NOCOUNT | XACT_ABORT | ANSI_NULLS | ANSI_PADDING | ANSI_WARNINGS | ANSI_DEFAULTS | ANSI_NULL_DFLT_ON | ANSI_NULL_DFLT_OFF | ARITHABORT | ARITHIGNORE | CONCAT_NULL_YIELDS_NULL
		| CURSOR_CLOSE_ON_COMMIT | FMTONLY | FORCEPLAN | IMPLICIT_TRANSACTIONS | NOEXEC | NUMERIC_ROUNDABORT | PARSEONLY | QUOTED_IDENTIFIER | REMOTE_PROC_TRANSACTIONS
		| SHOWPLAN_ALL | SHOWPLAN_TEXT | SHOWPLAN_XML},... {ON | OFF}`},
	{"SET", dialectSQLServer, `SET STATISTICS {IO | TIME | XML | PROFILE},... {ON | OFF}`},
	{"SET", dialectSQLServer, `SET IDENTITY_INSERT <name> {ON | OFF}`},
	{"SET", dialectSQLServer, `SET {DATEFIRST | DATEFORMAT | DEADLOCK_PRIORITY | LOCK_TIMEOUT | LANGUAGE | ROWCOUNT | TEXTSIZE | QUERY_GOVERNOR_COST_LIMIT} {<val> | <num>}`},
	{"SET", dialectSQLServer, `SET CONTEXT_INFO <expr>`},
	{"SET", dialectSQLServer, `SET TRANSACTION ISOLATION LEVEL {READ UNCOMMITTED | READ COMMITTED | REPEATABLE READ | SNAPSHOT | SERIALIZABLE}`},
	{"SET", dialectSQLServer, `SET <var> [. <id>]... {= | '+=' | '-=' | '*=' | '/=' | '%=' | '&=' | '|=' | '^='} <expr>`},
	{"USE", dialectSQLServer, `USE <id>`},
	{"BULK", dialectSQLServer, `BULK INSERT <name> FROM <str> [WITH ( {$MSBULK [,]}... )]`},
	{"GRANT|REVOKE|DENY", dialectSQLServer, `{GRANT | DENY | REVOKE [GRANT OPTION FOR]} $MSPRIV,... [ON $MSOBJ] {TO | FROM} <id>,... [WITH GRANT OPTION | CASCADE] [AS <id>]`},
	{"UPDATE STATISTICS", dialectSQLServer, `UPDATE STATISTICS <name> [<id> | <cols>] [WITH {FULLSCAN | RESAMPLE | SAMPLE <num> {PERCENT | ROWS} | ALL | COLUMNS | INDEX | NORECOMPUTE | INCREMENTAL = {ON | OFF} | MAXDOP = <num> | PERSIST_SAMPLE_PERCENT = {ON | OFF}},...]`},
	{"DBCC", dialectSQLServer, `DBCC {CHECKDB | CHECKTABLE | CHECKALLOC | CHECKCATALOG | CHECKCONSTRAINTS | CHECKFILEGROUP | CHECKIDENT | CLEANTABLE | CLONEDATABASE | DBREINDEX | DROPCLEANBUFFERS | FREEPROCCACHE
		| FREESESSIONCACHE | FREESYSTEMCACHE | HELP | INDEXDEFRAG | INPUTBUFFER | OPENTRAN | OUTPUTBUFFER | PROCCACHE | SHOWCONTIG | SHOW_STATISTICS | SHRINKDATABASE | SHRINKFILE | SQLPERF
		| TRACEOFF | TRACEON | TRACESTATUS | UPDATEUSAGE | USEROPTIONS} [( [{<val> | <num> | NULL},...] )] [WITH {<id> [= <val>]},...]`},
	{"KILL", dialectSQLServer, `KILL {<num> | <str> | QUERY NOTIFICATION SUBSCRIPTION {ALL | <num>} | STATS JOB <num>} [WITH {STATUSONLY | COMMIT | ROLLBACK}]`},
	{"CHECKPOINT", dialectSQLServer, `CHECKPOINT [<num>]`},
	{"SHUTDOWN|RECONFIGURE", dialectSQLServer, `{SHUTDOWN [WITH NOWAIT] | RECONFIGURE [WITH OVERRIDE]}`},
	{"REVERT", dialectSQLServer, `REVERT [WITH COOKIE = <var>]`},
	{"EXECUTE|EXEC", dialectSQLServer, `{EXECUTE | EXEC} AS {CALLER | {USER | LOGIN} = <val>} [WITH {NO REVERT | COOKIE INTO <var>}]`},
	{"BACKUP|RESTORE", dialectSQLServer, `{BACKUP | RESTORE} {DATABASE | LOG} {<id> | <var>} [{FILE | FILEGROUP} = <val>]... {TO | FROM} {[DISK | TAPE | URL] [=] <val>},... [WITH {<id> [= {<val> | <num>}] | MOVE <val> TO <val>},...]`},
	{"RESTORE", dialectSQLServer, `RESTORE {HEADERONLY | FILELISTONLY | LABELONLY | VERIFYONLY} FROM {DISK | TAPE | URL} = <val> [WITH {<id> [= {<val> | <num>}]},...]`},
	{"RESTORE", dialectSQLServer, `RESTORE DATABASE <id> [WITH {RECOVERY | NORECOVERY}]`},
	{"ENABLE|DISABLE", dialectSQLServer, `{ENABLE | DISABLE} TRIGGER {ALL | <name>,...} ON {DATABASE | ALL SERVER | <name>}`},
	{"OPEN|CLOSE", dialectSQLServer, `{OPEN | CLOSE} [GLOBAL] {<id> | <var>}`},
	{"DEALLOCATE", dialectSQLServer, `DEALLOCATE [GLOBAL] {<id> | <var>}`},
	{"CREATE SCHEMA", dialectSQLServer, `CREATE SCHEMA {<id> [AUTHORIZATION <id>] | AUTHORIZATION <id>}`},
	{"ALTER SCHEMA", dialectSQLServer, `ALTER SCHEMA <id> TRANSFER [{OBJECT | TYPE | XML SCHEMA COLLECTION} '::'] <name>`},
	{"CREATE DATABASE", dialectSQLServer, `CREATE DATABASE <id> [CONTAINMENT = {NONE | PARTIAL}] [ON [PRIMARY] $MSFILE,... [, FILEGROUP <id> $MSFILE,...]...] [LOG ON $MSFILE,...] [COLLATE <id>] [FOR ATTACH] [AS SNAPSHOT OF <id>] [WITH {<id> [= <val>]},...]`},
	{"ALTER DATABASE", dialectSQLServer, `ALTER DATABASE {CURRENT | <id>} {MODIFY NAME = <id> | COLLATE <id> | ADD [LOG] FILE $MSFILE,... [TO FILEGROUP <id>] | MODIFY FILE $MSFILE | REMOVE FILE <id> | ADD FILEGROUP <id> [CONTAINS <id>] | REMOVE FILEGROUP <id>
		| MODIFY FILEGROUP <id> {DEFAULT | READ_ONLY | READ_WRITE | NAME = <id>}}`},
	{"ALTER DATABASE", dialectSQLServer, `ALTER DATABASE {CURRENT | <id>} SET {{RECOVERY {FULL | BULK_LOGGED | SIMPLE} | ONLINE | OFFLINE | EMERGENCY | READ_ONLY | READ_WRITE | SINGLE_USER | RESTRICTED_USER | MULTI_USER
		| COMPATIBILITY_LEVEL = <num> | PAGE_VERIFY {CHECKSUM | TORN_PAGE_DETECTION | NONE} | PARAMETERIZATION {SIMPLE | FORCED} | CURSOR_DEFAULT {LOCAL | GLOBAL} | TARGET_RECOVERY_TIME = <num> {SECONDS | MINUTES}
		| {QUERY_STORE | CHANGE_TRACKING} [= {ON | OFF}] [<eqopts>] | <id> [=] {ON | OFF}},...} [WITH {ROLLBACK IMMEDIATE | ROLLBACK AFTER <num> [SECONDS] | NO_WAIT}]`},
	{"CREATE SEQUENCE", dialectSQLServer, `CREATE SEQUENCE <name> [AS <type>] [$MSSEQ]...`},
	{"ALTER SEQUENCE", dialectSQLServer, `ALTER SEQUENCE <name> {$MSSEQ | RESTART [WITH <num>]}...`},
	{"CREATE TYPE", dialectSQLServer, `CREATE TYPE <name> {FROM <type> [NULL | NOT NULL] | EXTERNAL NAME <name> | AS TABLE ( {<id> <type> [$MSCOL]... | <id> AS <expr> | [CONSTRAINT <id>] {{PRIMARY KEY | UNIQUE} [CLUSTERED | NONCLUSTERED] ( {<id> [ASC | DESC]},... ) | CHECK ( <expr> )}
		| INDEX <id> [UNIQUE] [CLUSTERED | NONCLUSTERED] ( {<id> [ASC | DESC]},... )},... ) [WITH <eqopts>]}`},
	{"CREATE SYNONYM", dialectSQLServer, `CREATE SYNONYM <name> FOR <name>`},
	{"CREATE LOGIN|ALTER LOGIN", dialectSQLServer, `{CREATE | ALTER} LOGIN <id> {FROM {WINDOWS | EXTERNAL PROVIDER | CERTIFICATE <id>} [WITH {<id> = <val>},...] | WITH {PASSWORD = {<str> | <num> HASHED} [MUST_CHANGE | UNLOCK]... | <id> = {<val> | ON}},... | ENABLE | DISABLE}`},
	{"CREATE USER", dialectSQLServer, `CREATE USER <id> [{FOR | FROM} {LOGIN <id> | CERTIFICATE <id> | EXTERNAL PROVIDER} | WITHOUT LOGIN] [WITH {<id> = <val>},...]`},
	{"ALTER USER", dialectSQLServer, `ALTER USER <id> WITH {<id> = <val>},...`},
	{"CREATE ROLE", dialectSQLServer, `CREATE [SERVER | APPLICATION] ROLE <id> [AUTHORIZATION <id>]`},
	{"ALTER ROLE", dialectSQLServer, `ALTER ROLE <id> {{ADD | DROP} MEMBER <id> | WITH NAME = <id>}`},
	{"CREATE STATISTICS", dialectSQLServer, `CREATE STATISTICS <id> ON <name> <cols> [WHERE <expr>] [WITH {FULLSCAN | SAMPLE <num> {PERCENT | ROWS} | NORECOMPUTE | INCREMENTAL = {ON | OFF}},...]`},
	{"CREATE PARTITION FUNCTION|CREATE PARTITION", dialectSQLServer, `CREATE PARTITION FUNCTION <id> ( <type> ) AS RANGE [LEFT | RIGHT] FOR VALUES ( [<expr>,...] )`},
	{"CREATE PARTITION SCHEME|CREATE PARTITION", dialectSQLServer, `CREATE PARTITION SCHEME <id> AS PARTITION <id> [ALL] TO ( <id>,... )`},
	{"DROP SCHEMA|DROP DATABASE|DROP SEQUENCE|DROP TYPE|DROP SYNONYM|DROP USER|DROP ROLE|DROP LOGIN|DROP STATISTICS|DROP PROCEDURE|DROP PROC|DROP FUNCTION|DROP AGGREGATE|DROP ASSEMBLY|DROP RULE|DROP PARTITION FUNCTION|DROP PARTITION SCHEME|DROP PARTITION", dialectSQLServer, `DROP {SCHEMA | DATABASE | SEQUENCE | TYPE | SYNONYM | USER | ROLE | LOGIN | STATISTICS | PROCEDURE | PROC | FUNCTION | AGGREGATE | ASSEMBLY | RULE | PARTITION FUNCTION | PARTITION SCHEME} $IFX <name>,...`},
	{"DROP TRIGGER", dialectSQLServer, `DROP TRIGGER $IFX <name>,... [ON {DATABASE | ALL SERVER}]`},
	{"ALTER INDEX", dialectSQLServer, `ALTER INDEX {ALL | <id>} ON <name> {REBUILD [PARTITION = {ALL | <num>}] [WITH <opts>] | DISABLE | REORGANIZE [PARTITION = <num>] [WITH <opts>] | SET <opts> | RESUME [WITH <opts>] | PAUSE | ABORT}`},
	{"ALTER VIEW", dialectSQLServer, `ALTER VIEW <name> [<cols>] [WITH {ENCRYPTION | SCHEMABINDING | VIEW_METADATA},...] AS <query> [WITH CHECK OPTION]`},
	{"ALTER TABLE", dialectSQLServer, `{CHECK | NOCHECK} CONSTRAINT {ALL | <id>,...}`},
	{"ALTER TABLE", dialectSQLServer, `{ENABLE | DISABLE} {TRIGGER {ALL | <id>,...} | CHANGE_TRACKING [WITH <eqopts>]}`},
	{"ALTER TABLE", dialectSQLServer, `SWITCH [PARTITION <expr>] TO <name> [PARTITION <expr>] [WITH <opts>]`},
	{"ALTER TABLE", dialectSQLServer, `REBUILD [PARTITION = {ALL | <num>}] [WITH <opts>]`},
	{"ALTER TABLE", dialectSQLServer, `SET <opts>`},
	{"ALTER TABLE", dialectSQLServer, `{ADD PERIOD FOR SYSTEM_TIME ( <id> , <id> ) | DROP PERIOD FOR SYSTEM_TIME}`},
	{"ALTER TABLE", dialectSQLServer, `[WITH {CHECK | NOCHECK}] ADD [CONSTRAINT <id>] {CHECK [NOT FOR REPLICATION] ( <expr> ) | DEFAULT <expr> FOR <id> [WITH VALUES] | {UNIQUE | PRIMARY KEY} [CLUSTERED | NONCLUSTERED] ( {<id> [ASC | DESC]},... ) [WITH <opts>] [ON <name>]
		| FOREIGN KEY <cols> REFERENCES <name> [<cols>] [$REFACT]... [NOT FOR REPLICATION]}`},
	{"CREATE EXTERNAL", dialectSQLServer, `CREATE EXTERNAL {DATA SOURCE | FILE FORMAT} <id> WITH <eqopts>`},
	{"CREATE EXTERNAL TABLE", dialectSQLServer, `CREATE EXTERNAL TABLE <name> ( {<id> <type> [COLLATE <id> | NULL | NOT NULL]...},... ) WITH <eqopts>`},
	{"CREATE XML", dialectSQLServer, `CREATE XML SCHEMA COLLECTION <name> AS {<str> | <var>}`},
	{"DROP EXTERNAL|DROP EXTERNAL TABLE", dialectSQLServer, `DROP EXTERNAL {TABLE | DATA SOURCE | FILE FORMAT} $IFX <name>`},
	{"OPEN", dialectSQLServer, `OPEN SYMMETRIC KEY <id> DECRYPTION BY {CERTIFICATE <id> [WITH PASSWORD = <str>] | PASSWORD = <str>}`},
	{"CLOSE", dialectSQLServer, `CLOSE {SYMMETRIC KEY <id> | ALL SYMMETRIC KEYS}`},
}
