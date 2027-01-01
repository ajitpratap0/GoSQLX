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

// utilityFragments are the parts shared by several utilityForms, used there
// as $NAME. They are a list, not a map: a list is static data, while a map
// would be built on the heap of every program that imports the parser.
var utilityFragments = [...]struct{ name, form string }{
	{"IFX", `[IF EXISTS]`},
	{"INX", `[IF NOT EXISTS]`},
	{"LIKE", `[LIKE <str> | WHERE <expr>]`},
	{"TXNMODE", `{ISOLATION LEVEL {SERIALIZABLE | REPEATABLE READ | READ COMMITTED | READ UNCOMMITTED} | READ WRITE | READ ONLY | [NOT] DEFERRABLE}`},
	{"REFACT", `{MATCH {FULL | PARTIAL | SIMPLE} | ON {DELETE | UPDATE} {CASCADE | RESTRICT | SET NULL | SET DEFAULT | NO ACTION}}`},
	{"XID", `<str> [, <str> [, <num>]]`},
	{"MYDBOPT", `{[DEFAULT] {CHARACTER SET | CHARSET | COLLATE | ENCRYPTION} [=] <val> | COMMENT [=] <str> | READ ONLY [=] <val>}`},
	{"MYAUTH", `IDENTIFIED {BY {RANDOM PASSWORD | [PASSWORD] <str>} | {WITH | VIA} <val> [{BY | AS | USING} {RANDOM PASSWORD | <str> | PASSWORD ( <str> )}]} [REPLACE <str>] [RETAIN CURRENT PASSWORD]`},
	{"MYUSEROPT", `{DEFAULT ROLE <account>,... | REQUIRE {NONE | SSL | X509 | {{CIPHER | ISSUER | SUBJECT} <str> [AND]}...}
		| WITH {{MAX_QUERIES_PER_HOUR | MAX_UPDATES_PER_HOUR | MAX_CONNECTIONS_PER_HOUR | MAX_USER_CONNECTIONS | MAX_STATEMENT_TIME} <num>}...
		| PASSWORD {EXPIRE [DEFAULT | NEVER | INTERVAL <num> DAY] | HISTORY {DEFAULT | <num>} | REUSE INTERVAL {DEFAULT | <num> DAY} | REQUIRE CURRENT [DEFAULT | OPTIONAL]}
		| FAILED_LOGIN_ATTEMPTS <num> | PASSWORD_LOCK_TIME {<num> | UNBOUNDED} | ACCOUNT {LOCK | UNLOCK} | {COMMENT | ATTRIBUTE} <str>}`},
	{"MYTSOPT", `{FILE_BLOCK_SIZE | ENCRYPTION | ENGINE | INITIAL_SIZE | EXTENT_SIZE | AUTOEXTEND_SIZE | MAX_SIZE | COMMENT} [=] <val>`},
	{"MYKEYS", `( {{<id> [( <num> )] | ( <expr> )} [ASC | DESC]},... )`},
	{"MYIDXOPT", `{KEY_BLOCK_SIZE [=] <val> | USING {BTREE | HASH | RTREE} | WITH PARSER <id> | COMMENT [=] <str> | VISIBLE | INVISIBLE | [NOT] IGNORED}`},
	{"MYPART", `PARTITION <id> [VALUES {LESS THAN {MAXVALUE | ( {MAXVALUE | <expr>},... )} | IN ( <expr>,... )}]
		[{[STORAGE] ENGINE | COMMENT | {DATA | INDEX} DIRECTORY | MAX_ROWS | MIN_ROWS | TABLESPACE} [=] <val>]...`},
	{"ONC", `[ON CLUSTER <val>]`},
	{"CHSET", `[SETTINGS {<id> = <expr>},...]`},
	{"CHTAIL", `[INTO OUTFILE <str>] [FORMAT <id>] [SETTINGS {<id> = <expr>},...]`},
	{"CHWHO", `{NONE | ALL [EXCEPT <id>,...] | <id>,...}`},
	{"CHHOST", `{ANY | NONE | LOCAL | {NAME | REGEXP | IP | LIKE} <str>}`},
	{"CHSETS", `{PROFILE <val> | INHERIT <val> | <id> [= <expr>] [{MIN | MAX} [=] <expr>]... [READONLY | WRITABLE | CONST | CHANGEABLE_IN_READONLY]}`},
	{"CHUSER", `{NOT IDENTIFIED | IDENTIFIED [WITH <id>] [BY <str> | SERVER <str> | REALM <str>] | HOST $CHHOST,... | VALID UNTIL <str> | IN <id> | DEFAULT ROLE $CHWHO | DEFAULT DATABASE {NONE | <id>}
		| GRANTEES {ANY | NONE | <id>,...} [EXCEPT <id>,...] | SETTINGS $CHSETS,...}`},
	{"CHTTL", `<expr> [DELETE | TO DISK <str> | TO VOLUME <str> | RECOMPRESS <expr>] [WHERE <expr>]`},
	{"PGARGS", `{( ) | ( {[IN | OUT | INOUT | VARIADIC] {<type> | <id> <type>}},... )}`},
	{"PGDEFER", `[[NOT] DEFERRABLE | INITIALLY {DEFERRED | IMMEDIATE}]...`},
	{"PGSEQ", `{AS <type> | INCREMENT [BY] <num> | MINVALUE <num> | MAXVALUE <num> | NO {MINVALUE | MAXVALUE | CYCLE} | START [WITH] <num> | RESTART [[WITH] <num>] | CACHE <num> | CYCLE | OWNED BY <name>}`},
	{"PGROLE", `{SUPERUSER | NOSUPERUSER | CREATEDB | NOCREATEDB | CREATEROLE | NOCREATEROLE | CREATEUSER | NOCREATEUSER | INHERIT | NOINHERIT | LOGIN | NOLOGIN | REPLICATION | NOREPLICATION | BYPASSRLS | NOBYPASSRLS
		| CONNECTION LIMIT {UNLIMITED | <num>} | [ENCRYPTED | UNENCRYPTED] PASSWORD {<str> | NULL | DISABLE} | VALID UNTIL <str> | {IN ROLE | IN GROUP | ROLE | ADMIN | USER} <id>,... | SYSID <num> | SESSION TIMEOUT <num> | SYSLOG ACCESS {RESTRICTED | UNRESTRICTED}}`},
	{"RSAUTH", `{IAM_ROLE {DEFAULT | <str>} | [WITH] CREDENTIALS [AS] <str> | {ACCESS_KEY_ID | SECRET_ACCESS_KEY | SESSION_TOKEN} <str>}`},
	{"ORSEQ", `{START WITH <num> | INCREMENT BY <num> | MAXVALUE <num> | NOMAXVALUE | MINVALUE <num> | NOMINVALUE | CYCLE | NOCYCLE | CACHE <num> | NOCACHE | ORDER | NOORDER | KEEP | NOKEEP | SESSION | GLOBAL | RESTART | SCALE [EXTEND | NOEXTEND] | NOSCALE}`},
	{"ORUSER", `{IDENTIFIED {BY <val> [REPLACE <val>] | EXTERNALLY [AS <str>] | GLOBALLY [AS <str>]} | NO AUTHENTICATION | DEFAULT TABLESPACE <id> | [LOCAL] TEMPORARY TABLESPACE <id> | QUOTA {UNLIMITED | <val>} ON <id> | PROFILE {DEFAULT | <id>}
		| PASSWORD EXPIRE | ACCOUNT {LOCK | UNLOCK} | DEFAULT ROLE {NONE | ALL [EXCEPT <id>,...] | <id>,...} | ENABLE EDITIONS | CONTAINER = {CURRENT | ALL} | {GRANT | REVOKE} CONNECT THROUGH <id>}`},
	{"ORAUTOEXT", `AUTOEXTEND {OFF | ON [NEXT <val>] [MAXSIZE {UNLIMITED | <val>}]}`},
	{"ORFILE", `{<str> [SIZE <val>] [REUSE] [$ORAUTOEXT] | SIZE <val> [$ORAUTOEXT]}`},
	{"ORTSOPT", `{EXTENT MANAGEMENT {LOCAL [AUTOALLOCATE | UNIFORM [SIZE <val>]] | DICTIONARY} | SEGMENT SPACE MANAGEMENT {AUTO | MANUAL} | BLOCKSIZE <val> | LOGGING | NOLOGGING | [NO] FORCE LOGGING | ONLINE | OFFLINE
		| FLASHBACK {ON | OFF} | RETENTION {GUARANTEE | NOGUARANTEE} | TABLESPACE GROUP <val> | MINIMUM EXTENT <val> | ENCRYPTION [USING <str>] {ENCRYPT | DECRYPT} | DEFAULT $ORCOMPRESS}`},
	{"ORCOMPRESS", `{NOCOMPRESS | COMPRESS | {ROW STORE | COLUMN STORE} COMPRESS} [BASIC | ADVANCED | FOR {OLTP | ALL OPERATIONS | {QUERY | ARCHIVE} [LOW | HIGH]}]`},
	{"ORSTORE", `{TABLESPACE <id> | {PCTFREE | PCTUSED | INITRANS | MAXTRANS} <num> | LOGGING | NOLOGGING | $ORCOMPRESS | STORAGE ( {<id> {<val> | <num>}}... )}`},
	{"MSBULK", `{{CODEPAGE | DATAFILETYPE | DATA_SOURCE | ERRORFILE | ERRORFILE_DATA_SOURCE | FORMATFILE | FORMATFILE_DATA_SOURCE | FORMAT | FIELDQUOTE | FIELDTERMINATOR | ROWTERMINATOR} = <val>
		| {BATCHSIZE | FIRSTROW | LASTROW | KILOBYTES_PER_BATCH | MAXERRORS | ROWS_PER_BATCH} = <val> | CHECK_CONSTRAINTS | FIRE_TRIGGERS | KEEPIDENTITY | KEEPNULLS | TABLOCK | ORDER ( {<id> [ASC | DESC]},... )}`},
	{"MSPRIV", `{ALL [PRIVILEGES] | {SELECT | INSERT | UPDATE | DELETE | REFERENCES | EXECUTE | EXEC | UNMASK} [<cols>] | CONTROL [SERVER] | IMPERSONATE [ANY LOGIN] | TAKE OWNERSHIP | RECEIVE | SEND | CONNECT [REPLICATION | SQL | ANY DATABASE] | SHOWPLAN | AUTHENTICATE [SERVER]
		| VIEW {[ANY] DEFINITION | CHANGE TRACKING | DATABASE STATE | SERVER STATE | ANY DATABASE | ANY DEFINITION} | ALTER [TRACE | ANY <id>... | SETTINGS | SERVER STATE | RESOURCES]
		| CREATE {TABLE | VIEW | PROCEDURE | FUNCTION | SCHEMA | SEQUENCE | SYNONYM | TYPE | ROLE | DEFAULT | RULE | ASSEMBLY | [ANY] DATABASE} | BACKUP {DATABASE | LOG} | ADMINISTER [DATABASE] BULK OPERATIONS | KILL DATABASE CONNECTION | SHUTDOWN}`},
	{"MSOBJ", `[{OBJECT | SCHEMA | DATABASE | TYPE | USER | ROLE | LOGIN | ASSEMBLY | CERTIFICATE | ENDPOINT | SERVICE | CONTRACT | SYMMETRIC KEY | ASYMMETRIC KEY | XML SCHEMA COLLECTION | FULLTEXT CATALOG | APPLICATION ROLE} '::'] <name> [<cols>]`},
	{"MSFILE", `( {{NAME | NEWNAME | FILENAME | SIZE | FILEGROWTH} = <val> [%] | MAXSIZE = {UNLIMITED | <val>} | OFFLINE},... )`},
	{"MSSEQ", `{START WITH <num> | INCREMENT BY <num> | MINVALUE <num> | MAXVALUE <num> | NO {MINVALUE | MAXVALUE | CYCLE | CACHE} | CYCLE | CACHE [<num>]}`},
	{"MSCOL", `{NULL | NOT NULL | IDENTITY [( <num> , <num> )] | ROWGUIDCOL | COLLATE <id> | DEFAULT <expr> | {PRIMARY KEY | UNIQUE} [CLUSTERED | NONCLUSTERED] | CHECK ( <expr> ) | INDEX <id> [CLUSTERED | NONCLUSTERED]}`},
	{"DUCKOPTS", `( [{<name> [=] [{<expr> | ( {<expr> [ASC | DESC] [NULLS {FIRST | LAST}]},... )}]},...] )`},
	{"DUCKARG", `[<id> {':=' | '=>' | =}] <expr>`},
	{"DUCKMACRO", `( [{<id> [<type>] [{':=' | '=>'} <expr>]},...] ) AS {TABLE <query> | <expr>}`},
	{"DUCKSEQ", `{INCREMENT [BY] <num> | MINVALUE <num> | MAXVALUE <num> | NO {MINVALUE | MAXVALUE | CYCLE} | START [WITH] <num> | CYCLE | OWNED BY <name>}`},
	{"SFOPT", `<name> = {<val> | <eqopts> | ( [{<val> | <num>},...] )}`},
	{"SFTAG", `[WITH] TAG ( {<name> = <str>},... )`},
	{"SFAT", `{AT | BEFORE} ( {TIMESTAMP | OFFSET | STATEMENT | STREAM} '=>' <expr> )`},
	{"SFSET", `{TAG {<name> = <str>},... | {$SFOPT [,]}...}`},
	{"SFUNSET", `{TAG <name>,... | <id>,...}`},
	{"SFPOLICY", `{ADD ROW ACCESS POLICY <name> ON <cols> | DROP ROW ACCESS POLICY <name> [, ADD ROW ACCESS POLICY <name> ON <cols>] | DROP ALL ROW ACCESS POLICIES}`},
}

// utilityForms lists the statement forms the parser knows, one table per
// group of dialects. The kind of a form is UtilityStatement.Kind, "SET",
// "USE", "SHOW", or "ALTER TABLE" for one action of that statement; a form
// may name several, separated by '|'. utility_check.go describes the
// notation.
var utilityForms = [...][]utilityForm{
	mysqlUtilityForms, clickhouseUtilityForms, postgresUtilityForms, sqliteUtilityForms,
	oracleUtilityForms, sqlserverUtilityForms, snowflakeUtilityForms, bigqueryUtilityForms,
	duckdbUtilityForms, sqlServerAdministrativeForms, redshiftAdministrativeForms, postgresAdministrativeForms, snowflakeAdministrativeForms, oracleAdministrativeForms, mysqlAdministrativeForms,
}
