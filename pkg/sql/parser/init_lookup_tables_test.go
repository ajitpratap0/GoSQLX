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
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// The functions below return frozen copies of the package-level word maps
// that the utility, ALTER, DESCRIBE and DDL grammars used to look words up
// in. They were replaced by switches and arrays, which add no heap that every
// garbage collection cycle must mark (see TestInitHeapBudget); the copies are
// built on demand for the same reason, as this package's test globals count
// towards that budget. They are the oracle the new lookups must match on
// every word: a deliberate change to a word set must update both.

// oldImplicitEndLeaders is the former implicitEndLeaders map of utility_implicit_end.go.
func oldImplicitEndLeaders() map[string]bool {
	return map[string]bool{
		"SET": true, "USE": true,
		"PRINT": true, "EXEC": true, "EXECUTE": true, "THROW": true, "RAISERROR": true,
		"WAITFOR": true, "DBCC": true, "DECLARE": true, "RETURN": true,
		"OPEN": true, "FETCH": true, "CLOSE": true, "DEALLOCATE": true,
		"BREAK": true, "CONTINUE": true, "GOTO": true,
		"RESTORE": true, "RECONFIGURE": true, "SHUTDOWN": true, "ENABLE": true, "DISABLE": true,
	}
}

// oldTsqlCursorFlowWords is the former tsqlCursorFlowWords map of utility_implicit_end.go.
func oldTsqlCursorFlowWords() map[string]bool {
	return map[string]bool{
		"OPEN": true, "FETCH": true, "CLOSE": true, "DEALLOCATE": true,
		"BREAK": true, "CONTINUE": true, "GOTO": true,
		"RESTORE": true, "RECONFIGURE": true, "SHUTDOWN": true, "ENABLE": true, "DISABLE": true,
	}
}

// oldTsqlRoutineObjects is the former tsqlRoutineObjects map of utility_implicit_end.go.
func oldTsqlRoutineObjects() map[string]bool {
	return map[string]bool{
		"PROCEDURE": true, "PROC": true, "FUNCTION": true, "TRIGGER": true, "VIEW": true,
	}
}

// oldTsqlDDLObjects is the former tsqlDDLObjects map of utility_implicit_end.go.
func oldTsqlDDLObjects() map[string]bool {
	return map[string]bool{
		"TABLE": true, "VIEW": true, "INDEX": true, "PROCEDURE": true, "PROC": true,
		"FUNCTION": true, "TRIGGER": true, "SCHEMA": true, "DATABASE": true,
		"USER": true, "ROLE": true, "LOGIN": true, "TYPE": true, "SEQUENCE": true,
		"SYNONYM": true, "STATISTICS": true, "UNIQUE": true, "CLUSTERED": true,
		"NONCLUSTERED": true, "COLUMNSTORE": true, "OR": true, "PARTITION": true,
		"ASSEMBLY": true, "CERTIFICATE": true, "CREDENTIAL": true, "FULLTEXT": true,
		"XML": true, "SPATIAL": true, "DEFAULT": true, "RULE": true, "QUEUE": true,
		"SERVICE": true, "EXTERNAL": true, "SECURITY": true, "MASTER": true,
		"SYMMETRIC": true, "ASYMMETRIC": true, "APPLICATION": true, "EVENT": true,
		"AGGREGATE": true,
	}
}

// oldRestoreTargets is the former restoreTargets map of utility_implicit_end.go.
func oldRestoreTargets() map[string]bool {
	return map[string]bool{
		"DATABASE": true, "LOG": true, "FILELISTONLY": true, "HEADERONLY": true,
		"LABELONLY": true, "REWINDONLY": true, "VERIFYONLY": true, "MASTER": true,
		"SERVICE": true, "SYMMETRIC": true, "CERTIFICATE": true, "FILE": true,
		"FILEGROUP": true, "PAGE": true, "SNAPSHOT": true,
	}
}

// oldTsqlCursorOperandOperators is the former tsqlCursorOperandOperators map of utility_implicit_end.go.
func oldTsqlCursorOperandOperators() map[string]bool {
	return map[string]bool{
		",": true, "+": true, "-": true, "*": true, "/": true, "%": true,
		"<": true, ">": true, "<=": true, ">=": true, "<>": true, "!=": true,
		"&": true, "|": true, "^": true, "~": true, "||": true,
	}
}

// oldLineEndLeaders is the former lineEndLeaders map of utility_implicit_end.go.
func oldLineEndLeaders() map[string]bool {
	return map[string]bool{
		"SET": true, "USE": true, "CALL": true, "COPY": true, "VACUUM": true,
		"ANALYZE": true, "LOCK": true, "UNLOCK": true, "DO": true, "KILL": true,
		"FLUSH": true, "OPTIMIZE": true, "CHECK": true, "REPAIR": true,
		"CHECKSUM": true, "LISTEN": true, "NOTIFY": true, "UNLISTEN": true,
		"DEALLOCATE": true, "RENAME": true, "REINDEX": true, "CLUSTER": true,
		"CHECKPOINT": true, "DISCARD": true, "RESET": true, "XA": true,
		"BACKUP": true, "PURGE": true, "UNDROP": true, "EXCHANGE": true,
		"SYSTEM": true, "ATTACH": true, "DETACH": true, "HANDLER": true,
		"INSTALL": true, "UNINSTALL": true, "COMMENT": true, "SHOW": true,
		"TABLE": true, "EXISTS": true, "EXECUTE": true, "PUT": true, "GET": true,
		"LIST": true, "REMOVE": true, "LS": true, "FLASHBACK": true,
		"FETCH": true, "MOVE": true, "CLOSE": true, "REASSIGN": true, "SECURITY": true,
		"IMPORT": true, "START": true, "STOP": true, "CHANGE": true, "SHUTDOWN": true,
		"BINLOG": true, "CACHE": true, "RESTORE": true, "UNLOAD": true, "UNSET": true,
	}
}

// oldLineClosedObjects is the former lineClosedObjects map of utility_implicit_end.go.
func oldLineClosedObjects() map[string]bool {
	return map[string]bool{
		"DATABASE": true, "EXTENSION": true, "TYPE": true, "DOMAIN": true,
		"ROLE": true, "USER": true, "SEQUENCE": true, "SYNONYM": true,
		"TABLESPACE": true, "COLLATION": true, "CONVERSION": true, "SERVER": true,
		"PUBLICATION": true, "SUBSCRIPTION": true, "STAGE": true, "WAREHOUSE": true,
		"TAG": true, "LOGIN": true, "DIRECTORY": true, "PROFILE": true,
		"QUOTA": true, "SETTINGS": true, "NETWORK": true, "INTEGRATION": true,
		"SHARE": true, "SECRET": true, "RESOURCE": true, "CATALOG": true,
		"CONTEXT": true, "LIBRARY": true, "CERTIFICATE": true, "CREDENTIAL": true,
		"FILE": true, "POLICY": true, "ROW": true, "STATISTICS": true,
		"ACCESS": true, "TEXT": true, "FOREIGN": true, "NAMED": true,
		"MASKING": true, "INDEX": true, "SESSION": true, "SYSTEM": true,
		"ACCOUNT": true, "PLUGGABLE": true, "STREAM": true, "SCHEMA": true,
		"STORAGE": true, "NOTIFICATION": true, "API": true,
	}
}

// oldLineStatementWords is the former lineStatementWords map of utility_implicit_end.go.
func oldLineStatementWords() map[string]alterDialects {
	return map[string]alterDialects{
		"SELECT": dialectAll, "INSERT": dialectAll, "UPDATE": dialectAll,
		"DELETE": dialectAll, "MERGE": dialectAll, "WITH": dialectAll,
		"CREATE": dialectAll, "ALTER": dialectAll, "DROP": dialectAll,
		"TRUNCATE": dialectAll, "VALUES": dialectAll, "EXPLAIN": dialectAll,
		"SET": dialectAll, "GRANT": dialectAll, "REVOKE": dialectAll,
		"CALL": dialectAll, "SHOW": dialectAll, "DESCRIBE": dialectAll,
		"COMMENT": dialectAll, "PREPARE": dialectAll, "EXECUTE": dialectAll,
		"DEALLOCATE": dialectAll, "DECLARE": dialectAll, "ANALYZE": dialectAll,
		"USE":     dialectMySQLFamily | dialectSnowflake | dialectClickHouse | dialectBigQuery,
		"TABLE":   txnPostgres | dialectMySQLFamily,
		"COPY":    txnPostgres | dialectSnowflake,
		"VACUUM":  txnPostgres | dialectSQLite,
		"LOCK":    txnPostgres | dialectMySQLFamily | dialectOracle,
		"UNLOCK":  dialectMySQLFamily,
		"DO":      txnPostgres | dialectMySQLFamily,
		"REFRESH": txnPostgres,
		"REINDEX": txnPostgres | dialectSQLite, "CLUSTER": txnPostgres,
		"CHECKPOINT": txnPostgres, "DISCARD": txnPostgres, "RESET": txnPostgres,
		"LISTEN": txnPostgres, "NOTIFY": txnPostgres, "UNLISTEN": txnPostgres,
		"REPLACE":  dialectMySQLFamily | dialectSQLite,
		"PRAGMA":   dialectSQLite,
		"ATTACH":   dialectSQLite | dialectClickHouse,
		"DETACH":   dialectSQLite | dialectClickHouse,
		"OPTIMIZE": dialectMySQLFamily | dialectClickHouse,
		"KILL":     dialectMySQLFamily | dialectClickHouse,
		"FLUSH":    dialectMySQLFamily, "RENAME": dialectMySQLFamily | dialectClickHouse,
		"SYSTEM": dialectClickHouse, "UNDROP": dialectSnowflake | dialectClickHouse,
		"PUT": dialectSnowflake, "GET": dialectSnowflake, "LIST": dialectSnowflake,
		"REMOVE": dialectSnowflake,
	}
}

// oldLineDDLObjects is the former lineDDLObjects map of utility_implicit_end.go.
func oldLineDDLObjects() map[string]bool {
	return map[string]bool{
		"TABLE": true, "VIEW": true, "INDEX": true, "SCHEMA": true, "DATABASE": true,
		"USER": true, "ROLE": true, "SEQUENCE": true, "TYPE": true, "FUNCTION": true,
		"PROCEDURE": true, "TRIGGER": true, "EXTENSION": true, "MATERIALIZED": true,
		"UNIQUE": true, "OR": true, "TEMP": true, "TEMPORARY": true, "DOMAIN": true,
		"POLICY": true, "TABLESPACE": true, "WAREHOUSE": true, "STAGE": true,
		"STREAM": true, "TASK": true, "PIPE": true, "EVENT": true, "SERVER": true,
		"PUBLICATION": true, "SUBSCRIPTION": true, "UNLOGGED": true, "FOREIGN": true,
		"EXTERNAL": true, "SYNONYM": true, "PACKAGE": true, "DICTIONARY": true,
		"COLLATION": true, "AGGREGATE": true, "OPERATOR": true, "LOGIN": true,
	}
}

// oldLineDDLEndWords is the former lineDDLEndWords map of utility_implicit_end.go.
func oldLineDDLEndWords() map[string]bool {
	return map[string]bool{
		"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true,
		"MERGE": true, "WITH": true, "TRUNCATE": true, "GRANT": true,
		"REVOKE": true, "COMMENT": true, "CALL": true, "COPY": true,
		"EXPLAIN": true, "SHOW": true, "USE": true, "VACUUM": true,
		"ANALYZE": true,
	}
}

// oldUtilitySecondWords is the former utilitySecondWords map of utility_stmt.go.
func oldUtilitySecondWords() map[string]map[string]bool {
	return map[string]map[string]bool{
		"REASSIGN": {"OWNED": true}, "SECURITY": {"LABEL": true},
		"IMPORT": {"FOREIGN": true}, "CACHE": {"INDEX": true},
		"CHANGE":  {"MASTER": true, "REPLICATION": true},
		"ENABLE":  {"TRIGGER": true},
		"DISABLE": {"TRIGGER": true},
		"EXPORT":  {"DATA": true},
	}
}

// oldUtilityDialects is the former utilityDialects map of utility_stmt.go.
func oldUtilityDialects() map[string]alterDialects {
	return map[string]alterDialects{
		"GRANT":  dialectAll &^ dialectSQLite,
		"REVOKE": dialectAll &^ dialectSQLite,
		"VACUUM": txnPostgres | dialectSQLite,
		"LOCK":   txnPostgres | dialectMySQLFamily | dialectOracle,
		"UNLOCK": dialectMySQLFamily,
		"KILL":   dialectMySQLFamily | dialectClickHouse | dialectSQLServer,
		"FLUSH":  dialectMySQLFamily, "REPAIR": dialectMySQLFamily,
		"CHECKSUM": dialectMySQLFamily, "HANDLER": dialectMySQLFamily,
		"XA": dialectMySQLFamily, "INSTALL": dialectMySQLFamily,
		"UNINSTALL": dialectMySQLFamily,
		"OPTIMIZE":  dialectMySQLFamily | dialectClickHouse,
		"CHECK":     dialectMySQLFamily | dialectClickHouse,
		"LISTEN":    dialectPostgres, "NOTIFY": dialectPostgres,
		"UNLISTEN": dialectPostgres, "DISCARD": dialectPostgres,
		"CLUSTER": dialectPostgres,
		"PREPARE": txnPostgres | dialectMySQLFamily,
		"EXECUTE": txnPostgres | dialectMySQLFamily | dialectSnowflake | dialectOracle |
			dialectBigQuery | dialectSQLServer,
		"DEALLOCATE": txnPostgres | dialectMySQLFamily | dialectSQLServer,
		"DO":         dialectPostgres | dialectMySQLFamily,
		"DECLARE": txnPostgres | dialectSQLServer | dialectOracle | dialectSnowflake |
			dialectBigQuery | dialectMariaDB,
		"LOAD": dialectMySQLFamily | dialectPostgres | // PostgreSQL: LOAD 'library'
			dialectBigQuery, // BigQuery: LOAD DATA {INTO | OVERWRITE} t FROM FILES (...)
		"RENAME":     dialectMySQLFamily | dialectClickHouse | dialectOracle,
		"REINDEX":    dialectPostgres | dialectSQLite,
		"CHECKPOINT": dialectPostgres | dialectSQLServer,
		"RESET":      txnPostgres | dialectMySQLFamily,
		"BACKUP":     dialectSQLServer | dialectClickHouse | dialectMariaDB,
		"FLASHBACK":  dialectOracle,
		"PURGE":      dialectOracle | dialectMySQLFamily,
		"UNDROP":     dialectSnowflake | dialectClickHouse,
		"EXCHANGE":   dialectClickHouse, "SYSTEM": dialectClickHouse,
		"ATTACH": dialectSQLite | dialectClickHouse, "DETACH": dialectSQLite | dialectClickHouse,
		"COPY":    txnPostgres | dialectSnowflake,
		"TABLE":   txnPostgres | dialectMySQLFamily,
		"COMMENT": txnPostgres | dialectOracle | dialectSnowflake,
		"CALL": txnPostgres | dialectMySQLFamily | dialectOracle | dialectSnowflake |
			dialectBigQuery,
		"USE":     dialectMySQLFamily | dialectSnowflake | dialectClickHouse | dialectSQLServer,
		"ANALYZE": txnPostgres | dialectMySQLFamily | dialectOracle | dialectSQLite,
		"SET":     dialectAll &^ dialectSQLite,

		// Cursor, replication, backup and administration statements.
		"MOVE": txnPostgres, "REASSIGN": txnPostgres, "SECURITY": dialectPostgres,
		"IMPORT": dialectPostgres, "CACHE": dialectMySQLFamily,
		"CHANGE": dialectMySQLFamily, "STOP": dialectMySQLFamily,
		"BINLOG":   dialectMySQLFamily,
		"SHUTDOWN": dialectMySQLFamily | dialectSQLServer,
		"ENABLE":   dialectSQLServer, "DISABLE": dialectSQLServer, "RECONFIGURE": dialectSQLServer,
		"RESTORE": dialectSQLServer | dialectClickHouse,
		"AUDIT":   dialectOracle, "NOAUDIT": dialectOracle,
		"UNLOAD": dialectRedshift, "EXPORT": dialectBigQuery, "ASSERT": dialectBigQuery,
		"UNSET": dialectSnowflake,
	}
}

// oldBigQueryScriptWords is the former bigQueryScriptWords map of utility_stmt.go.
func oldBigQueryScriptWords() map[string]bool {
	return map[string]bool{
		"SELECT": true, "WITH": true, "INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true,
		"CREATE": true, "DROP": true, "ALTER": true, "TRUNCATE": true, "GRANT": true, "REVOKE": true,
		"EXPORT": true, "LOAD": true, "ASSERT": true, "DECLARE": true, "SET": true, "BEGIN": true,
		"COMMIT": true, "ROLLBACK": true, "CALL": true, "EXECUTE": true, "IF": true, "ELSEIF": true,
		"ELSE": true, "END": true, "CASE": true, "WHEN": true, "LOOP": true, "WHILE": true,
		"REPEAT": true, "UNTIL": true, "FOR": true, "BREAK": true, "LEAVE": true, "CONTINUE": true,
		"ITERATE": true, "RETURN": true, "RAISE": true, "EXCEPTION": true,
	}
}

// oldMariaDBBlockStatementWords is the former mariaDBBlockStatementWords map of utility_stmt.go.
func oldMariaDBBlockStatementWords() map[string]bool {
	return map[string]bool{
		"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "REPLACE": true,
		"MERGE": true, "WITH": true, "VALUES": true, "TABLE": true, "CALL": true, "DO": true,
		"SET": true, "NULL": true, "IF": true, "CASE": true, "LOOP": true, "WHILE": true,
		"REPEAT": true, "FOR": true, "BEGIN": true, "DECLARE": true, "RETURN": true,
		"LEAVE": true, "ITERATE": true, "EXIT": true, "CONTINUE": true, "GOTO": true,
		"OPEN": true, "FETCH": true, "CLOSE": true, "SIGNAL": true, "RESIGNAL": true,
		"RAISE": true, "EXECUTE": true, "PREPARE": true, "DEALLOCATE": true,
		"COMMIT": true, "ROLLBACK": true, "SAVEPOINT": true, "RELEASE": true, "START": true,
		"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "RENAME": true,
		"GRANT": true, "REVOKE": true, "LOCK": true, "UNLOCK": true, "SHOW": true,
		"ANALYZE": true, "OPTIMIZE": true, "LOAD": true, "FLUSH": true, "KILL": true,
	}
}

// oldMariaDBBodyWords is the former mariaDBBodyWords map of utility_stmt.go.
func oldMariaDBBodyWords() map[string]bool {
	return map[string]bool{
		"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "REPLACE": true,
		"WITH": true, "VALUES": true, "CALL": true, "DO": true, "SET": true,
		"IF": true, "CASE": true, "LOOP": true, "WHILE": true, "REPEAT": true, "FOR": true,
		"BEGIN": true, "DECLARE": true, "OPEN": true, "FETCH": true, "CLOSE": true,
		"SIGNAL": true, "RESIGNAL": true, "GET": true, "EXECUTE": true, "PREPARE": true,
		"DEALLOCATE": true, "COMMIT": true, "ROLLBACK": true, "SAVEPOINT": true,
		"RELEASE": true, "START": true, "STOP": true, "XA": true, "CREATE": true,
		"ALTER": true, "DROP": true, "TRUNCATE": true, "RENAME": true, "GRANT": true,
		"REVOKE": true, "LOCK": true, "UNLOCK": true, "SHOW": true, "EXPLAIN": true,
		"DESC": true, "DESCRIBE": true, "ANALYZE": true, "OPTIMIZE": true, "REPAIR": true,
		"CHECKSUM": true, "LOAD": true, "FLUSH": true, "KILL": true, "RESET": true,
		"PURGE": true, "CHANGE": true, "INSTALL": true, "UNINSTALL": true, "BINLOG": true,
		"CACHE": true, "SHUTDOWN": true, "BACKUP": true,
	}
}

// oldMariaDBOracleBodyWords is the former mariaDBOracleBodyWords map of utility_stmt.go.
func oldMariaDBOracleBodyWords() map[string]bool {
	return map[string]bool{
		"NULL": true, "EXIT": true, "CONTINUE": true, "RAISE": true,
	}
}

// oldStandaloneUtility is the former standaloneUtility map of utility_stmt.go.
func oldStandaloneUtility() map[string]bool {
	return map[string]bool{
		"VACUUM": true, "ANALYZE": true, "REINDEX": true, "CLUSTER": true,
		"CHECKPOINT": true, "THROW": true, "RETURN": true, "REVERT": true,
		"BREAK": true, "CONTINUE": true, "SHUTDOWN": true, "RECONFIGURE": true,
	}
}

// oldLineBodyObjects is the former lineBodyObjects map of utility_body.go.
func oldLineBodyObjects() map[string]bool {
	return map[string]bool{
		"FUNCTION": true, "PROCEDURE": true, "TRIGGER": true, "EVENT": true,
		"RULE": true, "TASK": true, "VIEW": true, "PIPE": true, "ALERT": true,
	}
}

// oldCompoundStatementWords is the former compoundStatementWords map of utility_body.go.
func oldCompoundStatementWords() map[string]bool {
	return map[string]bool{
		"IF": true, "CASE": true, "LOOP": true, "WHILE": true, "REPEAT": true,
		"LEAVE": true, "ITERATE": true, "SIGNAL": true, "RESIGNAL": true,
		"OPEN": true, "CLOSE": true, "FETCH": true, "DECLARE": true, "FOR": true,
		"GET": true,
	}
}

// oldTsqlReservedWords is the former tsqlReservedWords map of alter_table.go.
func oldTsqlReservedWords() map[string]bool {
	return map[string]bool{
		"ADD": true, "ALL": true, "ALTER": true, "AND": true, "ANY": true, "AS": true,
		"ASC": true, "AUTHORIZATION": true, "BACKUP": true, "BEGIN": true,
		"BETWEEN": true, "BREAK": true, "BROWSE": true, "BULK": true, "BY": true,
		"CASCADE": true, "CASE": true, "CHECK": true, "CHECKPOINT": true,
		"CLOSE": true, "CLUSTERED": true, "COALESCE": true, "COLLATE": true,
		"COLUMN": true, "COMMIT": true, "COMPUTE": true, "CONSTRAINT": true,
		"CONTAINS": true, "CONTAINSTABLE": true, "CONTINUE": true, "CONVERT": true,
		"CREATE": true, "CROSS": true, "CURRENT": true, "CURRENT_DATE": true,
		"CURRENT_TIME": true, "CURRENT_TIMESTAMP": true, "CURRENT_USER": true,
		"CURSOR": true, "DATABASE": true, "DBCC": true, "DEALLOCATE": true,
		"DECLARE": true, "DEFAULT": true, "DELETE": true, "DENY": true, "DESC": true,
		"DISTINCT": true, "DISTRIBUTED": true, "DOUBLE": true, "DROP": true,
		"ELSE": true, "END": true, "ERRLVL": true, "ESCAPE": true, "EXCEPT": true,
		"EXEC": true, "EXECUTE": true, "EXISTS": true, "EXIT": true,
		"EXTERNAL": true, "FETCH": true, "FILE": true, "FILLFACTOR": true,
		"FOR": true, "FOREIGN": true, "FREETEXT": true, "FREETEXTTABLE": true,
		"FROM": true, "FULL": true, "FUNCTION": true, "GOTO": true, "GRANT": true,
		"GROUP": true, "HAVING": true, "HOLDLOCK": true, "IDENTITY": true,
		"IDENTITY_INSERT": true, "IDENTITYCOL": true, "IF": true, "IN": true,
		"INDEX": true, "INNER": true, "INSERT": true, "INTERSECT": true, "INTO": true,
		"IS": true, "JOIN": true, "KEY": true, "KILL": true, "LEFT": true,
		"LIKE": true, "LINENO": true, "MERGE": true, "NATIONAL": true,
		"NOCHECK": true, "NONCLUSTERED": true, "NOT": true, "NULL": true,
		"NULLIF": true, "OF": true, "OFF": true, "OFFSETS": true, "ON": true,
		"OPEN": true, "OPENDATASOURCE": true, "OPENQUERY": true, "OPENROWSET": true,
		"OPENXML": true, "OPTION": true, "OR": true, "ORDER": true, "OUTER": true,
		"OVER": true, "PERCENT": true, "PIVOT": true, "PLAN": true, "PRIMARY": true,
		"PRINT": true, "PROC": true, "PROCEDURE": true, "PUBLIC": true,
		"RAISERROR": true, "READ": true, "READTEXT": true, "RECONFIGURE": true,
		"REFERENCES": true, "REPLICATION": true, "RESTORE": true, "RESTRICT": true,
		"RETURN": true, "REVERT": true, "REVOKE": true, "RIGHT": true,
		"ROLLBACK": true, "ROWCOUNT": true, "ROWGUIDCOL": true, "RULE": true,
		"SAVE": true, "SCHEMA": true, "SELECT": true,
		"SEMANTICKEYPHRASETABLE": true, "SEMANTICSIMILARITYDETAILSTABLE": true,
		"SEMANTICSIMILARITYTABLE": true, "SESSION_USER": true, "SET": true,
		"SETUSER": true, "SHUTDOWN": true, "SOME": true, "STATISTICS": true,
		"SYSTEM_USER": true, "TABLE": true, "TABLESAMPLE": true, "TEXTSIZE": true,
		"THEN": true, "TO": true, "TOP": true, "TRAN": true, "TRANSACTION": true,
		"TRIGGER": true, "TRUNCATE": true, "TRY_CONVERT": true, "TSEQUAL": true,
		"UNION": true, "UNIQUE": true, "UNPIVOT": true, "UPDATE": true,
		"UPDATETEXT": true, "USE": true, "USER": true, "VALUES": true,
		"VARYING": true, "VIEW": true, "WAITFOR": true, "WHEN": true, "WHERE": true,
		"WHILE": true, "WITH": true, "WRITETEXT": true,
	}
}

// oldAlterKeywordWords is the former alterKeywordWords map of alter_dialect.go.
func oldAlterKeywordWords() map[string]bool {
	return map[string]bool{
		"ENABLE": true, "DISABLE": true, "VALIDATE": true, "NOVALIDATE": true,
		"NOCHECK": true, "CHECK": true, "CONSTRAINT": true, "ROW": true, "LEVEL": true,
		"SECURITY": true, "FORCE": true, "NO": true, "TO": true, "WITH": true, "BY": true,
		"DROP": true, "ADD": true, "PARTITION": true, "PARTITIONING": true, "TABLESPACE": true,
		"TRIGGER": true, "KEYS": true, "CHARACTER": true, "SET": true, "DEFAULT": true,
		"TTL": true, "SETTING": true, "SETTINGS": true, "INDEX": true, "KEY": true,
		"COLUMN": true, "PROJECTION": true, "SYSTEM": true, "VERSIONING": true, "TAG": true,
		"ACCESS": true, "POLICY": true, "SEARCH": true, "OPTIMIZATION": true,
		"SUPPLEMENTAL": true, "LOG": true, "WITHOUT": true, "VALIDATION": true, "READ": true,
		"ONLY": true, "WRITE": true, "MOVEMENT": true, "DETACHED": true, "ID": true,
		"IDENTITY": true, "REPLICA": true, "ORDER": true, "DATA": true, "FROM": true,
		"POLICIES": true, "ALL": true, "PERIOD": true,
	}
}

// oldAlterGenericRules is the former alterGenericRules map of alter_dialect.go.
func oldAlterGenericRules() map[string]alterDialects {
	return map[string]alterDialects{
		"ENABLE":     dialectPostgres | dialectOracle | dialectSQLServer | dialectMySQLFamily | dialectRedshift,
		"DISABLE":    dialectPostgres | dialectOracle | dialectSQLServer | dialectMySQLFamily | dialectRedshift,
		"VALIDATE":   dialectPostgres,
		"NOCHECK":    dialectSQLServer,
		"CHECK":      dialectSQLServer | dialectMySQLFamily,
		"FORCE":      dialectPostgres | dialectMySQLFamily,
		"NO":         dialectPostgres,
		"OWNER":      dialectPostgres | dialectRedshift,
		"SWAP":       dialectSnowflake,
		"CLUSTER":    dialectSnowflake | dialectPostgres,
		"SET":        dialectPostgres | dialectRedshift | dialectSnowflake | dialectSQLServer,
		"UNSET":      dialectSnowflake,
		"RESET":      dialectPostgres,
		"INHERIT":    dialectPostgres,
		"REPLICA":    dialectPostgres,
		"ATTACH":     dialectPostgres | dialectClickHouse,
		"DETACH":     dialectPostgres | dialectClickHouse,
		"MOVE":       dialectOracle | dialectClickHouse,
		"APPEND":     dialectRedshift,
		"TRUNCATE":   dialectOracle | dialectMySQLFamily,
		"SWITCH":     dialectSQLServer,
		"REBUILD":    dialectMySQLFamily | dialectOracle | dialectSQLServer,
		"REORGANIZE": dialectMySQLFamily | dialectOracle | dialectSQLServer,
		"EXCHANGE":   dialectMySQLFamily | dialectOracle,
		"COALESCE":   dialectMySQLFamily | dialectOracle,
		"SPLIT":      dialectOracle,
		"MERGE":      dialectOracle,
		"SHRINK":     dialectOracle,
		"READ":       dialectOracle,
		"PARALLEL":   dialectOracle, "NOPARALLEL": dialectOracle,
		"LOGGING": dialectOracle, "NOLOGGING": dialectOracle,
		"COMPRESS": dialectOracle, "NOCOMPRESS": dialectOracle,
		"UPGRADE": dialectOracle,
		"ROW":     dialectOracle,

		// MySQL / MariaDB table options and maintenance actions.
		"OPTIMIZE": dialectMySQLFamily, "REPAIR": dialectMySQLFamily, "ANALYZE": dialectMySQLFamily,
		"REMOVE": dialectMySQLFamily | dialectClickHouse, "DISCARD": dialectMySQLFamily, "IMPORT": dialectMySQLFamily,
		"CONVERT": dialectMySQLFamily, "ENGINE": dialectMySQLFamily, "AUTO_INCREMENT": dialectMySQLFamily,
		"CHARSET": dialectMySQLFamily, "CHARACTER": dialectMySQLFamily, "COLLATE": dialectMySQLFamily,
		"ROW_FORMAT": dialectMySQLFamily, "ALGORITHM": dialectMySQLFamily, "LOCK": dialectMySQLFamily,
		"DEFAULT": dialectMySQLFamily, "INSERT_METHOD": dialectMySQLFamily, "MAX_ROWS": dialectMySQLFamily,
		"MIN_ROWS": dialectMySQLFamily, "PACK_KEYS": dialectMySQLFamily, "UNION": dialectMySQLFamily,
		"DELAY_KEY_WRITE": dialectMySQLFamily, "CHECKSUM": dialectMySQLFamily,
		"AVG_ROW_LENGTH": dialectMySQLFamily, "TABLESPACE": dialectMySQLFamily,
		"KEY_BLOCK_SIZE": dialectMySQLFamily, "ENCRYPTION": dialectMySQLFamily,
		"COMPRESSION": dialectMySQLFamily, "STATS_PERSISTENT": dialectMySQLFamily,
		"STATS_AUTO_RECALC": dialectMySQLFamily, "STATS_SAMPLE_PAGES": dialectMySQLFamily,
		"ORDER": dialectMySQLFamily, "WITH": dialectMySQLFamily, "WITHOUT": dialectMySQLFamily,
		"PASSWORD": dialectMySQLFamily, "CONNECTION": dialectMySQLFamily,
		"COMMENT": dialectMySQLFamily | dialectClickHouse,

		// ClickHouse.
		"MATERIALIZE": dialectClickHouse, "CLEAR": dialectClickHouse, "FREEZE": dialectClickHouse,
		"UNFREEZE": dialectClickHouse, "REPLACE": dialectClickHouse, "FETCH": dialectClickHouse,

		"ADD PARTITION":     dialectMySQLFamily | dialectOracle,
		"ADD SYSTEM":        dialectMariaDB,
		"ADD PERIOD":        dialectMariaDB | dialectSQLServer,
		"ADD ROW":           dialectSnowflake,
		"ADD SEARCH":        dialectSnowflake,
		"ADD PROJECTION":    dialectClickHouse,
		"ADD SUPPLEMENTAL":  dialectOracle,
		"DROP PARTITION":    dialectMySQLFamily | dialectOracle | dialectClickHouse,
		"DROP SYSTEM":       dialectMariaDB,
		"DROP PERIOD":       dialectMariaDB | dialectSQLServer,
		"DROP PROJECTION":   dialectClickHouse,
		"DROP DETACHED":     dialectClickHouse,
		"DROP ROW":          dialectSnowflake,
		"DROP ALL":          dialectSnowflake,
		"DROP SEARCH":       dialectSnowflake,
		"DROP SUPPLEMENTAL": dialectOracle,
		"RENAME INDEX":      dialectMySQLFamily,
		"RENAME KEY":        dialectMySQLFamily,
		"ALTER INDEX":       dialectMySQLFamily,
		"ALTER CHECK":       dialectMySQLFamily,
		"ALTER CONSTRAINT":  dialectPostgres | dialectMySQLFamily | dialectRedshift,
		"MODIFY TTL":        dialectClickHouse,
		"MODIFY SETTING":    dialectClickHouse,
		"MODIFY ORDER":      dialectClickHouse,
		"MODIFY QUERY":      dialectClickHouse,
		"MODIFY COMMENT":    dialectClickHouse,
		"MODIFY SAMPLE":     dialectClickHouse,
		"MODIFY PARTITION":  dialectOracle,
		"MODIFY CONSTRAINT": dialectOracle,
	}
}

// oldAlterObjectKinds is the former alterObjectKinds map of alter_dialect.go.
func oldAlterObjectKinds() map[string]alterDialects {
	return map[string]alterDialects{
		"ROLE":         dialectPostgres | dialectOracle | dialectSQLServer | dialectMySQLFamily | dialectSnowflake | dialectRedshift,
		"INDEX":        dialectPostgres | dialectOracle | dialectSQLServer | dialectMySQLFamily | dialectRedshift,
		"SESSION":      dialectOracle | dialectSnowflake,
		"SYSTEM":       dialectOracle | dialectClickHouse | dialectPostgres,
		"PACKAGE":      dialectOracle,
		"USER":         dialectOracle | dialectMySQLFamily | dialectPostgres | dialectSnowflake | dialectSQLServer | dialectRedshift | dialectClickHouse,
		"DATABASE":     dialectPostgres | dialectMySQLFamily | dialectSQLServer | dialectOracle | dialectSnowflake | dialectClickHouse | dialectRedshift,
		"SCHEMA":       dialectPostgres | dialectSnowflake | dialectSQLServer | dialectMySQLFamily | dialectRedshift | dialectBigQuery,
		"VIEW":         dialectPostgres | dialectSnowflake | dialectSQLServer | dialectMySQLFamily | dialectOracle | dialectRedshift | dialectBigQuery,
		"MATERIALIZED": dialectPostgres | dialectOracle | dialectBigQuery,
		"SEQUENCE":     dialectPostgres | dialectOracle | dialectSQLServer | dialectSnowflake,
		"TABLESPACE":   dialectPostgres | dialectOracle | dialectMySQLFamily,
		"FUNCTION":     dialectPostgres | dialectMySQLFamily | dialectOracle | dialectSQLServer | dialectSnowflake,
		"PROCEDURE":    dialectPostgres | dialectMySQLFamily | dialectOracle | dialectSQLServer | dialectSnowflake,
		"TRIGGER":      dialectPostgres | dialectOracle | dialectSQLServer,
		"EVENT":        dialectMySQLFamily,
		"SERVER":       dialectPostgres | dialectMySQLFamily,
		"TYPE":         dialectPostgres | dialectOracle,
		"DOMAIN":       dialectPostgres,
		"EXTENSION":    dialectPostgres,
		"WAREHOUSE":    dialectSnowflake,
		"TASK":         dialectSnowflake,
		"ACCOUNT":      dialectSnowflake,
		"PIPE":         dialectSnowflake,
		"STREAM":       dialectSnowflake,
		"STAGE":        dialectSnowflake,
		"INTEGRATION":  dialectSnowflake,
		"SHARE":        dialectSnowflake,
		"DYNAMIC":      dialectSnowflake,
		"EXTERNAL":     dialectSnowflake,
		"NETWORK":      dialectSnowflake,
		"RESOURCE":     dialectSnowflake | dialectOracle,
		"LOGIN":        dialectSQLServer,
		"PROFILE":      dialectOracle | dialectClickHouse,
		"PLUGGABLE":    dialectOracle,
		"QUOTA":        dialectClickHouse,
		"ROW":          dialectClickHouse,
		"SETTINGS":     dialectClickHouse,
	}
}

// oldDescribeObjectKinds is the former describeObjectKinds map of mysql.go.
func oldDescribeObjectKinds() map[string][]string {
	return map[string][]string{
		"TABLE": nil, "VIEW": nil, "DATABASE": nil, "SCHEMA": nil, "STAGE": nil,
		"STREAM": nil, "TASK": nil, "PIPE": nil, "FUNCTION": nil, "PROCEDURE": nil,
		"WAREHOUSE": nil,
	}
}

// oldDescribeSnowflakeKinds is the former describeSnowflakeKinds map of mysql.go.
func oldDescribeSnowflakeKinds() map[string][]string {
	return map[string][]string{
		"USER": nil, "ROLE": nil, "SHARE": nil, "SEQUENCE": nil, "ALERT": nil,
		"SECRET": nil, "STREAMLIT": nil, "NOTEBOOK": nil, "SERVICE": nil, "TAG": nil,
		"CONNECTION": nil, "DATASET": nil, "INTEGRATION": nil, "ACCOUNT": nil,
		"FILE":         {"FORMAT"},
		"STORAGE":      {"INTEGRATION"},
		"API":          {"INTEGRATION"},
		"NOTIFICATION": {"INTEGRATION"},
		"SECURITY":     {"INTEGRATION"},
		"CATALOG":      {"INTEGRATION"},
		"EXTERNAL":     {"TABLE", "VOLUME", "FUNCTION"},
		"DYNAMIC":      {"TABLE"},
		"EVENT":        {"TABLE"},
		"HYBRID":       {"TABLE"},
		"ICEBERG":      {"TABLE"},
		"MATERIALIZED": {"VIEW"},
		"SEMANTIC":     {"VIEW"},
		"NETWORK":      {"POLICY", "RULE"},
		"PASSWORD":     {"POLICY"},
		"SESSION":      {"POLICY"},
		"MASKING":      {"POLICY"},
		"ROW":          {"ACCESS POLICY"},
		"AGGREGATION":  {"POLICY"},
		"PROJECTION":   {"POLICY"},
		"COMPUTE":      {"POOL"},
		"IMAGE":        {"REPOSITORY"},
		"GIT":          {"REPOSITORY"},
		"REPLICATION":  {"GROUP"},
		"FAILOVER":     {"GROUP"},
		"CORTEX":       {"SEARCH SERVICE"},
		"RESULT":       nil,
	}
}

// oldPartitionMethodWords is the former partitionMethodWords map of ddl_objects.go.
func oldPartitionMethodWords() map[string]bool {
	return map[string]bool{
		"RANGE": true, "LIST": true, "HASH": true, "KEY": true, "LINEAR": true, "SYSTEM_TIME": true,
	}
}

// oldCreateModifierWords is the former createModifierWords map of
// ddl_objects.go.
func oldCreateModifierWords() map[string]bool {
	return map[string]bool{
		"REPLACE": true, "ALTER": true, "TEMP": true, "TEMPORARY": true, "GLOBAL": true,
		"LOCAL": true, "UNLOGGED": true, "TRANSIENT": true, "VOLATILE": true,
		"SECURE": true, "FORCE": true, "NO": true, "PUBLIC": true, "EDITIONABLE": true,
		"NONEDITIONABLE": true, "TRUSTED": true, "PROCEDURAL": true, "RECURSIVE": true,
		"CONSTRAINT": true, "UNIQUE": true, "OR": true, "SHARED": true, "BIGFILE": true,
		"SMALLFILE": true, "UNDO": true,
	}
}

// lookupProbeWords returns the words the lookups are compared on: every key
// of every oracle, every keyword of every dialect, near misses of each
// (lower case, a letter more or less, a leading space) and the empty word.
func lookupProbeWords() []string {
	set := map[string]bool{"": true, " ": true, "NOT A WORD": true}
	add := func(w string) {
		set[w] = true
		set[strings.ToLower(w)] = true
		set[w+"S"] = true
		set[" "+w] = true
		if len(w) > 1 {
			set[w[:len(w)-1]] = true
		}
	}
	boolMaps := []map[string]bool{
		oldImplicitEndLeaders(), oldTsqlCursorFlowWords(), oldTsqlRoutineObjects(), oldTsqlDDLObjects(),
		oldRestoreTargets(), oldTsqlCursorOperandOperators(), oldLineEndLeaders(), oldLineClosedObjects(),
		oldLineDDLObjects(), oldLineDDLEndWords(), oldBigQueryScriptWords(), oldMariaDBBlockStatementWords(),
		oldMariaDBBodyWords(), oldMariaDBOracleBodyWords(), oldStandaloneUtility(), oldLineBodyObjects(),
		oldCompoundStatementWords(), oldTsqlReservedWords(), oldAlterKeywordWords(), oldPartitionMethodWords(),
		oldCreateModifierWords(), implicitStartWords, tsqlStatementWords,
	}
	for _, m := range boolMaps {
		for w := range m {
			add(w)
		}
	}
	for _, m := range []map[string]alterDialects{
		oldLineStatementWords(), oldUtilityDialects(), oldAlterGenericRules(), oldAlterObjectKinds(),
	} {
		for w := range m {
			add(w)
			if prefix, word, ok := strings.Cut(w, " "); ok {
				add(prefix)
				add(word)
			}
		}
	}
	for w, next := range oldUtilitySecondWords() {
		add(w)
		for n := range next {
			add(n)
		}
	}
	for _, m := range []map[string][]string{oldDescribeObjectKinds(), oldDescribeSnowflakeKinds()} {
		for w, follow := range m {
			add(w)
			for _, f := range follow {
				add(f)
			}
		}
	}
	for _, kws := range [][]keywords.Keyword{keywords.RESERVED_FOR_TABLE_ALIAS, keywords.ADDITIONAL_KEYWORDS} {
		for _, kw := range kws {
			add(kw.Word)
		}
	}
	for _, d := range keywords.AllDialects() {
		for _, kw := range keywords.DialectKeywords(d) {
			add(kw.Word)
		}
	}
	for _, op := range []string{",", ";", "(", ")", "=", ":=", "+", "-", "*", "/", "%", "<", ">", "<=",
		">=", "<>", "!=", "&", "|", "^", "~", "||", "&&", "<<", ">>", "::", "@", "."} {
		set[op] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// TestWordSetSwitchesMatchMaps checks each word-set switch against the map it
// replaces.
func TestWordSetSwitchesMatchMaps(t *testing.T) {
	cases := []struct {
		name string
		old  map[string]bool
		fn   func(string) bool
	}{
		{"implicitEndLeaders", oldImplicitEndLeaders(), isImplicitEndLeader},
		{"tsqlCursorFlowWords", oldTsqlCursorFlowWords(), isTSQLCursorFlowWord},
		{"tsqlRoutineObjects", oldTsqlRoutineObjects(), isTSQLRoutineObject},
		{"tsqlDDLObjects", oldTsqlDDLObjects(), isTSQLDDLObject},
		{"restoreTargets", oldRestoreTargets(), isRestoreTarget},
		{"tsqlCursorOperandOperators", oldTsqlCursorOperandOperators(), isTSQLCursorOperandOperator},
		{"lineEndLeaders", oldLineEndLeaders(), isLineEndLeader},
		{"lineClosedObjects", oldLineClosedObjects(), isLineClosedObject},
		{"lineDDLObjects", oldLineDDLObjects(), isLineDDLObject},
		{"lineDDLEndWords", oldLineDDLEndWords(), isLineDDLEndWord},
		{"bigQueryScriptWords", oldBigQueryScriptWords(), isBigQueryScriptWord},
		{"mariaDBBlockStatementWords", oldMariaDBBlockStatementWords(), isMariaDBBlockStatementWord},
		{"mariaDBBodyWords", oldMariaDBBodyWords(), isMariaDBBodyWord},
		{"mariaDBOracleBodyWords", oldMariaDBOracleBodyWords(), isMariaDBOracleBodyWord},
		{"standaloneUtility", oldStandaloneUtility(), func(w string) bool {
			return slices.Contains(standaloneUtility[:], w)
		}},
		{"lineBodyObjects", oldLineBodyObjects(), isLineBodyObject},
		{"compoundStatementWords", oldCompoundStatementWords(), isCompoundStatementWord},
		{"tsqlReservedWords", oldTsqlReservedWords(), isTSQLReservedWord},
		{"alterKeywordWords", oldAlterKeywordWords(), isAlterKeywordWord},
		{"partitionMethodWords", oldPartitionMethodWords(), isPartitionMethodWord},
		{"createModifierWords", oldCreateModifierWords(), isCreateModifierWord},
		{"describeObjectKinds", keySet(oldDescribeObjectKinds()), isDescribeObjectKind},
	}
	probe := lookupProbeWords()
	for _, c := range cases {
		for _, w := range probe {
			if got, want := c.fn(w), c.old[w]; got != want {
				t.Errorf("%s: %q = %v, want %v", c.name, w, got, want)
			}
		}
	}
	// The listed sets hold each word once, so a membership test and a
	// range over them agree with the maps.
	for name, c := range map[string]struct {
		list []string
		old  map[string]bool
	}{
		"tsqlCursorFlowWords": {tsqlCursorFlowWords[:], oldTsqlCursorFlowWords()},
		"standaloneUtility":   {standaloneUtility[:], oldStandaloneUtility()},
	} {
		if got := slices.Sorted(slices.Values(c.list)); !slices.Equal(got, slices.Sorted(maps.Keys(c.old))) {
			t.Errorf("%s = %v, want the keys of the old map", name, got)
		}
	}
}

func keySet[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// TestDialectTableSwitchesMatchMaps checks each word-to-dialects switch
// against the map it replaces, including whether the word is listed at all.
func TestDialectTableSwitchesMatchMaps(t *testing.T) {
	cases := []struct {
		name string
		old  map[string]alterDialects
		fn   func(string) (alterDialects, bool)
	}{
		{"lineStatementWords", oldLineStatementWords(), lineStatementDialects},
		{"utilityDialects", oldUtilityDialects(), utilityDialects},
		{"alterGenericRules", oldAlterGenericRules(), alterGenericRule},
		{"alterObjectKinds", oldAlterObjectKinds(), alterObjectKind},
	}
	probe := lookupProbeWords()
	for _, c := range cases {
		keys := slices.Sorted(maps.Keys(c.old))
		for _, w := range slices.Concat(probe, keys) {
			gotM, gotOK := c.fn(w)
			wantM, wantOK := c.old[w]
			if gotM != wantM || gotOK != wantOK {
				t.Errorf("%s: %q = (%#x, %v), want (%#x, %v)", c.name, w, gotM, gotOK, wantM, wantOK)
			}
		}
	}
}

// TestUtilitySecondWordsMatchMap checks isUtilitySecondWord against
// utilitySecondWords on every pair of probe words.
func TestUtilitySecondWordsMatchMap(t *testing.T) {
	probe := lookupProbeWords()
	old := oldUtilitySecondWords()
	for _, w := range probe {
		for _, next := range probe {
			if got, want := isUtilitySecondWord(w, next), old[w][next]; got != want {
				t.Errorf("isUtilitySecondWord(%q, %q) = %v, want %v", w, next, got, want)
			}
		}
	}
}

// TestDescribeSnowflakeKindMatchesMap checks describeSnowflakeKind against
// describeSnowflakeKinds, follow-up words in order.
func TestDescribeSnowflakeKindMatchesMap(t *testing.T) {
	old := oldDescribeSnowflakeKinds()
	for _, w := range lookupProbeWords() {
		follow, ok := describeSnowflakeKind(w)
		want, wantOK := old[w]
		var got []string
		if follow != "" {
			got = strings.Split(follow, "|")
		}
		if ok != wantOK || !slices.Equal(got, want) {
			t.Errorf("describeSnowflakeKind(%q) = (%q, %v), want (%q, %v)", w, got, ok, want, wantOK)
		}
	}
}

// TestUtilityWordInternMatchesMaps checks that utilityWordIntern holds the
// same words as when it was built from the statement-start maps.
func TestUtilityWordInternMatchesMaps(t *testing.T) {
	want := map[string]string{}
	add := func(w string) {
		if w == "" || len(w) > maxUpperWordLen {
			return
		}
		for j := 0; j < len(w); j++ {
			if c := w[j]; c != '_' && (c < 'A' || c > 'Z') {
				return
			}
		}
		want[w] = w
	}
	for _, kws := range [][]keywords.Keyword{keywords.RESERVED_FOR_TABLE_ALIAS, keywords.ADDITIONAL_KEYWORDS} {
		for _, kw := range kws {
			add(kw.Word)
		}
	}
	for _, d := range keywords.AllDialects() {
		for _, kw := range keywords.DialectKeywords(d) {
			add(kw.Word)
		}
	}
	for _, table := range []map[string]bool{
		tsqlStatementWords, implicitStartWords, oldImplicitEndLeaders(),
		oldTsqlCursorFlowWords(), oldStandaloneUtility(),
	} {
		for w := range table {
			add(w)
		}
	}
	for _, w := range []string{
		"BEGIN", "END", "TRY", "CATCH", "TRAN", "TRANSACTION", "WORK", "ATOMIC",
		"IF", "ELSE", "ELSEIF", "THEN", "CASE", "WHEN", "WHILE", "LOOP", "REPEAT",
		"FOR", "DO", "NOT", "NULL", "AND", "OR", "IS", "IN", "AS", "ON", "TO",
		"FROM", "INTO", "WHERE", "VALUES", "TABLE", "VIEW", "PROCEDURE", "PROC",
		"FUNCTION", "TRIGGER", "INDEX", "SCHEMA", "DATABASE", "CURSOR", "NEXT",
		"COMMIT", "ROLLBACK", "SAVE", "SAVEPOINT", "RELEASE", "START", "GO",
	} {
		add(w)
	}
	if got := utilityWordIntern(); !maps.Equal(got, want) {
		for w := range want {
			if _, ok := got[w]; !ok {
				t.Errorf("utilityWordIntern lacks %q", w)
			}
		}
		for w := range got {
			if _, ok := want[w]; !ok {
				t.Errorf("utilityWordIntern has extra %q", w)
			}
		}
	}
}

// createModifierWords yields the words of the former createModifierWords map,
// which TestDDLWordSwitchesMatchMaps probes the DDL word switches with.
func createModifierWords(yield func(string) bool) {
	for w := range oldCreateModifierWords() {
		if !yield(w) {
			return
		}
	}
}
