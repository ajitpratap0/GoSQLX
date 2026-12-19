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

// Frozen copies of the utility-statement word maps of utility_implicit_end.go
// (see the note in init_lookup_tables_test.go on why they are frozen).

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
