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

// Frozen copies of the word maps of utility_stmt.go and utility_body.go.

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
