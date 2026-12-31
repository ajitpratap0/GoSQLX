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

// Frozen copies of the ALTER word maps of alter_table.go and alter_dialect.go.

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

// oldAlterObjectKinds is the former alterObjectKinds map of alter_dialect.go,
// with PROC added since.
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
		"MATERIALIZED": dialectPostgres | dialectOracle | dialectBigQuery | dialectSnowflake | dialectRedshift,
		"SEQUENCE":     dialectPostgres | dialectOracle | dialectSQLServer | dialectSnowflake,
		"TABLESPACE":   dialectPostgres | dialectOracle | dialectMySQLFamily,
		"FUNCTION":     dialectPostgres | dialectMySQLFamily | dialectOracle | dialectSQLServer | dialectSnowflake,
		"PROCEDURE":    dialectPostgres | dialectMySQLFamily | dialectOracle | dialectSQLServer | dialectSnowflake,
		"PROC":         dialectSQLServer,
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
