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

package keywords

import (
	"fmt"
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/models"
	sqldialect "github.com/ajitpratap0/GoSQLX/pkg/sql/dialect"
)

// SQLDialect represents different SQL database dialects.
// Each dialect may have specific keywords that are not part of standard SQL.
type SQLDialect string

const (
	// DialectUnknown represents an unknown or unspecified SQL dialect
	DialectUnknown SQLDialect = "unknown"

	// DialectGeneric represents standard SQL keywords common to all dialects
	DialectGeneric SQLDialect = "generic"

	// DialectMySQL represents MySQL-specific keywords and extensions
	DialectMySQL SQLDialect = "mysql"

	// DialectPostgreSQL represents PostgreSQL-specific keywords and extensions.
	// v1.6.0 includes: MATERIALIZED, ILIKE, LATERAL, RETURNING, and more.
	DialectPostgreSQL SQLDialect = "postgresql"

	// DialectSQLite represents SQLite-specific keywords and extensions
	DialectSQLite SQLDialect = "sqlite"

	// DialectSQLServer represents SQL Server-specific keywords and extensions
	DialectSQLServer SQLDialect = "sqlserver"

	// DialectOracle represents Oracle-specific keywords and extensions
	DialectOracle SQLDialect = "oracle"

	// DialectSnowflake represents Snowflake-specific keywords and extensions.
	// Includes semi-structured data types (VARIANT, OBJECT), Snowflake objects
	// (WAREHOUSE, STREAM, TASK, PIPE, STAGE), time travel (BEFORE, AT),
	// data loading (COPY, PUT, GET), and Snowflake-specific functions (IFF, NVL, etc.)
	DialectSnowflake SQLDialect = "snowflake"

	// DialectBigQuery represents Google BigQuery-specific keywords and extensions
	DialectBigQuery SQLDialect = "bigquery"

	// DialectRedshift represents Amazon Redshift-specific keywords and extensions
	DialectRedshift SQLDialect = "redshift"

	// DialectClickHouse represents ClickHouse-specific keywords and extensions.
	// Includes ClickHouse-specific clauses (PREWHERE, FINAL, SAMPLE), engine
	// definitions (ENGINE, CODEC, TTL), ClickHouse data types (FixedString,
	// LowCardinality, Nullable, DateTime64), and replication keywords (ON CLUSTER, GLOBAL).
	DialectClickHouse SQLDialect = "clickhouse"

	// DialectMariaDB represents MariaDB-specific keywords and extensions.
	// MariaDB is a superset of MySQL; this dialect includes all MySQL keywords
	// (UNSIGNED, ZEROFILL, ON DUPLICATE KEY UPDATE, etc.) plus MariaDB-specific
	// features: SEQUENCE DDL (10.3+), system-versioned temporal tables (10.3.4+),
	// CONNECT BY hierarchical queries (10.2+), and index visibility (10.6+).
	DialectMariaDB SQLDialect = "mariadb"

	// DialectDuckDB represents DuckDB-specific keywords and extensions: the
	// PostgreSQL-like base plus FROM-first queries, PIVOT / UNPIVOT
	// statements, ASOF / POSITIONAL joins, SUMMARIZE, ATTACH, INSTALL, LOAD,
	// CREATE MACRO and list, struct and map literals.
	DialectDuckDB SQLDialect = "duckdb"
)

// DialectKeywords returns the additional keywords for a specific dialect.
// This is a convenience function for retrieving dialect-specific keyword lists
// without constructing a full Keywords instance.
//
// Returns nil for DialectGeneric and unrecognized dialects.
//
// Example:
//
//	snowflakeKws := keywords.DialectKeywords(keywords.DialectSnowflake)
//	for _, kw := range snowflakeKws {
//	    fmt.Println(kw.Word)
//	}
func DialectKeywords(dialect SQLDialect) []Keyword {
	switch dialect {
	case DialectSnowflake:
		return SNOWFLAKE_SPECIFIC
	case DialectMySQL:
		return MYSQL_SPECIFIC
	case DialectMariaDB:
		combined := make([]Keyword, 0, len(MYSQL_SPECIFIC)+len(MARIADB_SPECIFIC))
		combined = append(combined, MYSQL_SPECIFIC...)
		combined = append(combined, MARIADB_SPECIFIC...)
		return combined
	case DialectPostgreSQL:
		return POSTGRESQL_SPECIFIC
	case DialectSQLite:
		return SQLITE_SPECIFIC
	case DialectSQLServer:
		return SQLSERVER_SPECIFIC
	case DialectOracle:
		return ORACLE_SPECIFIC
	case DialectClickHouse:
		return CLICKHOUSE_SPECIFIC
	case DialectDuckDB:
		return DUCKDB_SPECIFIC
	default:
		return nil
	}
}

// IsValidDialect reports whether name is a recognised SQL dialect identifier.
// An empty string is also considered valid (meaning "use the default dialect").
//
// Example:
//
//	keywords.IsValidDialect("mysql")      // true
//	keywords.IsValidDialect("fakesql")    // false
//	keywords.IsValidDialect("")           // true  (default)
func IsValidDialect(name string) bool {
	if name == "" {
		return true
	}
	for _, d := range AllDialects() {
		if string(d) == name {
			return true
		}
	}
	return false
}

// DialectAliases returns the accepted alternative dialect names, sorted, e.g.
// "ansi", "bq", "ch", "mssql", "pg", "pl/sql", "plsql", "postgres". The table lives
// in pkg/sql/dialect (dialect.AliasNames), the only alias table.
func DialectAliases() []string {
	return sqldialect.AliasNames()
}

// DialectAliasTarget returns the canonical dialect an alias such as "pg" or
// "mssql" stands for, and false when name is not an alias. Matching is
// case-insensitive.
func DialectAliasTarget(name string) (SQLDialect, bool) {
	d, ok := sqldialect.AliasOf(name)
	if !ok {
		return "", false
	}
	return SQLDialect(d.String()), true
}

// UnknownDialectError is returned by ResolveDialect for a name that is neither
// a canonical dialect nor an alias.
type UnknownDialectError struct {
	// Name is the dialect name as given by the caller.
	Name string
}

// Error lists the valid dialect names and aliases.
func (e *UnknownDialectError) Error() string {
	return fmt.Sprintf("unknown SQL dialect %q; valid dialects: %s (aliases: %s)",
		e.Name, strings.Join(DialectNames(), ", "), strings.Join(DialectAliases(), ", "))
}

// ResolveDialect is the one canonical dialect-name resolver for every surface
// (CLI, WASM, C/Python bindings, MCP, LSP). Matching is case-insensitive and
// surrounding whitespace is ignored; the aliases of DialectAliases (postgres,
// pg, mssql, tsql, sql-server, sql_server, sqlite3, plsql, pl/sql, ch, bq,
// ansi, standard) resolve to their canonical dialects. An empty name
// resolves to "" (use the default dialect) without error. Any other name
// returns a *UnknownDialectError.
//
// Example:
//
//	d, _ := keywords.ResolveDialect("MSSQL") // keywords.DialectSQLServer
func ResolveDialect(name string) (SQLDialect, error) {
	// A canonical name as written (the common case: callers pass the
	// Dialect* constants) resolves to itself. No canonical name is also an
	// alias (TestResolveDialectCanonicalFastPath), so this is the answer the
	// lookup below gives, without folding the name and probing the aliases.
	if name != "" && IsValidDialect(name) {
		return SQLDialect(name), nil
	}
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return "", nil
	}
	if d, ok := DialectAliasTarget(n); ok {
		return d, nil
	}
	if IsValidDialect(n) {
		return SQLDialect(n), nil
	}
	return "", &UnknownDialectError{Name: name}
}

// AllDialects returns all supported SQL dialect identifiers.
// This includes both fully implemented dialects (with dialect-specific keywords)
// and placeholder dialects that currently use only the base keyword set.
//
// Example:
//
//	for _, d := range keywords.AllDialects() {
//	    fmt.Println(d)
//	}
func AllDialects() []SQLDialect {
	return []SQLDialect{
		DialectGeneric,
		DialectPostgreSQL,
		DialectMySQL,
		DialectMariaDB,
		DialectSQLServer,
		DialectOracle,
		DialectSQLite,
		DialectSnowflake,
		DialectBigQuery,
		DialectRedshift,
		DialectClickHouse,
		DialectDuckDB,
	}
}

// DialectNames returns the user-selectable SQL dialect names as plain strings,
// in the same stable order as AllDialects. It is the single source of truth
// for user-facing dialect lists (CLI flag help, CLI and config error messages,
// MCP tool schemas, editor settings); every name it returns is accepted by
// IsValidDialect. DialectUnknown is not included because it is not a
// meaningful user choice.
//
// Each call returns a fresh slice that the caller may modify.
//
// Example:
//
//	fmt.Println(strings.Join(keywords.DialectNames(), ", "))
//	// generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite,
//	// snowflake, bigquery, redshift, clickhouse, duckdb
func DialectNames() []string {
	dialects := AllDialects()
	names := make([]string, len(dialects))
	for i, d := range dialects {
		names[i] = string(d)
	}
	return names
}

// GetCompoundKeywords returns the compound keywords map.
// Compound keywords are multi-word SQL keywords like "GROUP BY", "ORDER BY",
// "GROUPING SETS", "MATERIALIZED VIEW", etc.
//
// Example:
//
//	kw := keywords.New(keywords.DialectGeneric, true)
//	compounds := kw.GetCompoundKeywords()
//	for keyword, tokenType := range compounds {
//	    fmt.Printf("%s -> %v\n", keyword, tokenType)
//	}
func (k *Keywords) GetCompoundKeywords() KeywordCategory {
	return k.CompoundKeywords
}

// IsCompoundKeywordStart checks if a word can start a compound keyword.
// Pure-ASCII words up to 64 bytes are looked up without allocating.
// This is useful during tokenization to determine if lookahead is needed
// to recognize multi-word keywords.
//
// Example:
//
//	kw := keywords.New(keywords.DialectGeneric, true)
//	kw.IsCompoundKeywordStart("GROUP")  // true - could be "GROUP BY"
//	kw.IsCompoundKeywordStart("SELECT") // false - not a compound keyword start
func (k *Keywords) IsCompoundKeywordStart(word string) bool {
	if k.ignoreCase {
		v, _ := lookupFold(k.compoundKeywordStarts, word)
		return v
	}
	return k.compoundKeywordStarts[word]
}

// MYSQL_SPECIFIC contains MySQL-specific keywords and extensions.
// These keywords are recognized when using DialectMySQL.
//
// Examples: ZEROFILL, UNSIGNED, FORCE, IGNORE
// Keywords marked with "(in base)" below are already in ADDITIONAL_KEYWORDS
// with reserved=true/alias=true for DDL usage. Registering a second,
// weaker copy here would be silently dropped by the first-wins registration.
//
//	(in base) INDEX  - ADDITIONAL_KEYWORDS (TokenTypeKeyword, reserved=true, alias=true)
//
// OPTION appears in both lists with equivalent signatures and therefore
// does not create a conflict; we keep it in both for clarity.
var MYSQL_SPECIFIC = []Keyword{
	{Word: "BINARY", Type: models.TokenTypeKeyword},
	{Word: "CHAR", Type: models.TokenTypeKeyword},
	{Word: "DATETIME", Type: models.TokenTypeKeyword},
	{Word: "DECIMAL", Type: models.TokenTypeKeyword},
	{Word: "UNSIGNED", Type: models.TokenTypeKeyword},
	{Word: "ZEROFILL", Type: models.TokenTypeKeyword},
	{Word: "FORCE", Type: models.TokenTypeKeyword},
	{Word: "IGNORE", Type: models.TokenTypeKeyword},
	{Word: "KEY", Type: models.TokenTypeKeyword},
	{Word: "KEYS", Type: models.TokenTypeKeyword},
	{Word: "KILL", Type: models.TokenTypeKeyword},
	{Word: "OPTION", Type: models.TokenTypeKeyword},
	{Word: "PURGE", Type: models.TokenTypeKeyword},
	{Word: "READ", Type: models.TokenTypeKeyword},
	{Word: "WRITE", Type: models.TokenTypeKeyword},
	{Word: "STATUS", Type: models.TokenTypeKeyword},
	{Word: "VARIABLES", Type: models.TokenTypeKeyword},
}

// POSTGRESQL_SPECIFIC contains PostgreSQL-specific keywords and extensions.
// These keywords are recognized when using DialectPostgreSQL.
//
// v1.6.0 additions: MATERIALIZED, LATERAL (already in base keywords), RETURNING (in base)
// Examples: ILIKE, MATERIALIZED, SIMILAR, FREEZE, RECURSIVE, RETURNING
// Keywords marked with "(in base)" below are also present in the base
// keyword set (RESERVED_FOR_TABLE_ALIAS or ADDITIONAL_KEYWORDS) with a more
// specific TokenType. They are NOT duplicated here because the first-wins
// registration would otherwise silently replace the richer classification
// with TokenTypeKeyword.
//
//	(in base) ANALYZE      - RESERVED_FOR_TABLE_ALIAS (TokenTypeKeyword, alias=true)
//	(in base) CONCURRENTLY - ADDITIONAL_KEYWORDS      (TokenTypeKeyword, reserved=true)
//	(in base) NOWAIT       - ADDITIONAL_KEYWORDS      (TokenTypeNoWait,  reserved=true)
//	(in base) RETURNING    - RESERVED_FOR_TABLE_ALIAS (TokenTypeReturning, reserved=true)
var POSTGRESQL_SPECIFIC = []Keyword{
	{Word: "MATERIALIZED", Type: models.TokenTypeKeyword},
	{Word: "ILIKE", Type: models.TokenTypeKeyword},
	{Word: "SIMILAR", Type: models.TokenTypeKeyword},
	{Word: "FREEZE", Type: models.TokenTypeKeyword},
	{Word: "ANALYSE", Type: models.TokenTypeKeyword},
	{Word: "REINDEX", Type: models.TokenTypeKeyword},
	{Word: "TOAST", Type: models.TokenTypeKeyword},
	{Word: "RECURSIVE", Type: models.TokenTypeKeyword},
}

// SQLITE_SPECIFIC contains SQLite-specific keywords and extensions.
// These keywords are recognized when using DialectSQLite.
//
// Examples: AUTOINCREMENT, VACUUM, ATTACH, DETACH, PRAGMA
// Keywords marked with "(in base)" below are already present in
// ADDITIONAL_KEYWORDS with reserved=true. Registering a second, weaker copy
// here would be silently dropped by the first-wins registration, but the
// intent is that these words behave identically in SQLite and other
// dialects, so we rely on the base entry.
//
//	(in base) REPLACE   - ADDITIONAL_KEYWORDS (TokenTypeKeyword, reserved=true)
//	(in base) TEMPORARY - ADDITIONAL_KEYWORDS (TokenTypeKeyword, reserved=true)
var SQLITE_SPECIFIC = []Keyword{
	{Word: "ABORT", Type: models.TokenTypeKeyword},
	{Word: "ACTION", Type: models.TokenTypeKeyword},
	{Word: "AFTER", Type: models.TokenTypeKeyword},
	{Word: "ATTACH", Type: models.TokenTypeKeyword},
	{Word: "AUTOINCREMENT", Type: models.TokenTypeKeyword},
	{Word: "CONFLICT", Type: models.TokenTypeKeyword},
	{Word: "DATABASE", Type: models.TokenTypeKeyword},
	{Word: "DETACH", Type: models.TokenTypeKeyword},
	{Word: "EXCLUSIVE", Type: models.TokenTypeKeyword},
	{Word: "INDEXED", Type: models.TokenTypeKeyword},
	{Word: "INSTEAD", Type: models.TokenTypeKeyword},
	{Word: "PLAN", Type: models.TokenTypeKeyword},
	{Word: "PRAGMA", Type: models.TokenTypeKeyword},
	{Word: "QUERY", Type: models.TokenTypeKeyword},
	{Word: "RAISE", Type: models.TokenTypeKeyword},
	{Word: "ROWID", Type: models.TokenTypeKeyword},
	{Word: "TEMP", Type: models.TokenTypeKeyword},
	{Word: "VACUUM", Type: models.TokenTypeKeyword},
	{Word: "VIRTUAL", Type: models.TokenTypeKeyword},
	{Word: "WITHOUT", Type: models.TokenTypeKeyword},
}

// SQLSERVER_SPECIFIC contains SQL Server (T-SQL) specific keywords and extensions.
// These keywords are recognized when using DialectSQLServer.
//
// Examples: NOLOCK, ROWLOCK, ISNULL, NVARCHAR, SCOPE_IDENTITY
var SQLSERVER_SPECIFIC = []Keyword{
	{Word: "NOLOCK", Type: models.TokenTypeKeyword},
	{Word: "ROWLOCK", Type: models.TokenTypeKeyword},
	{Word: "UPDLOCK", Type: models.TokenTypeKeyword},
	{Word: "HOLDLOCK", Type: models.TokenTypeKeyword},
	{Word: "READPAST", Type: models.TokenTypeKeyword},
	{Word: "GETDATE", Type: models.TokenTypeKeyword},
	{Word: "GETUTCDATE", Type: models.TokenTypeKeyword},
	{Word: "SYSDATETIME", Type: models.TokenTypeKeyword},
	{Word: "NEWID", Type: models.TokenTypeKeyword},
	{Word: "ISNULL", Type: models.TokenTypeKeyword},
	{Word: "NVARCHAR", Type: models.TokenTypeKeyword},
	{Word: "DATETIME2", Type: models.TokenTypeKeyword},
	{Word: "UNIQUEIDENTIFIER", Type: models.TokenTypeKeyword},
	{Word: "INSERTED", Type: models.TokenTypeKeyword},
	{Word: "DELETED", Type: models.TokenTypeKeyword},
	{Word: "SCOPE_IDENTITY", Type: models.TokenTypeKeyword},
	{Word: "OUTPUT", Type: models.TokenTypeKeyword},
}

// ORACLE_SPECIFIC contains Oracle Database-specific keywords and extensions.
// These keywords are recognized when using DialectOracle.
//
// Examples: ROWNUM, ROWID, SYSDATE, DUAL, CONNECT BY, NVL, DECODE
var ORACLE_SPECIFIC = []Keyword{
	{Word: "ROWNUM", Type: models.TokenTypeKeyword},
	{Word: "ROWID", Type: models.TokenTypeKeyword},
	{Word: "SYSDATE", Type: models.TokenTypeKeyword},
	{Word: "SYSTIMESTAMP", Type: models.TokenTypeKeyword},
	{Word: "DUAL", Type: models.TokenTypeKeyword},
	{Word: "NOCYCLE", Type: models.TokenTypeKeyword},
	{Word: "PRIOR", Type: models.TokenTypeKeyword},
	{Word: "LEVEL", Type: models.TokenTypeKeyword},
	{Word: "CONNECT_BY_ROOT", Type: models.TokenTypeKeyword},
	{Word: "NVL", Type: models.TokenTypeKeyword},
	{Word: "NVL2", Type: models.TokenTypeKeyword},
	{Word: "DECODE", Type: models.TokenTypeKeyword},
	{Word: "GREATEST", Type: models.TokenTypeKeyword},
	{Word: "LEAST", Type: models.TokenTypeKeyword},
	{Word: "LPAD", Type: models.TokenTypeKeyword},
	{Word: "RPAD", Type: models.TokenTypeKeyword},
	{Word: "INSTR", Type: models.TokenTypeKeyword},
	{Word: "SUBSTR", Type: models.TokenTypeKeyword},
	{Word: "TRUNC", Type: models.TokenTypeKeyword},
	{Word: "ROUND", Type: models.TokenTypeKeyword},
	{Word: "MOD", Type: models.TokenTypeKeyword},
	{Word: "NCHAR", Type: models.TokenTypeKeyword},
	{Word: "VARCHAR2", Type: models.TokenTypeKeyword},
	{Word: "NUMBER", Type: models.TokenTypeKeyword},
	{Word: "CLOB", Type: models.TokenTypeKeyword},
	{Word: "BLOB", Type: models.TokenTypeKeyword},
	{Word: "NCLOB", Type: models.TokenTypeKeyword},
	{Word: "RAW", Type: models.TokenTypeKeyword},
	{Word: "LONG", Type: models.TokenTypeKeyword},
	{Word: "PIPELINED", Type: models.TokenTypeKeyword},
	{Word: "BULK", Type: models.TokenTypeKeyword},
	{Word: "COLLECT", Type: models.TokenTypeKeyword},
	{Word: "FORALL", Type: models.TokenTypeKeyword},
	{Word: "EXCEPTION", Type: models.TokenTypeKeyword},
	{Word: "PRAGMA", Type: models.TokenTypeKeyword},
	{Word: "SEQUENCE", Type: models.TokenTypeKeyword},
	{Word: "NEXTVAL", Type: models.TokenTypeKeyword},
	{Word: "CURRVAL", Type: models.TokenTypeKeyword},
	{Word: "NOCACHE", Type: models.TokenTypeKeyword},
	{Word: "NOCOPY", Type: models.TokenTypeKeyword},
	{Word: "SUBPARTITION", Type: models.TokenTypeKeyword},
	{Word: "STORAGE", Type: models.TokenTypeKeyword},
	{Word: "FLASHBACK", Type: models.TokenTypeKeyword},
	{Word: "VERSIONS", Type: models.TokenTypeKeyword},
	{Word: "SCN", Type: models.TokenTypeKeyword},
	{Word: "TIMESTAMP", Type: models.TokenTypeKeyword},
	{Word: "MINVALUE", Type: models.TokenTypeKeyword},
	{Word: "INCREMENT", Type: models.TokenTypeKeyword},
	{Word: "NOMINVALUE", Type: models.TokenTypeKeyword},
	{Word: "NOMAXVALUE", Type: models.TokenTypeKeyword},
}
