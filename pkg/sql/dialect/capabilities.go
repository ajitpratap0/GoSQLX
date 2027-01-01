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

// Package dialect provides typed SQL dialect identity and capability flags
// for GoSQLX. Use Capabilities() on a Dialect to feature-gate parser logic
// instead of string comparisons such as `p.dialect == "postgresql"`.
//
// The typed Dialect constants in this package are the long-term replacement
// for scattered `p.dialect == "..."` comparisons in the parser. Consumers
// should prefer Dialect / Capabilities over string comparison so that:
//
//   - typos are caught at compile time;
//   - adding a new dialect is a single-file change (adding a case to
//     Capabilities()) rather than a grep-audit of dozens of parser files;
//   - feature detection is intent-revealing ("supports QUALIFY") rather than
//     implementation-coupled ("is Snowflake or BigQuery").
//
// Backward compatibility:
//
//   - The parser.Parser struct keeps its string `dialect` field and its
//     string-returning Dialect() method for the v1.x series.
//   - Migration happens call-site by call-site as scheduled for v2.0.
package dialect

import (
	"slices"
	"strings"
)

// Dialect is a typed SQL dialect identifier. The zero value is Unknown
// (empty string), which means "no dialect specified" and selects the
// permissive default capability set.
type Dialect string

// Dialect constants. String values match the keywords.SQLDialect values to
// allow round-tripping through the legacy string field on the parser.
const (
	// Unknown is the zero value; no dialect has been explicitly selected.
	// Matches the behaviour of an empty parser.dialect string field and
	// yields the permissive default capability set.
	Unknown Dialect = ""

	// PostgreSQL is the PostgreSQL dialect (https://www.postgresql.org/docs/).
	PostgreSQL Dialect = "postgresql"

	// MySQL is the MySQL / Percona dialect (https://dev.mysql.com/doc/).
	MySQL Dialect = "mysql"

	// MariaDB is the MariaDB dialect (https://mariadb.com/kb/en/).
	// Superset of MySQL 5.7 syntax plus SEQUENCE, system-versioned tables,
	// CONNECT BY, and index visibility controls.
	MariaDB Dialect = "mariadb"

	// SQLServer is Microsoft SQL Server / T-SQL
	// (https://learn.microsoft.com/sql/t-sql/).
	SQLServer Dialect = "sqlserver"

	// Oracle is Oracle Database / PL-SQL
	// (https://docs.oracle.com/en/database/oracle/oracle-database/).
	Oracle Dialect = "oracle"

	// SQLite is SQLite (https://www.sqlite.org/lang.html).
	SQLite Dialect = "sqlite"

	// Snowflake is Snowflake (https://docs.snowflake.com/).
	Snowflake Dialect = "snowflake"

	// ClickHouse is ClickHouse (https://clickhouse.com/docs/).
	ClickHouse Dialect = "clickhouse"

	// BigQuery is Google BigQuery
	// (https://cloud.google.com/bigquery/docs/reference/standard-sql/).
	BigQuery Dialect = "bigquery"

	// Redshift is Amazon Redshift
	// (https://docs.aws.amazon.com/redshift/latest/dg/).
	Redshift Dialect = "redshift"

	// DuckDB is DuckDB (https://duckdb.org/docs/stable/sql/introduction).
	DuckDB Dialect = "duckdb"

	// Generic represents standard/ANSI SQL with no dialect-specific
	// features. It is distinct from Unknown: Generic explicitly means
	// "parse standard SQL only"; Unknown means "no choice has been made".
	// Standard SQL here includes constructs the standard itself defines,
	// such as table-valued functions in FROM (SQL:2003 TABLE(...)); it
	// excludes dialect-only operators like PostgreSQL's <->.
	Generic Dialect = "generic"
)

// aliasNames is the one table of alternative dialect names: Parse and
// keywords.ResolveDialect (the resolver every surface uses) both read it.
// Keys are lower case.
//
// The table is the union of every alias any entry point accepted before the
// resolvers were unified (v1.18): the CLI --dialect aliases (postgres, pg,
// mssql, tsql, sql-server, sqlite3) and the aliases of dialect.Parse, which
// SplitStatements, Tokenizer.SetDialect, parser.WithDialect and the
// transpiler used (ch, bq, ansi, standard, plsql, pl/sql, sql_server).
// Removing an entry rejects a name that was accepted before, so do not.
var aliasNames = map[string]Dialect{
	"postgres":   PostgreSQL,
	"pg":         PostgreSQL,
	"mssql":      SQLServer,
	"tsql":       SQLServer,
	"sql-server": SQLServer,
	"sql_server": SQLServer,
	"sqlite3":    SQLite,
	"plsql":      Oracle,
	"pl/sql":     Oracle,
	"ch":         ClickHouse,
	"bq":         BigQuery,
	"ansi":       Generic,
	"standard":   Generic,
}

// AliasOf returns the dialect an alternative name such as "pg" or "mssql"
// stands for, and false when name is not an alias. Matching is
// case-insensitive and ignores surrounding whitespace.
func AliasOf(name string) (Dialect, bool) {
	d, ok := aliasNames[strings.ToLower(strings.TrimSpace(name))]
	return d, ok
}

// AliasNames returns the accepted alternative dialect names, sorted.
func AliasNames() []string {
	names := make([]string, 0, len(aliasNames))
	for n := range aliasNames {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// Parse normalises a free-form dialect string to a typed Dialect. The match
// is case-insensitive, ignores surrounding whitespace and accepts the
// aliases of AliasNames ("postgres" -> PostgreSQL, "mssql" -> SQLServer),
// the same names keywords.ResolveDialect accepts. Unknown strings map to
// Unknown.
//
// Empty input returns Unknown.
func Parse(s string) Dialect {
	if s == "" {
		return Unknown
	}
	// A canonical name as written (the common case: callers pass the
	// constants) needs no case folding or trimming.
	if d := Dialect(s); d.IsValid() {
		return d
	}
	n := strings.ToLower(strings.TrimSpace(s))
	switch n {
	case "postgresql":
		return PostgreSQL
	case "mysql":
		return MySQL
	case "mariadb":
		return MariaDB
	case "sqlserver":
		return SQLServer
	case "oracle":
		return Oracle
	case "sqlite":
		return SQLite
	case "snowflake":
		return Snowflake
	case "clickhouse":
		return ClickHouse
	case "bigquery":
		return BigQuery
	case "redshift":
		return Redshift
	case "generic":
		return Generic
	case "duckdb":
		return DuckDB
	}
	if d, ok := aliasNames[n]; ok {
		return d
	}
	return Unknown
}

// String satisfies fmt.Stringer. Returns the canonical lowercase dialect
// identifier, or the empty string for Unknown.
func (d Dialect) String() string { return string(d) }

// SupportsParallelWith reports whether independent DDL statements may run
// as one PARALLEL WITH query. Keep this rare check out of the cached flags.
func (d Dialect) SupportsParallelWith() bool { return d == ClickHouse }

// IsValid reports whether d is a recognised dialect (not Unknown).
func (d Dialect) IsValid() bool {
	switch d {
	case PostgreSQL, MySQL, MariaDB, SQLServer, Oracle, SQLite,
		Snowflake, ClickHouse, BigQuery, Redshift, Generic, DuckDB:
		return true
	default:
		return false
	}
}

// Capabilities describes which optional SQL features a dialect supports.
// This is the long-term replacement for scattered `p.dialect == "..."`
// string comparisons in the parser.
//
// Fields are intentionally kept to genuine feature-gated capabilities:
// each flag should correspond to at least one existing parser branch that
// would otherwise require string comparison. If a feature is supported by
// every dialect (e.g. SELECT, basic WHERE), it does not belong here.
type Capabilities struct {
	// --- Query clauses ---

	// SupportsQualify indicates QUALIFY clause support
	// (Snowflake, BigQuery, ClickHouse, Redshift, Databricks, DuckDB).
	SupportsQualify bool

	// SupportsArrayJoin indicates ARRAY JOIN clause support (ClickHouse).
	SupportsArrayJoin bool

	// SupportsPrewhere indicates PREWHERE clause support (ClickHouse).
	SupportsPrewhere bool

	// SupportsSample indicates SAMPLE / TABLESAMPLE clause support
	// (ClickHouse SAMPLE, standard TABLESAMPLE in PostgreSQL, SQL Server,
	// Snowflake).
	SupportsSample bool

	// SupportsTimeTravel indicates AT/BEFORE time-travel clauses
	// (Snowflake AT/BEFORE, Oracle FLASHBACK).
	SupportsTimeTravel bool

	// SupportsMatchRecognize indicates MATCH_RECOGNIZE row-pattern
	// recognition (Oracle 12c+, Snowflake, BigQuery, Trino).
	SupportsMatchRecognize bool

	// SupportsPivotUnpivot indicates PIVOT / UNPIVOT support
	// (Oracle 11g+, SQL Server, Snowflake, BigQuery, Redshift, Databricks).
	SupportsPivotUnpivot bool

	// SupportsWindowIgnoreNulls indicates IGNORE NULLS / RESPECT NULLS in
	// window functions (Oracle, Snowflake, SQL Server, Redshift, BigQuery).
	SupportsWindowIgnoreNulls bool

	// SupportsConnectBy indicates CONNECT BY / START WITH hierarchical
	// queries (Oracle, Snowflake, MariaDB 10.2+, Redshift).
	SupportsConnectBy bool

	// --- Row limiting ---

	// SupportsTop indicates TOP N row limiting
	// (SQL Server, Snowflake, Redshift, ClickHouse, Sybase).
	SupportsTop bool

	// SupportsLimitOffset indicates LIMIT / OFFSET row limiting
	// (PostgreSQL, MySQL, MariaDB, SQLite, ClickHouse, Snowflake,
	// BigQuery, Redshift).
	SupportsLimitOffset bool

	// SupportsFetchFirst indicates standard SQL FETCH FIRST / OFFSET
	// (Oracle 12c+, SQL Server 2012+, PostgreSQL, DB2).
	SupportsFetchFirst bool

	// --- DML features ---

	// SupportsMerge indicates MERGE statement support
	// (SQL Server, Oracle, Snowflake, PostgreSQL 15+, BigQuery,
	// ClickHouse 23.3+, MariaDB; NOT SQLite or classic MySQL).
	SupportsMerge bool

	// SupportsReturning indicates RETURNING clause on DML
	// (PostgreSQL, Oracle, SQLite 3.35+, MariaDB, BigQuery).
	SupportsReturning bool

	// SupportsDMLTargetHints indicates SQL Server WITH (hint, ...) on UPDATE and DELETE targets.
	SupportsDMLTargetHints bool

	// SupportsCompoundReturning indicates the SQL Server OUTPUT clause,
	// which is similar to RETURNING but has different syntax and can emit
	// into a result set or a table.
	SupportsCompoundReturning bool

	// SupportsDistinctOn indicates SELECT DISTINCT ON (...) syntax
	// (PostgreSQL-only, not standard SQL).
	SupportsDistinctOn bool

	// SupportsMaterializedView indicates MATERIALIZED VIEW DDL
	// (PostgreSQL, Oracle, Snowflake, ClickHouse, Redshift, BigQuery,
	// Databricks).
	SupportsMaterializedView bool

	// SupportsIndexHints indicates MySQL-style USE INDEX / FORCE INDEX /
	// IGNORE INDEX table hints (MySQL, MariaDB).
	SupportsIndexHints bool

	// --- Identifier quoting ---

	// SupportsBracketQuoting indicates [column] identifier quoting
	// (SQL Server, MS Access).
	SupportsBracketQuoting bool

	// SupportsBacktickQuoting indicates `column` identifier quoting
	// (MySQL, MariaDB, ClickHouse, BigQuery, Snowflake for some contexts).
	SupportsBacktickQuoting bool

	// SupportsDoubleQuoteIdentifier indicates "column" as identifier
	// (standard SQL; supported by PostgreSQL, Oracle, SQLite, DB2,
	// Snowflake, Redshift, and SQL Server with QUOTED_IDENTIFIER ON).
	SupportsDoubleQuoteIdentifier bool

	// --- String and pattern matching ---

	// SupportsILike indicates case-insensitive LIKE via the ILIKE operator
	// (PostgreSQL, Snowflake, ClickHouse, DuckDB, Redshift).
	SupportsILike bool

	// --- Operators ---

	// PipesAsLogicalOr indicates that || is the logical OR operator (with OR
	// precedence) rather than string concatenation. This is the default in
	// MySQL and MariaDB unless the PIPES_AS_CONCAT SQL mode is enabled; the
	// parser exposes that mode through parser.WithPipesAsConcat. Every other
	// dialect treats || as concatenation.
	PipesAsLogicalOr bool

	// SupportsDistanceOp indicates the pg_trgm / pgvector distance
	// operators <-> and <#>. It is PostgreSQL-only syntax, not standard SQL, so the
	// generic dialect rejects it; the permissive no-dialect default accepts
	// it to match the parser's pre-typed-dialect PostgreSQL-ish behaviour
	// (same precedent as SupportsILike).
	SupportsDistanceOp bool

	// --- Expressions ---

	// SupportsCompositeFieldAccess indicates field selection on a
	// parenthesized value: (expr).field, (expr).* and (SELECT ...).field.
	// This is the SQL:1999 <field reference> on a row / composite value
	// (PostgreSQL composite types, BigQuery STRUCT values). Dialects without
	// composite row values (MySQL, MariaDB, SQL Server, SQLite, ...) reject it.
	SupportsCompositeFieldAccess bool

	// --- Table references ---

	// SupportsTableFunction indicates table-valued function calls in the
	// FROM / JOIN list: `SELECT * FROM generate_series(1, 3) AS t(x)`.
	// Standard SQL since SQL:2003 (the TABLE multiset value constructor),
	// and every dialect ships its own function family (PostgreSQL unnest,
	// SQL Server STRING_SPLIT / OPENJSON, SQLite json_each, Oracle
	// TABLE(...), MySQL JSON_TABLE, ClickHouse numbers, Snowflake FLATTEN),
	// so every dialect accepts the shape.
	SupportsTableFunction bool
}

// SupportsGoogleSQLScripting reports support for GoogleSQL routine definitions
// and procedural statements. Other engines have different block grammars.
func (d Dialect) SupportsGoogleSQLScripting() bool { return d == BigQuery }

// SupportsNthValueOrigin reports whether NTH_VALUE permits an explicit FROM
// FIRST or FROM LAST. MySQL implements FROM FIRST only.
func (d Dialect) SupportsNthValueOrigin(last bool) bool {
	return d == Oracle || d == Snowflake || (d == MySQL && !last)
}

// IsMySQLFamily reports whether d implements the common MySQL and MariaDB grammar.
func (d Dialect) IsMySQLFamily() bool {
	return d == MySQL || d == MariaDB
}

// SupportsTableQuery reports whether TABLE name is available in this query
// position. MariaDB accepts the standalone statement.
func (d Dialect) SupportsTableQuery(standalone bool) bool {
	return d == MySQL || standalone && d == MariaDB
}

// SupportsInlineForeignKey indicates a column constraint with explicit FOREIGN KEY before REFERENCES.
func (d Dialect) SupportsInlineForeignKey() bool {
	return d == Snowflake || d == SQLServer
}

// Capabilities returns the capability matrix for d.
//
// For Unknown, the returned Capabilities is the "permissive default": flags
// that correspond to widely-supported standard SQL features are enabled so
// that callers who never call WithDialect keep working. Dialect-specific
// extensions (QUALIFY, ARRAY JOIN, PREWHERE, etc.) are disabled in the
// permissive default.
func (d Dialect) Capabilities() Capabilities {
	switch d {

	case PostgreSQL:
		return Capabilities{
			SupportsSample:                true, // TABLESAMPLE
			SupportsPivotUnpivot:          false,
			SupportsLimitOffset:           true,
			SupportsFetchFirst:            true, // SQL:2008 fetch
			SupportsMerge:                 true, // PG 15+
			SupportsReturning:             true,
			SupportsDistinctOn:            true, // PG-only
			SupportsMaterializedView:      true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsILike:                 true,
			SupportsCompositeFieldAccess:  true, // (row).field
			SupportsDistanceOp:            true, // pg_trgm / pgvector <->
			SupportsTableFunction:         true, // unnest, generate_series, ...
		}

	case MySQL:
		return Capabilities{
			SupportsLimitOffset:           true,
			SupportsMerge:                 false, // classic MySQL has no MERGE
			SupportsIndexHints:            true,
			SupportsBacktickQuoting:       true,
			SupportsDoubleQuoteIdentifier: true, // when ANSI_QUOTES is set
			PipesAsLogicalOr:              true, // unless PIPES_AS_CONCAT is set
			SupportsTableFunction:         true, // JSON_TABLE
		}

	case MariaDB:
		return Capabilities{
			SupportsLimitOffset:           true,
			SupportsMerge:                 true, // MariaDB supports MERGE-like INSERT .. ON DUPLICATE
			SupportsReturning:             true, // MariaDB 10.5+
			SupportsIndexHints:            true,
			SupportsConnectBy:             true, // MariaDB 10.2+
			SupportsBacktickQuoting:       true,
			SupportsDoubleQuoteIdentifier: true,
			PipesAsLogicalOr:              true, // unless PIPES_AS_CONCAT is set
			SupportsTableFunction:         true, // JSON_TABLE
		}

	case SQLServer:
		return Capabilities{
			SupportsSample:                true, // TABLESAMPLE
			SupportsPivotUnpivot:          true,
			SupportsTop:                   true,
			SupportsFetchFirst:            true, // 2012+
			SupportsMerge:                 true,
			SupportsDMLTargetHints:        true,
			SupportsCompoundReturning:     true, // OUTPUT clause
			SupportsBracketQuoting:        true,
			SupportsDoubleQuoteIdentifier: true, // with QUOTED_IDENTIFIER ON
			SupportsTableFunction:         true, // STRING_SPLIT, OPENJSON
		}

	case Oracle:
		return Capabilities{
			SupportsTimeTravel:            true, // FLASHBACK AS OF
			SupportsMatchRecognize:        true, // 12c+
			SupportsPivotUnpivot:          true, // 11g+
			SupportsWindowIgnoreNulls:     true,
			SupportsConnectBy:             true,
			SupportsFetchFirst:            true, // 12c+
			SupportsMerge:                 true,
			SupportsReturning:             true,
			SupportsMaterializedView:      true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsTableFunction:         true, // TABLE(...)
		}

	case SQLite:
		return Capabilities{
			SupportsLimitOffset:           true,
			SupportsMerge:                 false, // SQLite has no MERGE
			SupportsReturning:             true,  // 3.35+
			SupportsDoubleQuoteIdentifier: true,
			SupportsTableFunction:         true, // json_each, json_tree
			// SQLite also accepts bracket and backtick quoting for MySQL/
			// SQL Server compatibility, but that is a tokenizer-level detail
			// and not currently gated in the parser.
		}

	case Snowflake:
		return Capabilities{
			SupportsConnectBy:             true,
			SupportsQualify:               true,
			SupportsSample:                true,
			SupportsTimeTravel:            true, // AT/BEFORE
			SupportsMatchRecognize:        true,
			SupportsPivotUnpivot:          true,
			SupportsWindowIgnoreNulls:     true,
			SupportsTop:                   true,
			SupportsLimitOffset:           true,
			SupportsFetchFirst:            true,
			SupportsMerge:                 true,
			SupportsMaterializedView:      true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsILike:                 true,
			SupportsTableFunction:         true, // FLATTEN, GENERATOR
		}

	case ClickHouse:
		return Capabilities{
			SupportsQualify:               true, // 23.x+
			SupportsTop:                   true, // SELECT TOP n
			SupportsILike:                 true,
			SupportsArrayJoin:             true,
			SupportsPrewhere:              true,
			SupportsSample:                true,
			SupportsLimitOffset:           true,
			SupportsMerge:                 true, // ClickHouse 23.3+
			SupportsMaterializedView:      true,
			SupportsBacktickQuoting:       true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsTableFunction:         true, // numbers, remote, file, s3, url
		}

	case BigQuery:
		return Capabilities{
			SupportsQualify:               true,
			SupportsPivotUnpivot:          true,
			SupportsMatchRecognize:        true,
			SupportsWindowIgnoreNulls:     true,
			SupportsLimitOffset:           true,
			SupportsMerge:                 true,
			SupportsReturning:             true,
			SupportsMaterializedView:      true,
			SupportsBacktickQuoting:       true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsCompositeFieldAccess:  true, // (struct_expr).field
			SupportsTableFunction:         true, // UNNEST, TABLE
		}

	case Redshift:
		return Capabilities{
			SupportsQualify:               true,
			SupportsConnectBy:             true,
			SupportsTop:                   true, // SELECT TOP n
			SupportsPivotUnpivot:          true, // PIVOT / UNPIVOT
			SupportsSample:                true,
			SupportsWindowIgnoreNulls:     true,
			SupportsLimitOffset:           true,
			SupportsMerge:                 true,
			SupportsMaterializedView:      true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsILike:                 true,
			SupportsTableFunction:         true, // PG-compatible family
		}

	case DuckDB:
		return Capabilities{
			SupportsQualify:               true,
			SupportsSample:                true, // TABLESAMPLE and USING SAMPLE
			SupportsTimeTravel:            true, // AT (VERSION => n)
			SupportsPivotUnpivot:          true,
			SupportsWindowIgnoreNulls:     true,
			SupportsLimitOffset:           true,
			SupportsMerge:                 true, // 1.4+
			SupportsReturning:             true,
			SupportsDistinctOn:            true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsILike:                 true,
			SupportsCompositeFieldAccess:  true, // (struct_expr).field
			SupportsTableFunction:         true, // read_csv, range, unnest
		}

	case Generic:
		// Standard / ANSI SQL: fetch-first, merge, returning are all
		// in the standard; LIMIT is NOT.
		return Capabilities{
			SupportsFetchFirst:            true,
			SupportsMerge:                 true,
			SupportsReturning:             false, // RETURNING is PG/Oracle, not ANSI
			SupportsDoubleQuoteIdentifier: true,
			SupportsCompositeFieldAccess:  true, // SQL:1999 <field reference>
			SupportsTableFunction:         true, // SQL:2003 TABLE multiset
		}

	case Unknown:
		fallthrough
	default:
		// Permissive default: enable common features that most callers
		// will expect to "just work" when no dialect is set. This matches
		// the pre-typed-dialect behaviour where the parser defaulted to
		// PostgreSQL-ish leniency.
		return Capabilities{
			SupportsLimitOffset:           true,
			SupportsFetchFirst:            true,
			SupportsMerge:                 true,
			SupportsReturning:             true,
			SupportsDoubleQuoteIdentifier: true,
			SupportsILike:                 true,
			SupportsCompositeFieldAccess:  true, // PostgreSQL-ish default
			SupportsDistanceOp:            true, // PostgreSQL-ish default
			SupportsTableFunction:         true, // PostgreSQL-ish default
		}
	}
}

// JoinAlias reports whether an alias may name an entire joined table.
func (d Dialect) JoinAlias() bool {
	return d == PostgreSQL || d == DuckDB || d == SQLite
}

// NestedJoinConditions allows a JOIN inside the right operand before ON.
func (d Dialect) NestedJoinConditions() bool {
	return d == PostgreSQL || d == DuckDB || d == SQLServer || d == BigQuery
}

// ODBCEscapes covers scalar function, datetime and outer join escapes.
func (d Dialect) ODBCEscapes() bool {
	return d == MySQL || d == MariaDB || d == SQLServer
}

// QualifiedPivot permits a dotted column after PIVOT ... FOR.
func (d Dialect) QualifiedPivot() bool { return d == Snowflake || d == BigQuery }

// WrappedExists permits a parenthesized query expression inside EXISTS.
func (d Dialect) WrappedExists() bool {
	switch d {
	case PostgreSQL, MySQL, MariaDB, ClickHouse, BigQuery, DuckDB:
		return true
	}
	return false
}

// WrappedArrayQuery permits ARRAY((SELECT ...)).
func (d Dialect) WrappedArrayQuery() bool { return d == BigQuery || d == PostgreSQL || d == DuckDB }

// SubscriptField permits selecting a named field after an array index.
func (d Dialect) SubscriptField() bool {
	switch d {
	case PostgreSQL, Snowflake, ClickHouse, BigQuery, Redshift, DuckDB:
		return true
	}
	return false
}

// ZeroBasedSubscripts reports whether a[1] is the second element.
func (d Dialect) ZeroBasedSubscripts() bool {
	return d == Snowflake || d == BigQuery || d == Redshift
}

// SupportsPipeQueries reports whether a dialect uses |> to start query steps.
func (d Dialect) SupportsPipeQueries() bool {
	return d == BigQuery || d == ClickHouse
}

// SupportsStatementSettings reports whether the dialect accepts a trailing
// SETTINGS clause on supported DDL and DML statements.
func (d Dialect) SupportsStatementSettings() bool { return d == ClickHouse }

// SupportsJSONPassing reports which engines bind SQL expressions to
// variables in a SQL/JSON path using PASSING expr AS name.
func (d Dialect) SupportsJSONPassing() bool {
	return d == PostgreSQL || d == Oracle
}
