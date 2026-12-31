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

// Package dialectnames is the inventory of every dialect name that some
// entry point accepted before the dialect resolvers were unified (v1.17,
// origin/main before the one-resolver change). Tests of each surface (CLI,
// WASM, C binding, MCP, LSP, library) range over Accepted to check that every
// such name still resolves, and to the same dialect, on every surface.
package dialectnames

// Name is one accepted dialect name and the canonical dialect it stands for.
type Name struct {
	// Name is the spelling a caller passed.
	Name string
	// Canonical is the canonical dialect name (keywords.SQLDialect value).
	Canonical string
	// AcceptedBy names the pre-unification entry points that accepted Name.
	AcceptedBy string
}

const (
	// everywhere: keywords.IsValidDialect (CLI --dialect, config files, MCP,
	// WASM, C binding, LSP, fingerprint, gosqlx.*WithDialect, highlight) and
	// dialect.Parse (SplitStatements, Tokenizer.SetDialect,
	// parser.WithDialect, transpiler capabilities).
	everywhere = "all"
	// cliAlias: the CLI alias map (cmd/gosqlx/cmd/dialect_alias.go) and
	// dialect.Parse.
	cliAlias = "CLI --dialect/--from/--to aliases, dialect.Parse"
	// parseAlias: dialect.Parse only, i.e. SplitStatements,
	// Tokenizer.SetDialect, parser.WithDialect, the transpiler's
	// capability lookups, internal/namequote and internal/dropcheck.
	parseAlias = "dialect.Parse (SplitStatements, Tokenizer.SetDialect, parser.WithDialect, transpiler)"
	// caseVariant: other casings and surrounding spaces, accepted by
	// dialect.Parse, SplitStatements, the CLI transpile flags and (casing
	// only) the LSP initializationOptions.
	caseVariant = "dialect.Parse, CLI transpile, LSP (case-insensitive)"
)

// Accepted lists every dialect name accepted by at least one entry point
// before unification. No name mapped to different dialects in different
// places.
var Accepted = []Name{
	// The 11 canonical names.
	{"generic", "generic", everywhere},
	{"postgresql", "postgresql", everywhere},
	{"mysql", "mysql", everywhere},
	{"mariadb", "mariadb", everywhere},
	{"sqlserver", "sqlserver", everywhere},
	{"oracle", "oracle", everywhere},
	{"sqlite", "sqlite", everywhere},
	{"snowflake", "snowflake", everywhere},
	{"bigquery", "bigquery", everywhere},
	{"redshift", "redshift", everywhere},
	{"clickhouse", "clickhouse", everywhere},
	{"duckdb", "duckdb", everywhere},

	// CLI aliases (also accepted by dialect.Parse).
	{"postgres", "postgresql", cliAlias},
	{"pg", "postgresql", cliAlias},
	{"mssql", "sqlserver", cliAlias},
	{"tsql", "sqlserver", cliAlias},
	{"sql-server", "sqlserver", cliAlias},
	{"sqlite3", "sqlite", cliAlias},

	// dialect.Parse-only aliases.
	{"sql_server", "sqlserver", parseAlias},
	{"plsql", "oracle", parseAlias},
	{"pl/sql", "oracle", parseAlias},
	{"ch", "clickhouse", parseAlias},
	{"bq", "bigquery", parseAlias},
	{"ansi", "generic", parseAlias},
	{"standard", "generic", parseAlias},

	// Casing and whitespace.
	{"PostgreSQL", "postgresql", caseVariant},
	{"MSSQL", "sqlserver", caseVariant},
	{" mysql ", "mysql", caseVariant},
	{"BigQuery", "bigquery", caseVariant},
	{"CH", "clickhouse", caseVariant},
	{"PL/SQL", "oracle", caseVariant},
	{"ANSI", "generic", caseVariant},
	{"Sql_Server", "sqlserver", caseVariant},
}
