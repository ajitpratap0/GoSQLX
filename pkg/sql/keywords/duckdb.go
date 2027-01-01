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

import "github.com/ajitpratap0/GoSQLX/pkg/models"

// DUCKDB_SPECIFIC contains the DuckDB keywords that are not in the base
// keyword set. QUALIFY, PIVOT, UNPIVOT, LAMBDA and SUMMARIZE are reserved in
// DuckDB (duckdb_keywords()); the others are contextual.
var DUCKDB_SPECIFIC = []Keyword{
	// Queries.
	{Word: "QUALIFY", Type: models.TokenTypeKeyword, Reserved: true, ReservedForTableAlias: true},
	{Word: "PIVOT", Type: models.TokenTypeKeyword, Reserved: true, ReservedForTableAlias: true},
	{Word: "UNPIVOT", Type: models.TokenTypeKeyword, Reserved: true, ReservedForTableAlias: true},
	{Word: "PIVOT_WIDER", Type: models.TokenTypeKeyword, Reserved: true, ReservedForTableAlias: true},
	{Word: "PIVOT_LONGER", Type: models.TokenTypeKeyword, Reserved: true, ReservedForTableAlias: true},
	{Word: "LAMBDA", Type: models.TokenTypeKeyword, Reserved: true},
	{Word: "SUMMARIZE", Type: models.TokenTypeKeyword, Reserved: true},
	{Word: "ASOF", Type: models.TokenTypeKeyword, ReservedForTableAlias: true},
	{Word: "POSITIONAL", Type: models.TokenTypeKeyword, ReservedForTableAlias: true},
	{Word: "SEMI", Type: models.TokenTypeKeyword, ReservedForTableAlias: true},
	{Word: "ANTI", Type: models.TokenTypeKeyword, ReservedForTableAlias: true},
	{Word: "ILIKE", Type: models.TokenTypeKeyword},
	{Word: "GLOB", Type: models.TokenTypeKeyword},
	{Word: "SIMILAR", Type: models.TokenTypeKeyword},
	{Word: "EXCLUDE", Type: models.TokenTypeKeyword},
	{Word: "TRY_CAST", Type: models.TokenTypeKeyword},
	{Word: "MATERIALIZED", Type: models.TokenTypeKeyword},
	{Word: "RECURSIVE", Type: models.TokenTypeKeyword},

	// Statements.
	{Word: "MACRO", Type: models.TokenTypeKeyword},
	{Word: "ATTACH", Type: models.TokenTypeKeyword},
	{Word: "DETACH", Type: models.TokenTypeKeyword},
	{Word: "INSTALL", Type: models.TokenTypeKeyword},
	{Word: "LOAD", Type: models.TokenTypeKeyword},
	{Word: "EXPORT", Type: models.TokenTypeKeyword},
	{Word: "IMPORT", Type: models.TokenTypeKeyword},
	{Word: "CHECKPOINT", Type: models.TokenTypeKeyword},
	{Word: "PRAGMA", Type: models.TokenTypeKeyword},
	{Word: "SECRET", Type: models.TokenTypeKeyword},
	{Word: "PERSISTENT", Type: models.TokenTypeKeyword},
	{Word: "VACUUM", Type: models.TokenTypeKeyword},

	// Types.
	{Word: "STRUCT", Type: models.TokenTypeKeyword},
	{Word: "MAP", Type: models.TokenTypeKeyword},
	{Word: "HUGEINT", Type: models.TokenTypeKeyword},
	{Word: "UHUGEINT", Type: models.TokenTypeKeyword},
	{Word: "UBIGINT", Type: models.TokenTypeKeyword},
	{Word: "UINTEGER", Type: models.TokenTypeKeyword},
	{Word: "USMALLINT", Type: models.TokenTypeKeyword},
	{Word: "UTINYINT", Type: models.TokenTypeKeyword},
	{Word: "TINYINT", Type: models.TokenTypeKeyword},
	{Word: "BITSTRING", Type: models.TokenTypeKeyword},
}
