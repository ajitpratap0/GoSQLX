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

package transpiler

// Alias keys for the ClickHouse alias references (#1042,
// clickhouse_alias.go). The expression copies they need are cloneExpression
// (null_ordering_clone.go).
//
// A bare GROUP BY key that names a select-list alias is copied as written
// from every other source. PostgreSQL, MySQL, MariaDB, SQLite and Oracle read
// such a name as a column of the FROM tables first (live: PostgreSQL 17,
// MySQL 8.4), and transpile cannot see the tables, so writing the aliased
// expression would change the grouping whenever a table has a column of that
// name. Copied, the key means the same column in SQL Server, or fails there
// (error 207) when the source meant the alias.

// aggregateNames are the standard aggregate functions (and a few ClickHouse
// ones); an alias of one cannot be a GROUP BY key (isAggregateName).
var aggregateNames = map[string]struct{}{
	"count": {}, "sum": {}, "avg": {}, "min": {}, "max": {}, "array_agg": {},
	"string_agg": {}, "listagg": {}, "group_concat": {}, "stddev": {},
	"stddev_pop": {}, "stddev_samp": {}, "variance": {}, "var_pop": {},
	"var_samp": {}, "bit_and": {}, "bit_or": {}, "bool_and": {}, "bool_or": {},
	"every": {}, "json_agg": {}, "jsonb_agg": {}, "json_arrayagg": {},
	"json_objectagg": {}, "percentile_cont": {}, "percentile_disc": {},
	"count_big": {}, "checksum_agg": {}, "grouping": {}, "grouping_id": {},
	"any_value": {}, "median": {}, "mode": {}, "corr": {}, "covar_pop": {},
	"covar_samp": {}, "uniq": {}, "uniqexact": {}, "grouparray": {},
	"argmax": {}, "argmin": {},
}
