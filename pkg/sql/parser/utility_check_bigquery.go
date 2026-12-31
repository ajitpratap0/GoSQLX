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

// bigqueryUtilityForms are the statement forms of BigQuery.
var bigqueryUtilityForms = []utilityForm{
	{"RAISE", dialectBigQuery, `RAISE [USING MESSAGE = <expr>]`},
	{"RETURN", dialectBigQuery, `RETURN`},
	{"LOAD", dialectBigQuery, `LOAD DATA {INTO | OVERWRITE} [{TEMP | TEMPORARY} TABLE] <name> [PARTITIONS ( <expr>,... )] [( {<id> <type> [NOT NULL] [OPTIONS <eqopts>]},... )] [PARTITION BY <expr>] [CLUSTER BY <id>,...] [OPTIONS <eqopts>]
		FROM FILES <eqopts> [WITH PARTITION COLUMNS [( {<id> <type>},... )]] [WITH CONNECTION {DEFAULT | <name>}]`},
	{"EXPORT", dialectBigQuery, `EXPORT DATA [WITH CONNECTION {DEFAULT | <name>}] OPTIONS <eqopts> AS <query>`},
	{"EXPORT", dialectBigQuery, `EXPORT MODEL <name> [OPTIONS <eqopts>]`},
	{"SET", dialectBigQuery, `SET {<name> | <var>} = {<expr> | <num>}`},
	{"SET", dialectBigQuery, `SET ( {<name> | <var>},... ) = <expr>`},
	{"ASSERT", dialectBigQuery, `ASSERT <expr> [AS <str>]`},
	{"EXECUTE", dialectBigQuery, `EXECUTE IMMEDIATE <expr> [INTO <id>,...] [USING {<expr> [AS <id>]},...]`},
	{"UNDROP", dialectBigQuery, `UNDROP {SCHEMA | TABLE} $INX <name> [OPTIONS <eqopts>]`},
	{"CREATE SCHEMA", dialectBigQuery, `CREATE [EXTERNAL] SCHEMA $INX <name> [DEFAULT COLLATE <str>] [OPTIONS <eqopts>]`},
	{"ALTER SCHEMA", dialectBigQuery, `ALTER SCHEMA $IFX <name> {SET {DEFAULT COLLATE <str> | OPTIONS <eqopts>} | {ADD | DROP} REPLICA <id> [OPTIONS <eqopts>]}`},
	{"ALTER VIEW|ALTER MATERIALIZED|ALTER MATERIALIZED VIEW", dialectBigQuery, `ALTER [MATERIALIZED] VIEW $IFX <name> SET OPTIONS <eqopts>`},
	{"DROP SCHEMA", dialectBigQuery, `DROP [EXTERNAL] SCHEMA $IFX <name> [CASCADE | RESTRICT]`},
	{"DROP FUNCTION|DROP PROCEDURE|DROP EXTERNAL TABLE|DROP MODEL|DROP SNAPSHOT TABLE|DROP TABLE FUNCTION", dialectBigQuery, `DROP {FUNCTION | PROCEDURE | EXTERNAL TABLE | MODEL | SNAPSHOT TABLE | TABLE FUNCTION} $IFX <name>`},
	{"DROP ROW|DROP SEARCH|DROP ALL", dialectBigQuery, `DROP {ROW ACCESS POLICY $IFX <id> | ALL ROW ACCESS POLICIES | SEARCH INDEX $IFX <id>} ON <name>`},
	{"CREATE EXTERNAL TABLE", dialectBigQuery, `CREATE [OR REPLACE] EXTERNAL TABLE $INX <name> [( {<id> <type> [NOT NULL] [OPTIONS <eqopts>]},... )] [WITH CONNECTION {DEFAULT | <name>}] [WITH PARTITION COLUMNS [( {<id> <type>},... )]] OPTIONS <eqopts>`},
	{"CREATE SNAPSHOT TABLE", dialectBigQuery, `CREATE SNAPSHOT TABLE $INX <name> CLONE <name> [FOR SYSTEM_TIME AS OF <expr>] [OPTIONS <eqopts>]`},
	{"CREATE ROW", dialectBigQuery, `CREATE [OR REPLACE] ROW ACCESS POLICY $INX <id> ON <name> [GRANT TO ( <str>,... )] FILTER USING ( <expr> )`},
	{"CREATE MODEL", dialectBigQuery, `CREATE [OR REPLACE] MODEL $INX <name> [REMOTE WITH CONNECTION {DEFAULT | <name>}] [OPTIONS <eqopts>] [AS <query>]`},
	{"ALTER TABLE", dialectBigQuery, `SET {OPTIONS <eqopts> | DEFAULT COLLATE <str>}`},
	{"ALTER TABLE", dialectBigQuery, `ALTER COLUMN $IFX <id> SET OPTIONS <eqopts>`},
}
