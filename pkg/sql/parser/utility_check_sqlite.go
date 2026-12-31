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

// sqliteUtilityForms are the statement forms of SQLite.
var sqliteUtilityForms = []utilityForm{
	{"ATTACH", dialectSQLite, `ATTACH [DATABASE] <expr> AS {<id> | <str>}`},
	{"DETACH", dialectSQLite, `DETACH [DATABASE] {<id> | <str>}`},
	{"REINDEX", dialectSQLite, `REINDEX [<name>]`},
	{"DROP TRIGGER", dialectSQLite, `DROP TRIGGER $IFX <name>`},
	{"CREATE VIRTUAL TABLE", dialectSQLite, `CREATE VIRTUAL TABLE $INX <name> USING <id> [( [{<id> | <str> | <num> | = | <opts>}... [{, {<id> | <str> | <num> | = | <opts>}...}...]] )]`},
}
