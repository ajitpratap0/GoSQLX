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

package cmd

import (
	"strings"

	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

// normalizeDialectFlag resolves the dialect flag value *name in place with
// keywords.ResolveDialect, the one resolver every surface shares: matching is
// case-insensitive and the aliases of keywords.DialectAliases (pg, mssql,
// ch, bq, ...) map to their canonical dialects. Unknown dialects are rejected.
// Every command that takes --dialect calls it first.
func normalizeDialectFlag(name *string) error {
	d, err := keywords.ResolveDialect(*name)
	if err != nil {
		return err
	}
	*name = string(d)
	return nil
}

// dialectAliasText lists the accepted aliases for help and error messages,
// e.g. "ansi, bq, ch, mssql, pg, pl/sql, plsql, postgres, ...".
func dialectAliasText() string {
	return strings.Join(keywords.DialectAliases(), ", ")
}
