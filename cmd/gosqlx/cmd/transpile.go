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
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

var transpileCmd = &cobra.Command{
	Use:   "transpile [SQL]",
	Short: "Convert SQL from one dialect to another",
	Long: `Transpile SQL between dialects.

Source and target dialects (case-insensitive):
  generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake,
  bigquery, redshift, clickhouse
Aliases: ansi, bq, ch, mssql, pg, pl/sql, plsql, postgres, sql-server,
  sql_server, sqlite3, standard, tsql

Any source/target combination is accepted. Dialect-specific rewrites cover a
subset of SQL features, so coverage is best-effort. A construct that the tool
knows is translated correctly or the command exits 1 with an error that names
it (for example ClickHouse FINAL, MySQL ON DUPLICATE KEY UPDATE, Oracle ROWNUM
other than WHERE ROWNUM <= n, or (+) for another target). The output is also
re-parsed with the target dialect's parser, and SQL it rejects is an error,
never printed. A function that is in no table passes through unchecked, so
review the output.

SQL can be provided as a positional argument or piped via stdin.

Examples:
  gosqlx transpile --from mysql --to postgres "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY)"
  echo "SELECT * FROM users WHERE name ILIKE '%alice%'" | gosqlx transpile --from postgres --to mysql
  gosqlx transpile --from postgres --to sqlite "CREATE TABLE t (id SERIAL PRIMARY KEY, tags TEXT)"`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := rejectGlobalFormat(cmd); err != nil {
			return err
		}
		fromStr, _ := cmd.Flags().GetString("from")
		toStr, _ := cmd.Flags().GetString("to")

		from, err := parseDialectFlag(fromStr)
		if err != nil {
			return fmt.Errorf("--from: %w", err)
		}
		to, err := parseDialectFlag(toStr)
		if err != nil {
			return fmt.Errorf("--to: %w", err)
		}

		var sql string
		if len(args) > 0 {
			sql = args[0]
		} else {
			// Read from stdin.
			data, readErr := io.ReadAll(cmd.InOrStdin())
			if readErr != nil {
				return fmt.Errorf("reading stdin: %w", readErr)
			}
			sql = strings.TrimSpace(string(data))
		}

		if sql == "" {
			return fmt.Errorf("no SQL provided: pass as argument or via stdin")
		}

		result, err := gosqlx.Transpile(sql, from, to)
		if err != nil {
			return fmt.Errorf("transpile: %w", err)
		}
		out, finish := outputSink(cmd)
		fmt.Fprintln(out, result)
		return finish()
	},
}

func init() {
	transpileCmd.Flags().String("from", "mysql", "Source dialect: "+validDialectsText()+"; aliases: "+dialectAliasText())
	transpileCmd.Flags().String("to", "postgres", "Target dialect: "+validDialectsText()+"; aliases: "+dialectAliasText())
	rootCmd.AddCommand(transpileCmd)
}

// parseDialectFlag converts a dialect name string to a keywords.SQLDialect
// value with keywords.ResolveDialect, so transpile accepts every dialect and
// alias the other commands do, in any casing.
func parseDialectFlag(s string) (keywords.SQLDialect, error) {
	d, err := keywords.ResolveDialect(s)
	if err != nil {
		return keywords.DialectGeneric, err
	}
	if d == "" {
		return keywords.DialectGeneric, &keywords.UnknownDialectError{Name: s}
	}
	return d, nil
}
