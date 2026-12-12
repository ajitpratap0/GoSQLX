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

Source and target dialects:
  mysql, postgresql (postgres), sqlite, sqlserver (mssql), oracle,
  snowflake, clickhouse, mariadb

Any source/target combination is accepted. Dialect-specific rewrites cover a
subset of SQL features, so coverage is best-effort. A construct that the tool
knows is translated correctly or the command exits 1 with an error that names
it (for example ClickHouse FINAL, MySQL ON DUPLICATE KEY UPDATE, Oracle ROWNUM
or (+) for another target). The output is also re-parsed with the target
dialect's parser, and SQL it rejects is an error, never printed. A function
that is in no table passes through unchecked, so review the output.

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
	// The transpile dialect list is deliberately separate from
	// keywords.DialectNames(): it names the dialects parseDialectFlag maps for
	// gosqlx.Transpile (and accepts the postgres/mssql aliases).
	transpileCmd.Flags().String("from", "mysql", "Source dialect (mysql, postgres, sqlite, sqlserver, oracle, snowflake, clickhouse, mariadb)")
	transpileCmd.Flags().String("to", "postgres", "Target dialect (mysql, postgres, sqlite, sqlserver, oracle, snowflake, clickhouse, mariadb)")
	rootCmd.AddCommand(transpileCmd)
}

// parseDialectFlag converts a dialect name string to a keywords.SQLDialect value.
func parseDialectFlag(s string) (keywords.SQLDialect, error) {
	switch canonicalDialect(strings.ToLower(s)) {
	case "mysql":
		return keywords.DialectMySQL, nil
	case "postgresql":
		return keywords.DialectPostgreSQL, nil
	case "sqlite":
		return keywords.DialectSQLite, nil
	case "sqlserver":
		return keywords.DialectSQLServer, nil
	case "oracle":
		return keywords.DialectOracle, nil
	case "snowflake":
		return keywords.DialectSnowflake, nil
	case "clickhouse":
		return keywords.DialectClickHouse, nil
	case "mariadb":
		return keywords.DialectMariaDB, nil
	default:
		return keywords.DialectGeneric, fmt.Errorf(
			"unknown dialect %q; valid: mysql, postgres, sqlite, sqlserver, oracle, snowflake, clickhouse, mariadb", s)
	}
}
