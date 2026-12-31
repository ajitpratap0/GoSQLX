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
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/cmdutil"
	"github.com/ajitpratap0/GoSQLX/cmd/gosqlx/internal/validate"
	"github.com/ajitpratap0/GoSQLX/pkg/gosqlx"
	"github.com/ajitpratap0/GoSQLX/pkg/sql/keywords"
)

var transpileCmd = &cobra.Command{
	Use:   "transpile [SQL|file]",
	Short: "Convert SQL from one dialect to another",
	Long: `Transpile SQL between dialects.

Source and target dialects (case-insensitive):
  generic, postgresql, mysql, mariadb, sqlserver, oracle, sqlite, snowflake,
  bigquery, redshift, clickhouse
Aliases: ansi, bq, ch, mssql, pg, pl/sql, plsql, postgres, sql-server,
  sql_server, sqlite3, standard, tsql

Any source/target combination is accepted. DuckDB (duckdb) can be parsed and
formatted but not translated yet, so it is refused here. Dialect-specific rewrites cover a
subset of SQL features, so coverage is best-effort. A construct that the tool
knows is translated correctly or the command exits 1 with an error that names
it (for example ClickHouse FINAL, MySQL ON DUPLICATE KEY UPDATE, Oracle ROWNUM
other than WHERE ROWNUM <= n, or (+) for another target). The output is also
re-parsed with the target dialect's parser, and SQL it rejects is an error,
never printed. Several such constructs are listed in one error. A function that
is in no table passes through unchecked, so review the output.

Comments are kept. Optimizer hints and MySQL executable comments become plain
comments for another dialect.

SQL can be given as a positional argument (inline SQL or a file path) or piped
via stdin ("-" or no argument). Input with no statements (empty, whitespace,
comments or only ";") prints nothing and exits 0.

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

		sql, notFound, err := transpileInput(cmd, args)
		if err != nil {
			return err
		}

		var opts gosqlx.TranspileOptions
		if path, _ := cmd.Flags().GetString("schema"); path != "" {
			limit, err := cmdutil.MaxFileSizeFor(path, configWarnings(cmd))
			if err != nil {
				return fmt.Errorf("--schema: %w", err)
			}
			data, err := validate.ReadInputFile(path, limit)
			if err != nil {
				return fmt.Errorf("--schema: %w", err)
			}
			opts.Schema = string(data)
			if opts.Schema == "" {
				opts.Schema = "\n" // an empty file is a schema without tables, not no schema
			}
		}
		result, err := gosqlx.TranspileWithOptions(sql, from, to, opts)
		if err != nil {
			if notFound != nil {
				// The argument names no file and is not SQL either: it may
				// be a mistyped path or broken SQL, so report both.
				return fmt.Errorf("%w; as inline SQL: transpile: %w", notFound, err)
			}
			return fmt.Errorf("transpile: %w", err)
		}
		out, finish := outputSink(cmd)
		if result != "" {
			// Input with no statements transpiles to nothing: print nothing.
			fmt.Fprintln(out, result)
		}
		return finish()
	},
}

// transpileInput reads the SQL to transpile the way the other commands read
// their input: piped stdin (no argument or "-"), a file path, or inline SQL.
// Stdin and inline SQL are kept as written, so error positions match the input.
// An empty file, empty stdin and a blank argument are input with no
// statements, which transpiles to nothing.
//
// An argument that names no file is inline SQL, even when it looks like a
// path: compact SQL such as SELECT[a]FROM[t] or SELECT(1)/2 has no spaces and
// contains path characters, and transpile has always accepted it. notFound
// then holds the missing-file error, reported with the transpile error only
// if the argument does not transpile either (a mistyped missing.sql).
func transpileInput(cmd *cobra.Command, args []string) (sql string, notFound, err error) {
	if len(args) == 0 || args[0] == "-" {
		if !ShouldReadFromStdin(args) {
			return "", nil, fmt.Errorf("no SQL provided: pass SQL or a file path as an argument, or pipe SQL via stdin")
		}
		content, err := ReadFromStdin()
		if err != nil {
			return "", nil, fmt.Errorf("reading stdin: %w", err)
		}
		if err := ValidateStdinInput(content); err != nil {
			return "", nil, fmt.Errorf("stdin validation failed: %w", err)
		}
		return string(content), nil, nil
	}
	maxFileSize, err := cmdutil.MaxFileSizeFor(args[0], configWarnings(cmd))
	if err != nil {
		return "", nil, err
	}
	input, err := DetectAndReadInputLimit(args[0], maxFileSize)
	switch {
	case errors.Is(err, ErrEmptyFile):
		return "", nil, nil
	case errors.Is(err, ErrFileNotFound):
		return args[0], err, nil
	case err != nil:
		return "", nil, err
	}
	return string(input.Content), nil, nil
}

func init() {
	transpileCmd.Flags().String("from", "mysql", "Source dialect: "+validDialectsText()+"; aliases: "+dialectAliasText())
	transpileCmd.Flags().String("to", "postgres", "Target dialect: "+validDialectsText()+"; aliases: "+dialectAliasText())
	transpileCmd.Flags().String("schema", "", "File with the CREATE TABLE statements of the source, read for column types and unique keys")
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
