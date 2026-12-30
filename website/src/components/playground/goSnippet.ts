// The Go program behind each answer, with the visitor's dialect and SQL filled in.

export const TASKS = [
  { id: "parse", label: "Inspect" },
  { id: "convert", label: "Convert" },
  { id: "scan", label: "Scan" },
  { id: "lint", label: "Lint" },
  { id: "format", label: "Format" },
] as const;
export type Task = (typeof TASKS)[number]["id"];

const DIALECT: Record<string, string> = {
  generic: "DialectGeneric",
  postgresql: "DialectPostgreSQL",
  mysql: "DialectMySQL",
  mariadb: "DialectMariaDB",
  sqlserver: "DialectSQLServer",
  oracle: "DialectOracle",
  sqlite: "DialectSQLite",
  snowflake: "DialectSnowflake",
  bigquery: "DialectBigQuery",
  redshift: "DialectRedshift",
  clickhouse: "DialectClickHouse",
};

/** A Go string literal: raw where Go allows it, otherwise one quoted line after another. */
export function goString(sql: string): string {
  // Go drops carriage returns from raw strings, and a backtick would end one.
  if (!/[`\r\uFEFF\0]/.test(sql)) return `\`${sql}\``;
  const quote = (line: string) => JSON.stringify(line).replace(/\\b/g, "\\x08");
  return sql.split(/(?<=\n)/).map(quote).join(" +\n\t\t");
}

const MODULE = "github.com/ajitpratap0/GoSQLX/pkg";

const program = (std: string[], packages: string[], sql: string, body: string) => `package main

import (
${std.map((p) => `\t"${p}"`).join("\n")}

${packages.map((p) => `\t"${MODULE}/${p}"`).join("\n")}
)

func main() {
	query := ${goString(sql)}

${body.replace(/^(?=.)/gm, "\t")}
}
`;

const orDie = "if err != nil {\n\tlog.Fatal(err)\n}";
const tree = (dialect: string) => `tree, err := gosqlx.ParseTree(context.Background(), query, gosqlx.WithDialect("${dialect}"))\n${orDie}\ndefer tree.Release()`;

export function goSnippet(task: Task, sql: string, from: string, to: string): string {
  const dialect = (name: string) => `keywords.${DIALECT[name] ?? DIALECT.generic}`;
  switch (task) {
    case "parse":
      return program(["context", "fmt", "log"], ["gosqlx"], sql, `${tree(from)}\n\nfmt.Println(tree.Tables())\nfmt.Println(tree.Columns())\nfmt.Println(tree.Functions())`);
    case "convert":
      return program(["fmt", "log"], ["gosqlx", "sql/keywords"], sql, `out, err := gosqlx.Transpile(query, ${dialect(from)}, ${dialect(to)})\n${orDie}\nfmt.Println(out)`);
    case "scan":
      return program(["fmt"], ["sql/security"], sql, `for _, f := range security.NewScanner().ScanSQL(query).Findings {\n\tfmt.Println(f.Severity, f.Line, f.Description)\n}`);
    case "lint":
      return program(["fmt", "log"], ["gosqlx", "sql/keywords"], sql, `result, err := gosqlx.LintWithDialect(query, ${dialect(from)})\n${orDie}\nfor _, v := range result.Violations {\n\tfmt.Println(v.Rule, v.Location.Line, v.Message)\n}`);
    case "format":
      return program(["fmt", "log"], ["gosqlx", "sql/keywords"], sql, `out, err := gosqlx.FormatWithDialect(query, gosqlx.DefaultFormatOptions(), ${dialect(from)})\n${orDie}\nfmt.Println(out)`);
  }
}
