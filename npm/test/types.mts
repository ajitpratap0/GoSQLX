// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

import { GoSQLXError, load } from "gosqlx";
import type { HighlightCategory, OptimizationReport, SecurityReport } from "gosqlx";

const sql = await load();
const options = { dialect: "POSTGRESQL" };
const query = "select 1";
const astVersion: 1 = sql.parse(query, options).version;
const statementType: string | undefined = sql.parse(query).Statements?.[0]?.node_type;
const verdict = sql.validate(query, options);
const validationError: string | undefined = verdict.valid ? undefined : verdict.error;
const unchecked: number = verdict.uncheckedStatements.count;
const formatted: string = sql.format(query, options);
const lint = sql.lint(query, options);
const warnings: number = lint.warningCount;
const ruleName: string | undefined = lint.violations[0]?.ruleName;
const endColumn: number | undefined = lint.parseErrorSpan?.endColumn;
const reports = sql.analyze(query, options);
const security: SecurityReport = reports.security;
const optimization: OptimizationReport = reports.optimization;
const category: HighlightCategory | undefined = sql.highlight(query, options).spans[0]?.category;
const translated: string = sql.transpile(query, { from: "postgresql", to: "sqlite" });

const schema = "CREATE TABLE t (a INT)";
const score: number = sql.optimize(query, options).score;
const schemaValid: boolean = sql.checkSchema(query, { schema, ...options }).valid;
const table: string | undefined = sql.lineage(query, { schema }).outputs[0]?.inputs[0]?.table;

try {
  sql.parse("SELECT FROM", options);
} catch (error) {
  if (error instanceof GoSQLXError) {
    const line: number | undefined = error.line;
    console.log(line, error.source);
  }
}

console.log(astVersion, statementType, validationError, unchecked, formatted, warnings,
  ruleName, endColumn, security, optimization, category, translated,
  score, schemaValid, table);
