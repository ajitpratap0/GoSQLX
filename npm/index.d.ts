// Copyright 2026 GoSQLX Authors
// SPDX-License-Identifier: Apache-2.0

export interface DialectOptions {
  /** A dialect name or alias. Matching ignores case and surrounding whitespace. */
  dialect?: string;
}

export interface SchemaOptions extends DialectOptions {
  /** CREATE TABLE and ALTER TABLE statements, in the same dialect as the SQL. */
  schema: string;
}

export interface TranspileOptions {
  from: string;
  to: string;
}

export interface LoadOptions {
  wasm?: string | URL | Response | ArrayBuffer | WebAssembly.Module;
}

export interface Position {
  line: number;
  column: number;
}

export type ErrorSource = "sql" | "schema" | "dialect";

export class GoSQLXError extends Error {
  constructor(message: string, details?: Partial<Position> & { source?: ErrorSource });
  /** The input at fault. `line` and `column` are positions in it. */
  source?: ErrorSource;
  line?: number;
  column?: number;
}

export type AstValue = null | boolean | number | string | AstObject | AstValue[];

export interface AstObject {
  [field: string]: AstValue | undefined;
}

export interface AstNode extends AstObject {
  node_type: string;
}

export interface AstLocation extends AstObject {
  Line?: number;
  Column?: number;
}

export interface AstComment extends AstObject {
  Text?: string;
  Style?: 0 | 1;
  Start?: AstLocation;
  End?: AstLocation;
  Inline?: boolean;
}

export interface AstIdentifierSpelling extends AstObject {
  Name?: string;
  Spelling?: string;
  Quoted?: boolean;
}

/** The unchanged AST JSON v1 document. An absent field has its Go zero value. */
export interface AstDocument extends AstNode {
  version: 1;
  node_type: "AST";
  Statements?: AstNode[];
  Comments?: AstComment[];
  StatementStarts?: AstLocation[];
  StatementEnds?: AstLocation[];
  ExecuteSlash?: boolean[];
  ExecuteSlashPositions?: AstLocation[];
  UnicodeIdentifiers?: Record<string, AstIdentifierSpelling[]>;
}

export interface UncheckedStatement extends Position {
  kind: string;
}

export interface UncheckedStatements {
  count: number;
  statements: UncheckedStatement[];
}

export type ValidateResult = { uncheckedStatements: UncheckedStatements } & (
  | { valid: true; error?: never }
  | { valid: false; error: string }
);

export type Severity = "error" | "warning" | "info";

export interface ErrorSpan extends Position {
  code?: string;
  message: string;
  /** One-based end position, exclusive. Columns count UTF-16 code units. */
  endLine: number;
  endColumn: number;
}

export interface LintViolation extends Position {
  rule: string;
  ruleName: string;
  severity: Severity;
  message: string;
  suggestion?: string;
}

export interface LintResult {
  violations: LintViolation[];
  errorCount: number;
  warningCount: number;
  infoCount: number;
  passed: boolean;
  parseError?: string;
  parseErrorSpan?: ErrorSpan;
  error?: string;
}

export interface SecurityFinding {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  pattern: string;
  description: string;
  risk?: string;
  line?: number;
  column?: number;
  sql?: string;
  suggestion?: string;
}

export interface SecurityReport {
  findings: SecurityFinding[];
  totalCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
}

export interface OptimizationSuggestion {
  ruleId: string;
  severity: Severity;
  message: string;
  detail?: string;
  line?: number;
  column?: number;
  originalSql?: string;
  suggestedSql?: string;
}

export interface OptimizationReport {
  score: number;
  complexity: "simple" | "moderate" | "complex";
  suggestions: OptimizationSuggestion[];
}

export interface AnalyzeResult {
  security: SecurityReport;
  optimization: OptimizationReport;
}

export type HighlightCategory =
  | "keyword"
  | "function"
  | "type"
  | "identifier"
  | "quoted-identifier"
  | "string"
  | "number"
  | "constant"
  | "operator"
  | "punctuation"
  | "comment"
  | "placeholder"
  | "error";

export interface HighlightSpan {
  /** Zero-based UTF-16 offset. */
  start: number;
  /** Exclusive UTF-16 offset. */
  end: number;
  category: HighlightCategory;
}

export interface HighlightResult {
  spans: HighlightSpan[];
}

/** The result of `optimize`. An unknown line or column is 0. */
export interface Advice {
  /** 100 is best. */
  score: number;
  complexity: "simple" | "moderate" | "complex";
  suggestions: AdviceSuggestion[];
}

export interface AdviceSuggestion extends Position {
  ruleId: string;
  severity: Severity;
  message: string;
  detail: string;
  suggestedSql: string;
}

/** A name problem. An unknown line or column is 0. */
export interface SchemaIssue extends Position {
  /** A check that could not be completed is a warning. */
  severity: "error" | "warning";
  message: string;
  suggestion: string;
}

export interface SchemaReport {
  /** False when an issue is an error. */
  valid: boolean;
  issues: SchemaIssue[];
}

export interface SchemaColumn {
  schema: string;
  table: string;
  column: string;
}

export interface LineageOutput {
  /** Counts from 1. */
  ordinal: number;
  /** Empty for an unnamed expression. */
  name: string;
  /** `inputs` is meaningful only when this is true. */
  resolved: boolean;
  /** Empty for a constant or COUNT(*). */
  inputs: SchemaColumn[];
}

export interface LineageReport {
  /** False when some of the query could not be traced. Check this first. */
  complete: boolean;
  outputs: LineageOutput[];
  issues: SchemaIssue[];
}

export interface GoSQLX {
  parse(sql: string, options?: DialectOptions): AstDocument;
  validate(sql: string, options?: DialectOptions): ValidateResult;
  format(sql: string, options?: DialectOptions): string;
  lint(sql: string, options?: DialectOptions): LintResult;
  analyze(sql: string, options?: DialectOptions): AnalyzeResult;
  highlight(sql: string, options?: DialectOptions): HighlightResult;
  transpile(sql: string, options: TranspileOptions): string;
  optimize(sql: string, options?: DialectOptions): Advice;
  checkSchema(sql: string, options: SchemaOptions): SchemaReport;
  lineage(sql: string, options: SchemaOptions): LineageReport;
}

export function load(options?: LoadOptions): Promise<GoSQLX>;
