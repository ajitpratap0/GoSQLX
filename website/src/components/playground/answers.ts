// Everything the playground shows for one query, computed with the parser API.
// The page runs this in the browser; scripts/gen-playground-sample.mjs runs it at
// build time for the first query, so the page has its answers before the parser loads.
import type { AstDocument } from "./astJson";
import type { AnalysisData, ErrorSpan, LintData } from "./bridgeTypes";
import type { GoSQLXApi } from "./WasmLoader";
import { dialectLabel } from "./dialects.ts";
import { fixCandidates, type Fix } from "./fixes.ts";

/** The dialects on the board: those with grammar of their own. */
export const BOARD = ["postgresql", "mysql", "mariadb", "sqlserver", "oracle", "sqlite", "snowflake", "clickhouse"] as const;
export type BoardDialect = (typeof BOARD)[number];

export interface Conversion {
  /** The rewritten SQL, laid out by the formatter. Null when there is no equivalent. */
  sql: string | null;
  /** Why it cannot be converted. */
  reason: string | null;
}

export interface Board {
  /** The query as GoSQLX writes it in its own dialect: what conversions are compared with. */
  baseline: string;
  to: Record<BoardDialect, Conversion>;
}

export interface Problem {
  message: string;
  span: ErrorSpan | null;
  /** A one-word correction that was checked to parse. */
  fix: Fix | null;
  /** Dialects that accept the SQL as it is. */
  validIn: BoardDialect[];
}

export interface Answers {
  sql: string;
  dialect: string;
  problem: Problem | null;
  ast: AstDocument | null;
  /** How long the parse took, in microseconds. Null when it was not measured. */
  us: number | null;
  lint: LintData | null;
  analysis: AnalysisData | null;
  formatted: string | null;
  board: Board | null;
}

export type AnswersApi = Pick<GoSQLXApi, "parseTimed" | "format" | "lint" | "analyze" | "validate" | "transpile">;

/** Stops the work when the visitor has typed again. */
export type Stale = () => boolean;

const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** The parser's own words, without nested prefixes, hints and links. */
export function plainMessage(raw: string): string {
  const first = raw.split(/\s*\n|\s+Hint:|\s+Help:/)[0];
  const at = [...first.matchAll(/Error E\d+ at line \d+, column \d+: /g)].pop();
  const text = at ? first.slice(at.index + at[0].length) : first;
  return text.replace(/^(?:[a-z]+: )+/, "").trim();
}

/** The text at a parse error, to say what was found there. */
function foundAt(sql: string, span: ErrorSpan): string {
  const line = sql.split("\n")[span.line - 1] ?? "";
  return line.slice(span.column - 1, span.end_line === span.line ? span.end_column - 1 : undefined).trim();
}

async function explain(api: AnswersApi, sql: string, dialect: string, raw: string, span: ErrorSpan | null): Promise<Problem> {
  let message = plainMessage(span?.message ?? raw);
  const found = span ? foundAt(sql, span) : "";
  if (found) message = message.replace(/, got [A-Z_ ]+$/, `, found "${found}"`);
  // validate rejects, rather than answering, when the SQL is invalid.
  const parses = (text: string, d: string) => api.validate(text, d).then((r) => r.valid, () => false);
  let fix: Fix | null = null;
  for (const candidate of span ? fixCandidates(sql, span, message) : []) {
    if (await parses(candidate.sql, dialect)) {
      fix = candidate;
      break;
    }
  }
  const validIn: BoardDialect[] = [];
  if (!fix) for (const d of BOARD) if (d !== dialect && (await parses(sql, d))) validIn.push(d);
  return { message, span, fix, validIn };
}

/** Everything about the query in its own dialect. Null when it became stale on the way. */
export async function answerQuery(api: AnswersApi, sql: string, dialect: string, stale: Stale = () => false): Promise<Answers | null> {
  const empty = { sql, dialect, problem: null, ast: null, us: null, lint: null, analysis: null, formatted: null, board: null };
  let parsed: Awaited<ReturnType<AnswersApi["parseTimed"]>>;
  try {
    parsed = await api.parseTimed(sql, dialect);
  } catch (e) {
    if (stale()) return null;
    const lint = (await api.lint(sql, dialect).catch(() => null)) as LintData | null;
    if (stale()) return null;
    return { ...empty, problem: await explain(api, sql, dialect, messageOf(e), lint?.parse_error_span ?? null) };
  }
  if (stale()) return null;
  const lint = (await api.lint(sql, dialect)) as LintData;
  if (stale()) return null;
  const analysis = (await api.analyze(sql, dialect)) as AnalysisData;
  if (stale()) return null;
  // Format refuses SQL whose comments it cannot place; then there is nothing to offer.
  const formatted = await api.format(sql, dialect).then((r) => r.result ?? null, () => null);
  return stale() ? null : { ...empty, ast: parsed.result, us: parsed.us, lint, analysis, formatted };
}

/** "rewrite: DISTINCT ON is not supported in mysql and has no safe equivalent (line 1, column 1)" without its wrapping. */
const plainReason = (raw: string, to: string) => {
  const text = plainMessage(raw).replace(/ \(line (\d+), column \d+\)$/, (_, line: string) => (line === "1" ? "" : ` (line ${line})`)).replace(/\b[a-z]+\b/g, (word) => (word === to ? dialectLabel(to) : word)).replace(/ \(\w+ function\)/, "");
  return text.charAt(0).toUpperCase() + text.slice(1);
};

/** The query in every dialect. Null when it became stale on the way. */
export async function answerBoard(api: AnswersApi, sql: string, dialect: string, stale: Stale = () => false): Promise<Board | null> {
  const convert = async (to: string): Promise<Conversion> => {
    try {
      const rewritten = (await api.transpile(sql, dialect, to)).result ?? "";
      const laidOut = await api.format(rewritten, to).then((r) => r.result, () => rewritten);
      return { sql: laidOut || rewritten, reason: null };
    } catch (e) {
      return { sql: null, reason: plainReason(messageOf(e), to) };
    }
  };
  const baseline = (await convert(dialect)).sql ?? sql;
  const to = {} as Board["to"];
  for (const target of BOARD) {
    if (stale()) return null;
    to[target] = target === dialect ? { sql: baseline, reason: null } : await convert(target);
  }
  return stale() ? null : { baseline, to };
}
