// What the board says about each dialect.
import { BOARD, type Board, type BoardDialect } from "./answers.ts";
import { compareSql, describeChange, type ChangedWord } from "./sqlChanges.ts";

export type Status = "source" | "same" | "changed" | "check" | "none";

export interface BoardRow {
  dialect: BoardDialect;
  sql: string | null;
  words: ChangedWord[];
  status: Status;
  summary: string;
  /** Why the SQL can't be converted. */
  reason: string;
  /** Functions passed through as they are, which this dialect may not have. */
  unsure: string[];
}

/** Functions that all eight dialects have under the same name. */
const EVERYWHERE = new Set("ABS AVG CAST COALESCE COUNT DENSE_RANK EXP FIRST_VALUE FLOOR LAG LAST_VALUE LEAD LOWER LTRIM MAX MIN NTILE NULLIF RANK REPLACE ROUND ROW_NUMBER RTRIM SIGN SQRT SUM TRIM UPPER".split(" "));
/** Others the converter keeps on purpose where they exist. */
const KEPT = new Map<string, readonly string[]>(Object.entries({
  IFNULL: ["mysql", "mariadb", "sqlite", "snowflake", "clickhouse"],
  NOW: ["mysql", "mariadb", "postgresql", "clickhouse"],
  ISNULL: ["sqlserver"],
  NVL: ["oracle", "snowflake"],
  DATE_TRUNC: ["postgresql", "snowflake"],
  GETDATE: ["sqlserver", "snowflake"],
}));

function unsureIn(sql: string, functions: string[], source: string, target: string): string[] {
  // MariaDB began as MySQL and has nearly all its functions.
  if (/^(?:mysql|mariadb)$/.test(source) && /^(?:mysql|mariadb)$/.test(target)) return [];
  // Starting only where a word starts keeps this fast on a long word, such as an encoded file.
  const called = new Set([...sql.toUpperCase().matchAll(/(?<![\w$])([\w$]+)\s*\(/g)].map((m) => m[1]));
  return functions.filter((name) => called.has(name) && !EVERYWHERE.has(name) && !KEPT.get(name)?.includes(target));
}

export const calls = (names: string[]) => names.map((n) => `${n}()`).join(", ");

/** The changes in words, each once. */
function summarize(changes: string[]): string {
  const times = new Map<string, number>();
  for (const c of changes) times.set(c, (times.get(c) ?? 0) + 1);
  return [...times].map(([c, n]) => (n > 1 ? `${c} (${n}×)` : c)).join(", ");
}

export function boardRows(board: Board, source: string, functions: string[]): BoardRow[] {
  return BOARD.map((dialect) => {
    const { sql, reason } = board.to[dialect];
    const { words, changes } = compareSql(board.baseline, sql ?? board.baseline);
    const row = { dialect, sql, words, reason: reason ?? "", unsure: [] as string[] };
    if (dialect === source) return { ...row, status: "source", summary: "" };
    if (sql === null) {
      // The row says what is missing; the opened row gives the whole sentence.
      const missing = /^(.+?) is not supported/.exec(row.reason)?.[1];
      return { ...row, status: "none", summary: missing ? `no ${missing}` : row.reason };
    }
    const unsure = unsureIn(sql, functions, source, dialect);
    const parts = [summarize(changes.map(describeChange)), unsure.length > 0 ? `check ${calls(unsure)}` : ""].filter(Boolean);
    return { ...row, unsure, status: changes.length > 0 ? "changed" : unsure.length > 0 ? "check" : "same", summary: parts.join(", ") };
  });
}
