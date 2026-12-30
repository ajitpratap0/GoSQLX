// Suggests a one-word correction for a misspelt keyword near a parse error.
import type { ErrorSpan } from "./bridgeTypes";

export interface Fix {
  /** The word as written, and the keyword it was probably meant to be. */
  from: string;
  to: string;
  /** What the button says. */
  label: string;
  /** The whole SQL with the word replaced. */
  sql: string;
}

const COMMON = ["SELECT", "FROM", "WHERE", "GROUP", "ORDER", "HAVING", "LIMIT", "JOIN", "INSERT", "UPDATE", "DELETE", "VALUES", "BETWEEN", "DISTINCT"];

/** True when one letter was added, left out, changed or swapped with its neighbour. */
export function oneSlip(a: string, b: string): boolean {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let start = 0;
  while (start < a.length && a[start] === b[start]) start++;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  const [x, y] = [a.slice(start, endA), b.slice(start, endB)];
  return (x.length <= 1 && y.length <= 1) || (x.length === 2 && y.length === 2 && x[0] === y[1] && x[1] === y[0]);
}

/** A comma with nothing after it, and == for =, near the error. */
function signFixes(sql: string, at: number): Fix[] {
  const fixes: (Fix & { away: number })[] = [];
  const add = (from: string, to: string, label: string, index: number) => {
    const away = at - index;
    if (away > -3 && away < 40) fixes.push({ from, to, label, away: Math.abs(away), sql: sql.slice(0, index) + to + sql.slice(index + from.length) });
  };
  for (const m of sql.matchAll(/,(?=\s*(?:\)|;|$|(?:FROM|WHERE|GROUP|ORDER|HAVING|LIMIT|JOIN)\b))/gi)) add(",", "", "Remove the extra comma", m.index);
  for (const m of sql.matchAll(/==/g)) add("==", "=", "Change == to =", m.index);
  return fixes.sort((a, b) => a.away - b.away).map(({ from, to, label, sql: fixed }) => ({ from, to, label, sql: fixed }));
}

/** Corrections to try, best first. Callers check that a correction parses before they offer it. */
export function fixCandidates(sql: string, span: ErrorSpan, message: string): Fix[] {
  const lineStart = sql.split("\n").slice(0, span.line - 1).reduce((n, l) => n + l.length + 1, 0);
  const at = lineStart + span.column - 1;
  const expected = message.match(/\b[A-Z]{3,}\b/g) ?? [];
  const keywords = [...new Set([...expected, ...COMMON])];
  // A misspelt keyword is often read as a name, so the parser stumbles on the word after it.
  const near = [...sql.matchAll(/[A-Za-z]+/g)].filter((w) => w.index <= at && at - w.index < 40).slice(-3).reverse();
  return [...signFixes(sql, at), ...near.flatMap((word) =>
    keywords
      .filter((k) => oneSlip(word[0].toUpperCase(), k))
      .map((k) => {
        const to = word[0] === word[0].toLowerCase() ? k.toLowerCase() : k;
        return { from: word[0], to, label: `Change ${word[0]} to ${to}`, sql: sql.slice(0, word.index) + to + sql.slice(word.index + word[0].length) };
      }),
  )];
}
