export interface SqlWord {
  /** Text of the word, without surrounding space. */
  text: string;
  /** Stable identity: the word plus how many times it has appeared so far. */
  key: string;
  /** True when a space separates this word from the previous one on its line. */
  spaced: boolean;
  /** True when the other query has no counterpart for this word. */
  unique: boolean;
}

const WORD = /'(?:[^']|'')*'|[`"][^`"]*[`"]|\w+|[^\s\w]/g;
const CLAUSES = new Set(['FROM', 'ORDER', 'LIMIT', 'FETCH', 'OFFSET']);

/** Identity ignores identifier quotes, so `name` in MySQL and name elsewhere are one word. */
const identity = (text: string) => text.replace(/^[`"]|[`"]$/g, '').toUpperCase();

function words(sql: string) {
  const seen = new Map<string, number>();
  return [...sql.matchAll(WORD)].map((match) => {
    const id = identity(match[0]);
    const n = seen.get(id) ?? 0;
    seen.set(id, n + 1);
    return { text: match[0], key: `${id}-${n}`, spaced: /\s/.test(sql[match.index - 1] ?? '') };
  });
}

/**
 * Splits a query into words, one array per clause, and marks the words that
 * `other` does not have. Used to show what a translation changed.
 */
export function diffWords(sql: string, other: string): SqlWord[][] {
  const known = new Set(words(other).map((w) => w.key));
  const lines: SqlWord[][] = [[]];
  for (const word of words(sql)) {
    const line = lines[lines.length - 1];
    if (CLAUSES.has(word.text.toUpperCase()) && line.length > 0) lines.push([]);
    lines[lines.length - 1].push({ ...word, unique: !known.has(word.key) });
  }
  return lines;
}
