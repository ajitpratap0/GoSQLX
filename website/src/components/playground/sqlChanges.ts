// Compares two versions of a query word by word, to show what a conversion changed.

export interface ChangedWord {
  text: string;
  /** The space or line break before the word. */
  gap: string;
  /** Stays the same for a word that both versions share, so it can move to its new place. */
  key: string;
  changed: boolean;
}

export interface Change {
  from: string;
  to: string;
}

const WORD = /--[^\n]*|\/\*[\s\S]*?\*\/|'(?:[^']|'')*'|[`"][^`"]*[`"]|\[[^\]\n]*\]|[\w$.]+|[<>=!|:]+|[^\s\w]/g;
/** Beyond this, comparing costs more than it tells. */
const MAX_WORDS = 1500;

interface Word {
  text: string;
  gap: string;
  id: string;
}

function split(sql: string): Word[] {
  let end = 0;
  return [...sql.matchAll(WORD)].map((m) => {
    const gap = sql.slice(end, m.index);
    end = m.index + m[0].length;
    return { text: m[0], gap, id: m[0].toUpperCase() };
  });
}

/** For each word of `b`, the index of its partner in `a`, or -1: the longest common subsequence. */
function pair(a: Word[], b: Word[]): number[] {
  const partner = new Array<number>(b.length).fill(-1);
  let start = 0;
  while (start < a.length && start < b.length && same(a[start], b[start])) {
    partner[start] = start;
    start++;
  }
  let [endA, endB] = [a.length, b.length];
  while (endA > start && endB > start && same(a[endA - 1], b[endB - 1])) partner[--endB] = --endA;
  const [n, m] = [endA - start, endB - start];
  if (n === 0 || m === 0) return partner;
  const width = m + 1;
  const best = new Uint16Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      best[i * width + j] =
        same(a[start + i], b[start + j])
          ? best[(i + 1) * width + j + 1] + 1
          : Math.max(best[(i + 1) * width + j], best[i * width + j + 1]);
    }
  }
  for (let i = 0, j = 0; i < n && j < m; ) {
    if (same(a[start + i], b[start + j])) partner[start + j++] = start + i++;
    else if (best[(i + 1) * width + j] >= best[i * width + j + 1]) i++;
    else j++;
  }
  return partner;
}

/** The name without identifier quotes, or null for other words. */
const bare = (id: string) => (/^[`"[]/.test(id) ? id.slice(1, -1) : /^[A-Z_]\w*$/.test(id) ? id : null);
/** A name is the same with quotes and without; two kinds of quotes are a change to show. */
const same = (a: Word, b: Word) => a.id === b.id || (/^\w/.test(a.id) !== /^\w/.test(b.id) && bare(a.id) !== null && bare(a.id) === bare(b.id));

const text = (words: Word[]) => words.map((w, i) => (i > 0 && w.gap ? " " : "") + w.text).join("");

/** The words of `to`, marked where they differ from `from`, and the list of changes. */
export function compareSql(from: string, to: string): { words: ChangedWord[]; changes: Change[] } {
  const [a, b] = [split(from), split(to)];
  if (Math.max(a.length, b.length) > MAX_WORDS) {
    return { words: [{ text: to, gap: "", key: "all", changed: false }], changes: from === to ? [] : [{ from: "", to: "" }] };
  }
  const partner = pair(a, b);
  const words = b.map((w, j) => ({ text: w.text, gap: w.gap, key: partner[j] < 0 ? `new-${j}-${w.id}` : `w-${partner[j]}`, changed: partner[j] < 0 }));

  // Changes only a word or two apart are one change: LIMIT 10 OFFSET 20 becomes OFFSET 20 ROWS FETCH NEXT 10 ROWS ONLY.
  const spans: { a0: number; a1: number; b0: number; b1: number }[] = [];
  let [i, j] = [0, 0];
  while (i < a.length || j < b.length) {
    if (j < b.length && partner[j] === i) {
      i++;
      j++;
      continue;
    }
    const [a0, b0] = [i, j];
    while (j < b.length && partner[j] < 0) j++;
    const next = j < b.length ? partner[j] : a.length;
    i = next;
    const last = spans.at(-1);
    if (last && a0 - last.a1 <= 2 && b0 - last.b1 <= 2) [last.a1, last.b1] = [i, j];
    else spans.push({ a0, a1: i, b0, b1: j });
  }
  return { words, changes: spans.map((s) => ({ from: text(a.slice(s.a0, s.a1)), to: text(b.slice(s.b0, s.b1)) })) };
}

/** Whether the SQL has comments, which converting leaves out. */
export const hasComments = (sql: string) => [...sql.matchAll(WORD)].some((m) => /^(?:--|\/\*)/.test(m[0]));

export function describeChange({ from, to }: Change): string {
  if (!from && !to) return "Rewritten";
  if (!from) return `adds ${to}`;
  if (!to) return `drops ${from}`;
  return `${from} → ${to}`;
}
