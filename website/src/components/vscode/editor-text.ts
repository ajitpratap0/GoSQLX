import type { SqlSegment } from '@/lib/sql-highlight';

export interface Problem {
  line: number;
  start: number;
  end: number;
  error: boolean;
  code: string;
  text: string;
}

export interface Piece {
  text: string;
  cls: string;
  problem?: Problem;
}

export interface Word {
  /** The same word keeps its key when only its case or place changes, so it can move there. */
  key: string;
  text: string;
  /** Column of the first letter. */
  start: number;
  pieces: Piece[];
}

/** Cuts the file into lines of words, each coloured and with its problems marked. */
export function editorLines(sql: string, problems: Problem[], highlight: (line: string) => SqlSegment[]): Word[][] {
  const seen = new Map<string, number>();
  return sql.split('\n').map((line, row) => {
    const marks = problems.filter((p) => p.line === row);
    const colours: { end: number; cls: string }[] = [];
    let column = 0;
    for (const { text, cls } of highlight(line)) {
      column += text.length;
      colours.push({ end: column, cls });
    }

    return [...line.matchAll(/\S+/g)].map((match) => {
      const start = match.index;
      const end = start + match[0].length;
      const cuts = new Set([start, end]);
      for (const at of [...colours.map((c) => c.end), ...marks.flatMap((m) => [m.start, m.end])]) {
        if (at > start && at < end) cuts.add(at);
      }
      const edges = [...cuts].sort((a, b) => a - b);
      const pieces = edges.slice(0, -1).map((from, i): Piece => ({
        text: line.slice(from, edges[i + 1]),
        cls: colours.find((c) => from < c.end)?.cls ?? '',
        problem: marks.find((m) => from >= m.start && from < m.end),
      }));

      const name = match[0].toLowerCase();
      const nth = seen.get(name) ?? 0;
      seen.set(name, nth + 1);
      return { key: `${name}-${nth}`, text: match[0], start, pieces };
    });
  });
}
