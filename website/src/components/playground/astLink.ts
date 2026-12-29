// Links nodes of the syntax tree to the SQL they came from. The AST gives each node
// a start position, not a range, so a node is linked to the one word at that
// position: SELECT for a statement, `u.name` for a column, `=` for a comparison.

/** Offsets into the SQL, end-exclusive. */
export interface SqlRange {
  from: number;
  to: number;
}

const WORD = /'(?:[^']|'')*'|(?:[\w$]+|`[^`]*`|"[^"]*"|\[[^\]]*\])(?:\.(?:[\w$]+|`[^`]*`|"[^"]*"|\[[^\]]*\]|\*))*|[<>=!|:~+\-*/%^&#@?]+|\S/uy;

/** Converts a count of UTF-8 bytes from `start` to an offset into the string. */
function skipBytes(sql: string, start: number, bytes: number): number {
  let offset = start;
  for (let left = bytes; left > 0 && offset < sql.length; ) {
    const code = sql.codePointAt(offset) ?? 0;
    left -= code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    offset += code < 0x10000 ? 1 : 2;
  }
  return offset;
}

/**
 * The word that starts at a 1-based line and column, or null when nothing is there.
 * AST columns count UTF-8 bytes, unlike the bridge's error spans.
 */
export function wordAt(sql: string, line: number, column: number): SqlRange | null {
  if (line < 1 || column < 1) return null;
  let start = 0;
  for (let i = 1; i < line; i++) {
    const newline = sql.indexOf("\n", start);
    if (newline < 0) return null;
    start = newline + 1;
  }
  const from = skipBytes(sql, start, column - 1);
  if (from >= sql.length) return null;
  WORD.lastIndex = from;
  const match = WORD.exec(sql);
  return match ? { from, to: from + match[0].length } : null;
}

/** The SQL word an AST node points at, or null for a node without a position. */
export function nodeRange(node: Record<string, unknown>, sql: string): SqlRange | null {
  const pos = node.Pos as { Line?: unknown; Column?: unknown } | undefined;
  return pos && typeof pos === "object" && typeof pos.Line === "number" && typeof pos.Column === "number"
    ? wordAt(sql, pos.Line, pos.Column)
    : null;
}
