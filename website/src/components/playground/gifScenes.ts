// What the playground's "Save as GIF" shows, worked out without drawing:
// the visible SQL lines and the rows of the syntax tree. gifExport.ts draws it.
import type { HighlightSpan } from "./bridgeTypes";

export const MAX_SQL_LINES = 12;
export const MAX_TREE_ROWS = 14;

/** A drawn line of SQL: offsets into the source, end-exclusive. */
export interface SqlLine {
  start: number;
  end: number;
}

/** Splits the SQL into lines of at most `columns` characters, breaking at a space where it can. */
export function wrapSql(sql: string, columns: number): SqlLine[] {
  const lines: SqlLine[] = [];
  let start = 0;
  for (const text of sql.split("\n")) {
    const lineEnd = start + text.length;
    let from = start;
    while (lineEnd - from > columns) {
      const space = sql.lastIndexOf(" ", from + columns);
      const to = space > from ? space + 1 : from + columns;
      lines.push({ start: from, end: to });
      from = to;
    }
    lines.push({ start: from, end: lineEnd });
    start = lineEnd + 1;
  }
  return lines;
}

/** One node of the tree, drawn as an indented row. */
export interface TreeRow {
  depth: number;
  /** The Go struct field that holds the node. */
  field: string;
  type: string;
  /** The node's own name, value or operator, when it has one. */
  detail: string;
  /** Where the node starts in the SQL (UTF-16 offset), when the AST records it. */
  offset: number | null;
}

export interface Tree {
  rows: TreeRow[];
  /** Nodes that did not fit. */
  hidden: number;
}

type Json = Record<string, unknown>;

const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);

/** Converts an AST position (1-based line, 1-based byte column) to a UTF-16 offset. */
function offsetOf(pos: unknown, sql: string): number | null {
  if (!isObject(pos) || typeof pos.Line !== "number" || typeof pos.Column !== "number") return null;
  let start = 0;
  for (let line = 1; line < pos.Line; line++) {
    const newline = sql.indexOf("\n", start);
    if (newline < 0) return null;
    start = newline + 1;
  }
  const end = sql.indexOf("\n", start);
  const bytes = new TextEncoder().encode(sql.slice(start, end < 0 ? undefined : end));
  if (pos.Column < 1 || pos.Column > bytes.length) return null;
  return start + new TextDecoder().decode(bytes.subarray(0, pos.Column - 1)).length;
}

function detailOf(node: Json): string {
  for (const key of ["Name", "Value", "Operator"]) {
    const value = node[key];
    if (typeof value === "string" && value !== "") return value;
    if (typeof value === "number" || typeof value === "boolean") return String(value);
  }
  return "";
}

function collect(node: Json, field: string, depth: number, sql: string, out: TreeRow[]) {
  const type = typeof node.node_type === "string" ? node.node_type : "";
  // Go structs without a node type are plumbing (positions, wrappers); show what they hold.
  if (type) out.push({ depth, field, type, detail: detailOf(node), offset: offsetOf(node.Pos, sql) });
  const childDepth = type ? depth + 1 : depth;
  for (const [key, value] of Object.entries(node)) {
    for (const child of Array.isArray(value) ? value : [value]) {
      if (isObject(child)) collect(child, key, childDepth, sql, out);
    }
  }
}

/**
 * The tree's rows in source order. When there are too many, the deepest levels
 * go first, so every clause of a long query stays visible before its details.
 */
export function buildTree(ast: Json, sql: string, maxRows = MAX_TREE_ROWS): Tree {
  const all: TreeRow[] = [];
  const statements = Array.isArray(ast.Statements) ? ast.Statements : [];
  for (const statement of statements) if (isObject(statement)) collect(statement, "", 0, sql, all);

  let rows = all;
  for (let deepest = Math.max(0, ...all.map((r) => r.depth)); rows.length > maxRows && deepest > 1; deepest--) {
    rows = all.filter((r) => r.depth < deepest);
  }
  rows = rows.slice(0, maxRows);
  return { rows, hidden: all.length - rows.length };
}

/** The highlighted word that contains the offset, or -1. */
export function spanAt(spans: readonly HighlightSpan[], offset: number | null): number {
  return offset === null ? -1 : spans.findIndex((s) => s.start <= offset && offset < s.end);
}
