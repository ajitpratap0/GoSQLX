// The syntax tree as an outline, and the facts a reader looks for first:
// which tables, columns and functions the SQL touches.
import type { AstDocument } from "./astJson";
import { nodeRange, type SqlRange } from "./astLink.ts";

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);

export interface OutlineNode {
  /** Keys from the root, for example "Statements[0].Where". */
  path: string;
  depth: number;
  /** The Go struct field that holds the node. */
  field: string;
  type: string;
  /** The node's own name, value or operator. */
  detail: string;
  /** The SQL from the node's first word to its last, as far as the tree records positions. */
  range: SqlRange | null;
  /** Rows below this one in the outline. */
  size: number;
}

const DETAIL = ["Name", "TableName", "Alias", "Operator", "Value", "Type"];

function detailOf(node: Json): string {
  for (const key of DETAIL) {
    const value = node[key];
    if (key === "Name" && typeof node.Table === "string" && typeof value === "string") return `${node.Table}.${value}`;
    if ((typeof value === "string" && value !== "") || typeof value === "number" || typeof value === "boolean") return String(value);
  }
  return "";
}

const join = (a: SqlRange | null, b: SqlRange | null): SqlRange | null =>
  a && b ? { from: Math.min(a.from, b.from), to: Math.max(a.to, b.to) } : (a ?? b);

/**
 * Literals and closing brackets have no position of their own, so a node's words
 * can end early: `status =` for `status = 'paid'`. This takes them in.
 */
function complete(range: SqlRange, node: Json, sql: string): SqlRange {
  let { from, to } = range;
  if (node.node_type === "BinaryExpression") {
    if (endsInOperator(sql.slice(from, to))) to += /^\s*(?:'(?:[^']|'')*'|[^\s();,]+)/.exec(sql.slice(to))?.[0].length ?? 0;
    if (startsWithOperator(sql.slice(from, to))) from -= /(?:'[^']*'|[^\s();,']+)\s*$/.exec(sql.slice(0, from))?.[0].length ?? 0;
  }
  const text = sql.slice(from, to).replace(/'(?:[^']|'')*'/g, (s) => " ".repeat(s.length));
  let open = (text.match(/\(/g)?.length ?? 0) - (text.match(/\)/g)?.length ?? 0);
  if (open === 0 && /[(]/.test(sql[to] ?? "") && node.node_type === "FunctionCall") open = 1;
  for (let i = to, quoted = false; open > 0 && i < sql.length; i++) {
    if (sql[i] === "'") quoted = !quoted;
    else if (!quoted && sql[i] === "(" && i > to) open++;
    else if (!quoted && sql[i] === ")" && --open === 0) to = i + 1;
  }
  return { from, to };
}
const startsWithOperator = (s: string) => /^(?:[<>=!+\-*/%|]|and\b|or\b|like\b)/i.test(s);
const endsInOperator = (s: string) => /(?:[<>=!+\-*/%|]|\b(?:and|or|like))$/i.test(s);

/** Every node of the tree in source order, each followed by its descendants. */
export function outline(ast: AstDocument, sql: string): OutlineNode[] {
  const rows: OutlineNode[] = [];
  const visit = (value: unknown, field: string, path: string, depth: number): SqlRange | null => {
    if (Array.isArray(value)) return value.reduce<SqlRange | null>((range, item, i) => join(range, visit(item, field, `${path}[${i}]`, depth)), null);
    if (!isObject(value) || field === "Pos") return null;
    // Go structs without a node type are plumbing; show what they hold.
    const type = typeof value.node_type === "string" ? value.node_type : "";
    const row: OutlineNode = { path, depth, field, type, detail: detailOf(value), range: null, size: 0 };
    if (type) rows.push(row);
    const at = rows.length;
    let range = nodeRange(value, sql);
    for (const [key, child] of Object.entries(value)) range = join(range, visit(child, key, `${path}.${key}`, type ? depth + 1 : depth));
    range = range && complete(range, value, sql);
    row.range = range;
    row.size = rows.length - at;
    return range;
  };
  const statements = Array.isArray(ast.Statements) ? ast.Statements : [];
  statements.forEach((statement, i) => {
    visit(statement, "", `Statements[${i}]`, 0);
  });
  return rows;
}

/** The index of the smallest node around `offset`, or -1. */
export function nodeAt(rows: readonly OutlineNode[], offset: number): number {
  let found = -1;
  let size = Infinity;
  rows.forEach(({ range }, i) => {
    if (range && range.from <= offset && offset <= range.to && range.to - range.from <= size) {
      found = i;
      size = range.to - range.from;
    }
  });
  return found;
}

export interface Facts {
  statements: number;
  reads: string[];
  writes: string[];
  creates: string[];
  drops: string[];
  columns: string[];
  functions: string[];
}

const WRITES = new Set(["InsertStatement", "UpdateStatement", "DeleteStatement", "ReplaceStatement"]);
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : []);

export function factsOf(ast: AstDocument): Facts {
  const sets = { reads: new Set<string>(), writes: new Set<string>(), creates: new Set<string>(), drops: new Set<string>(), columns: new Set<string>(), functions: new Set<string>() };
  const named = new Set<string>(); // Common table expressions: names, but not tables.
  const visit = (value: unknown, field: string) => {
    if (Array.isArray(value)) {
      for (const item of value) visit(item, field);
      return;
    }
    if (!isObject(value)) return;
    const name = typeof value.Name === "string" ? value.Name : "";
    const type = String(value.node_type ?? "");
    if (type === "CommonTableExpr") named.add(name);
    else if (type === "TableReference" && name) (field === "TargetTable" ? sets.writes : sets.reads).add(name);
    else if (type === "FunctionCall" && name) sets.functions.add(name.toUpperCase());
    else if (type === "Identifier" && name && name !== "*") sets.columns.add(typeof value.Table === "string" ? `${value.Table}.${name}` : name);
    else if (WRITES.has(type) && typeof value.TableName === "string") sets.writes.add(value.TableName);
    else if (type === "TruncateStatement") for (const t of strings(value.Tables)) sets.writes.add(t);
    else if (type === "CreateTableStatement" && name) sets.creates.add(name);
    else if (type === "DropStatement") for (const t of strings(value.Names)) sets.drops.add(t);
    for (const [key, child] of Object.entries(value)) visit(child, key);
  };
  visit(ast.Statements, "");
  for (const name of named) sets.reads.delete(name);
  for (const name of sets.writes) sets.reads.delete(name);
  const sorted = (set: Set<string>) => [...set].sort((a, b) => a.localeCompare(b));
  return {
    statements: Array.isArray(ast.Statements) ? ast.Statements.length : 0,
    reads: sorted(sets.reads),
    writes: sorted(sets.writes),
    creates: sorted(sets.creates),
    drops: sorted(sets.drops),
    columns: sorted(sets.columns),
    functions: sorted(sets.functions),
  };
}
