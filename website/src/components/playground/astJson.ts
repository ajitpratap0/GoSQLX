/** Compact typed AST JSON; omitted object fields have their Go zero values. */
export interface AstDocument extends Record<string, unknown> {
  version: 1;
  node_type: "AST";
}

export type AstResult = AstDocument | { error: string };

/** Keep the dialect slot even when omitted: version is the third WASM argument. */
export function astParseArgs(sql: string, dialect?: string): [string, string, number] {
  return [sql, dialect ?? "", 1];
}

export function asAstDocument(value: unknown): AstDocument {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      !("version" in value) || value.version !== 1 ||
      !("node_type" in value) || value.node_type !== "AST") {
    throw new Error("Expected AST JSON v1. Refresh the page to load the current SQL parser.");
  }
  return value as AstDocument;
}

export function astNodeType(obj: Record<string, unknown>): string | null {
  if (typeof obj.node_type === "string") return obj.node_type;
  return typeof obj.type === "string" ? obj.type : null;
}

export function astVisibleKeys(obj: Record<string, unknown>, showEmpty: boolean, compact = false): string[] {
  const keys = Object.keys(obj);
  // v1 already omits zero fields. Every emitted value is semantic, including
  // LiteralValue.Value = "" and non-nil pointers to empty objects.
  if (compact || showEmpty) return keys;
  return keys.filter((key) => {
    const value = obj[key];
    if (value === null || value === undefined || value === "") return false;
    if (Array.isArray(value)) return value.length > 0;
    return typeof value !== "object" || Object.keys(value).length > 0;
  });
}
