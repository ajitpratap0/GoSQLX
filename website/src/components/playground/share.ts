// A link that carries the query in its fragment, which browsers never send to a
// server, and the copy kept in this tab so a reload does not lose work.

export interface Draft {
  sql: string;
  dialect: string;
}

const KEY = "gosqlx-playground";
/** Longer links break in some chat apps and mail clients. */
export const MAX_LINK = 8000;

function toBase64Url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): string {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(binary, (c) => c.charCodeAt(0)));
}

export const toFragment = ({ sql, dialect }: Draft) => `#d=${encodeURIComponent(dialect)}&q=${toBase64Url(sql)}`;

export const hasQuery = (fragment: string) => new URLSearchParams(fragment.replace(/^#/, "")).has("q");

/** The shared query, or null when the fragment holds none or is damaged. */
export function fromFragment(fragment: string, dialects: readonly string[]): Draft | null {
  const params = new URLSearchParams(fragment.replace(/^#/, ""));
  const query = params.get("q");
  if (!query) return null;
  try {
    const dialect = params.get("d") ?? "";
    return { sql: fromBase64Url(query), dialect: dialects.includes(dialect) ? dialect : "generic" };
  } catch {
    return null;
  }
}

export function keepDraft(draft: Draft) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(draft));
  } catch {
    // Storage is full or blocked: the page still works, a reload just starts over.
  }
}

export function dropDraft() {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    // Nothing was kept.
  }
}

export function keptDraft(dialects: readonly string[]): Draft | null {
  try {
    const draft: unknown = JSON.parse(sessionStorage.getItem(KEY) ?? "null");
    if (!draft || typeof draft !== "object" || !("sql" in draft) || !("dialect" in draft)) return null;
    return typeof draft.sql === "string" && typeof draft.dialect === "string" && dialects.includes(draft.dialect) ? { sql: draft.sql, dialect: draft.dialect } : null;
  } catch {
    return null;
  }
}
