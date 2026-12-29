export type TabId = "ast" | "format" | "transpile" | "lint" | "analyze";

export const TABS: { id: TabId; label: string }[] = [
  { id: "ast", label: "AST" },
  { id: "format", label: "Format" },
  { id: "transpile", label: "Transpile" },
  { id: "lint", label: "Lint" },
  { id: "analyze", label: "Analyze" },
];
