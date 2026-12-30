// Small pieces shared by the playground's panels.
import type { ReactNode } from "react";
import { formatPosition } from "./bridgeTypes";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "bg-danger/10 text-danger border-danger/30",
  high: "bg-danger/10 text-danger border-danger/30",
  error: "bg-danger/10 text-danger border-danger/30",
  medium: "bg-warn/10 text-warn border-warn/30",
  warning: "bg-warn/10 text-warn border-warn/30",
  low: "bg-info/10 text-info border-info/30",
  info: "bg-info/10 text-info border-info/30",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const label = severity || "info";
  const cls = SEVERITY_STYLES[label.toLowerCase()] ?? SEVERITY_STYLES.info;
  return (
    <span className={`inline-block px-2 py-0.5 text-xs font-medium rounded-md border ${cls} capitalize`}>
      {label.toLowerCase()}
    </span>
  );
}

/** Moves the editor's cursor to a 1-based position. */
export type Reveal = (line: number, column: number) => void;

/** A 1-based "line:column" position that jumps to the place in the editor, or nothing when it is unknown. */
export function Position({ line, column, onReveal }: { line?: number; column?: number; onReveal: Reveal }) {
  const pos = formatPosition(line, column);
  if (!pos || !line) return null;
  return (
    <button
      type="button"
      onClick={() => {
        onReveal(line, column ?? 1);
      }}
      aria-label={`Go to line ${line}${column ? `, column ${column}` : ""} in the editor`}
      className="pressable inline-flex min-h-7 shrink-0 items-center rounded-md px-1.5 font-mono text-xs text-accent hover:bg-fg/[0.07] pointer-coarse:min-h-11"
    >
      {pos}
    </button>
  );
}

/** One answer about the query: a title, its actions, and the answer. */
export function Panel({ title, old, actions, className = "", children }: { title: string; /** The answer is about earlier SQL. */ old?: boolean; actions?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <section aria-label={title} className={`flex min-w-0 flex-col ${className}`}>
      <div className="reveal flex min-h-11 items-center justify-between gap-2">
        <h2 className="text-lg text-fg">
          {title}
          {old && <span className="block text-xs font-normal tracking-normal text-fg-muted">From the last valid query</span>}
        </h2>
        <div className="flex items-center">{actions}</div>
      </div>
      {children}
    </section>
  );
}
