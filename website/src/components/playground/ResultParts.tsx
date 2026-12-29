// Small presentational pieces shared by the Lint and Analyze tabs.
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

function AlertIcon() {
  return (
    <svg className="w-4 h-4 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
    </svg>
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
        onReveal(line, column || 1);
      }}
      aria-label={`Go to line ${line}${column ? `, column ${column}` : ""} in the editor`}
      className="pressable -mr-2 ml-auto inline-flex min-h-7 shrink-0 items-center rounded-md px-2 font-mono text-xs text-accent hover:bg-fg/[0.07] pointer-coarse:-my-2.5 pointer-coarse:min-h-11"
    >
      {pos}
    </button>
  );
}

/** Title and actions above a pane's result. */
export function PaneHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex min-h-11 items-center justify-between gap-2 border-b border-border pl-4 pr-2">
      <span className="text-sm text-fg-muted">{title}</span>
      <div className="flex items-center">{children}</div>
    </div>
  );
}

/** Centred text for a pane with nothing to list. */
export function EmptyNotice({ children }: { children: ReactNode }) {
  return (
    <div className="flex h-full min-h-48 items-center justify-center p-6 text-center text-sm text-fg-muted">
      <p>{children}</p>
    </div>
  );
}

export interface ParsedError {
  summary: string;
  hint?: string;
  help?: string;
}

/**
 * Splits a GoSQLX error string of the form
 * "<summary> Hint: <hint> Help: <url>" into its parts. Missing parts are
 * omitted; unrecognised text is returned unchanged as the summary.
 */
export function parseErrorMessage(message: string): ParsedError {
  const text = message.trim().replace(/\n{3,}/g, "\n\n");
  const m = /^([\s\S]*?)(?:\s+Hint:\s*([\s\S]*?))?(?:\s+Help:\s*(\S+))?\s*$/.exec(text);
  if (!m) return { summary: text };
  const hint = m[2]?.trim();
  const help = m[3]?.trim();
  return {
    summary: m[1].trim() || text,
    hint: hint || undefined,
    help: help && /^https?:\/\//i.test(help) ? help : undefined,
  };
}

/**
 * A danger-styled notice for a parse failure or a failed WASM call.
 *
 * `polite` uses a polite status region instead of an assertive alert. Use it for
 * parse errors: the playground re-runs on every edit, so transient parse errors
 * while typing must not interrupt screen-reader users.
 */
export function ErrorNotice({
  title,
  message,
  polite = false,
  children,
}: {
  title: string;
  message: string;
  polite?: boolean;
  children?: ReactNode;
}) {
  const parsed = parseErrorMessage(message);
  return (
    <div
      role={polite ? "status" : "alert"}
      aria-live={polite ? "polite" : "assertive"}
      className="bg-danger/10 border border-danger/30 rounded-lg p-4"
    >
      <div className="flex items-center gap-2 text-danger font-medium mb-1">
        <AlertIcon />
        {title}
      </div>
      <p className="text-danger text-sm font-mono whitespace-pre-wrap break-words">{parsed.summary}</p>
      {parsed.hint && (
        <p className="mt-2 text-sm text-fg">
          <span className="font-medium text-fg-muted">Hint: </span>
          {parsed.hint}
        </p>
      )}
      {parsed.help && (
        <p className="mt-2 text-sm">
          <a
            href={parsed.help}
            target="_blank"
            rel="noopener noreferrer"
            className="text-accent underline underline-offset-2 hover:text-fg"
          >
            Error code help (opens in a new tab)
          </a>
        </p>
      )}
      {children}
    </div>
  );
}
