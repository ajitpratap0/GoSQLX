'use client';
import { Fragment, memo, useRef } from "react";
import { useMoveOnChange } from "@/components/ui/useMoveOnChange";
import type { BoardDialect } from "./answers";
import CopyAction, { PANE_ACTION } from "./CopyAction";
import { dialectLabel } from "./dialects";
import { calls, type BoardRow, type Status } from "./boardRows";

const STATUS: Record<Status, { label: string; className: string; mark: string }> = {
  source: { label: "Your query", className: "text-fg-muted", mark: "M3 6h6" },
  same: { label: "No change", className: "text-ok", mark: "M2 6.5l3 3 5-7" },
  changed: { label: "Changed", className: "text-warn", mark: "M2 4h7L7 2M10 8H3l2 2" },
  check: { label: "Check", className: "text-warn", mark: "M4 4.5a2 2 0 1 1 2.6 1.9c-.4.1-.6.4-.6.8v.3M6 9.7h.01" },
  none: { label: "Not possible", className: "text-danger", mark: "M3 3l6 6M9 3l-6 6" },
};

interface BoardProps {
  rows: BoardRow[];
  open: BoardDialect | null;
  onOpen: (dialect: BoardDialect | null) => void;
  /** Puts the converted SQL in the editor. */
  onUse: (sql: string, dialect: string) => void;
}

/** The query in all eight dialects at once: what stays, what changes, and what can't be converted. */
export const DialectBoard = memo(function DialectBoard({ rows, open, onOpen, onUse }: BoardProps) {
  const listRef = useRef<HTMLUListElement>(null);
  useMoveOnChange(listRef, open);
  return (
    <ul ref={listRef} className="relative">
      {rows.map(({ dialect, sql, words, status, summary, reason, unsure }) => {
        const isOpen = open === dialect;
        const { label, className, mark } = STATUS[status];
        const name = dialectLabel(dialect);
        return (
          <li key={dialect} data-move={dialect} className="border-b border-border last:border-0">
            <button
              type="button"
              aria-expanded={isOpen}
              onClick={() => {
                onOpen(isOpen ? null : dialect);
              }}
              className="pg-row grid min-h-11 w-full items-center gap-x-3 px-4 py-2 text-left hover:bg-fg/[0.04]"
            >
              <span className="font-medium text-fg">{name}</span>
              <span className="pg-row-summary truncate font-mono text-xs text-fg-muted">{summary}</span>
              <span className={`inline-flex items-center gap-1.5 justify-self-end text-sm ${className}`}>
                <svg viewBox="0 0 12 12" className="h-3 w-3" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d={mark} />
                </svg>
                {label}
              </span>
            </button>
            {isOpen && (
              <div className="swap-in px-4 pb-3">
                {sql === null ? (
                  <p className="text-sm text-fg-muted">
                    {reason}. GoSQLX stops here instead of guessing.
                  </p>
                ) : (
                  <>
                    <pre tabIndex={0} aria-label={`${name} version`} className="pg-code max-h-[30rem] overflow-auto overscroll-x-contain whitespace-pre-wrap font-mono text-[0.8125rem] leading-6 text-fg-muted">
                      {words.map((w, i) => (
                        <Fragment key={i}>
                          {w.gap}
                          {w.changed ? <mark className="-mx-0.5 rounded bg-brand/15 px-0.5 text-fg">{w.text}</mark> : w.text}
                        </Fragment>
                      ))}
                    </pre>
                    {unsure.length > 0 && (
                      <p className="mt-2 text-sm text-fg-muted">
                        GoSQLX left {calls(unsure)} as written. Check what {name} calls {unsure.length === 1 ? "it" : "them"}.
                      </p>
                    )}
                    <div className="-ml-2.5 mt-1 flex flex-wrap items-center">
                      <CopyAction text={() => sql} label={`Copy the ${name} version`} />
                      {status !== "source" && (
                        <button
                          type="button"
                          onClick={() => {
                            onUse(sql, dialect);
                          }}
                          className={PANE_ACTION}
                        >
                          Edit this version
                        </button>
                      )}
                    </div>
                  </>
                )}
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
});
