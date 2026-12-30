'use client';
import Link from "next/link";
import { memo } from "react";
import type { Problem } from "./answers";
import { dialectLabel } from "./dialects";
import type { Finding } from "./findingList";
import { Position, SeverityBadge, type Reveal } from "./ResultParts";

const MAX_PLACES = 6;

export const Findings = memo(function Findings({ findings, onReveal }: { findings: Finding[]; onReveal: Reveal }) {
  if (findings.length === 0) {
    return <p className="text-sm text-fg-muted">No known injection pattern, broken lint rule or slow part found. That is not proof the query is safe.</p>;
  }
  return (
    <ul className="divide-y divide-border">
      {findings.map((f) => (
        <li key={f.key} className="py-3 first:pt-1">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <SeverityBadge severity={f.severity} />
            <span className="text-xs text-fg-muted">{f.kind}</span>
          </div>
          <p className="mt-1.5 break-words text-sm text-fg">{f.title}</p>
          {f.detail && <p className="mt-0.5 break-words text-sm text-fg-muted">{f.detail}</p>}
          {f.places.length > 0 && (
            <div className="-ml-1.5 mt-0.5 flex flex-wrap items-center">
              {f.places.slice(0, MAX_PLACES).map((p, i) => (
                <Position key={i} line={p.line} column={p.column} onReveal={onReveal} />
              ))}
              {f.places.length > MAX_PLACES && <span className="px-1.5 text-xs text-fg-muted">and {f.places.length - MAX_PLACES} more</span>}
            </div>
          )}
        </li>
      ))}
    </ul>
  );
});

const FIX = "pressable inline-flex min-h-9 items-center rounded-lg border border-brand/50 bg-brand/10 px-3.5 text-sm font-medium text-fg hover:bg-brand/15 pointer-coarse:min-h-11";

/** The one thing to fix when the SQL does not parse, with corrections that were checked to work. */
export function SyntaxError({ problem, dialect, onReveal, onFix, onDialect }: {
  problem: Problem;
  dialect: string;
  onReveal: Reveal;
  onFix: (sql: string) => void;
  onDialect: (dialect: string) => void;
}) {
  const { message, span, fix, validIn } = problem;
  return (
    <div className="pb-2">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
        <SeverityBadge severity="error" />
        <span className="text-xs text-fg-muted">Syntax</span>
        {span?.code && (
          <Link href="/docs/reference/error-codes/" title="What this code means" className="text-xs text-accent hover:underline">
            {span.code}
          </Link>
        )}
      </div>
      <p className="mt-1.5 break-words text-sm text-fg">{message.charAt(0).toUpperCase() + message.slice(1)}</p>
      {validIn.length > 0 && (
        <p className="mt-0.5 text-sm text-fg-muted">
          Not valid {dialect === "generic" ? "generic SQL" : dialectLabel(dialect)}, but valid in {validIn.map(dialectLabel).join(", ")}.
        </p>
      )}
      {span && (
        <div className="-ml-1.5 mt-0.5">
          <Position line={span.line} column={span.column} onReveal={onReveal} />
        </div>
      )}
      <p className="mt-0.5 text-sm text-fg-muted">The security scan needs valid SQL, so it did not run.</p>
      <div className="mt-2 flex flex-wrap gap-2">
        {fix && (
          <button
            type="button"
            className={FIX}
            onClick={() => {
              onFix(fix.sql);
            }}
          >
            {fix.label}
          </button>
        )}
        {validIn.slice(0, 3).map((d) => (
          <button
            key={d}
            type="button"
            className={FIX}
            onClick={() => {
              onDialect(d);
            }}
          >
            Read it as {dialectLabel(d)}
          </button>
        ))}
      </div>
    </div>
  );
}
