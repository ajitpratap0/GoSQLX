'use client';
import CopyAction from "./CopyAction";
import { formatPosition, type LintData, type LintViolation } from "./bridgeTypes";
import { EmptyNotice, ErrorNotice, PaneHeader, Position, SeverityBadge, type Reveal } from "./ResultParts";

export type { LintViolation, LintData } from "./bridgeTypes";

const NO_VIOLATIONS: LintViolation[] = [];

interface LintTabProps {
  data: LintData | null;
  onReveal: Reveal;
}

const asText = (v: LintViolation) =>
  `[${(v.severity || 'info').toUpperCase()}] ${v.rule} ${formatPosition(v.line, v.column) ?? ''} ${v.message}`.replace(/\s+/g, ' ');

export default function LintTab({ data, onReveal }: LintTabProps) {
  const violations = data?.violations ?? NO_VIOLATIONS;

  if (!data) return <EmptyNotice>Write a SQL query to run the linter.</EmptyNotice>;

  if (data.error) {
    return (
      <div className="p-4">
        <ErrorNotice title="Lint error" message={data.error} />
      </div>
    );
  }

  const parseNotice = data.parse_error ? (
    <ErrorNotice title="Parse error" message={data.parse_error} polite>
      <p className="text-fg-muted text-xs mt-3">
        Rules that need a parsed statement could not run. Fix the error above to lint the full query.
      </p>
    </ErrorNotice>
  ) : null;

  if (violations.length === 0) {
    if (parseNotice) return <div className="p-4">{parseNotice}</div>;
    return (
      <EmptyNotice>
        <span className="mb-1 block text-base font-medium text-ok">No violations found</span>
        All 30 lint rules passed.
      </EmptyNotice>
    );
  }

  return (
    <div className="flex h-full flex-col">
      <PaneHeader title={`${violations.length} violation${violations.length !== 1 ? "s" : ""}`}>
        <CopyAction text={() => violations.map(asText).join('\n')} label="Copy lint violations to clipboard" />
      </PaneHeader>
      <div className="flex-1 overflow-auto overscroll-x-contain">
        {parseNotice && <div className="p-4">{parseNotice}</div>}
        <ul className="divide-y divide-border">
          {violations.map((v, i) => (
            <li key={i} className="space-y-1.5 px-4 py-3">
              <div className="flex items-center gap-2.5">
                <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                  <SeverityBadge severity={v.severity} />
                  <span className="text-sm font-medium text-fg">{v.rule_name || v.rule}</span>
                  {v.rule_name && <span className="font-mono text-xs text-fg-muted">{v.rule}</span>}
                </div>
                <Position line={v.line} column={v.column} onReveal={onReveal} />
              </div>
              <p className="text-sm text-fg">{v.message}</p>
              {v.suggestion && <p className="text-sm text-fg-muted">{v.suggestion}</p>}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
