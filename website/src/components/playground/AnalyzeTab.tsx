'use client';
import type { CSSProperties } from "react";
import { type AnalysisData, type OptimizationSuggestion, type SecurityFinding } from "./bridgeTypes";
import { EmptyNotice, ErrorNotice, Position, SeverityBadge, type Reveal } from "./ResultParts";

interface AnalyzeTabProps {
  data: AnalysisData | null;
  onReveal: Reveal;
}

function scoreColor(score: number): string {
  if (score >= 80) return "text-ok";
  if (score >= 50) return "text-warn";
  return "text-danger";
}

/** One headline result. Scores out of 100 also draw a bar. */
function Score({ title, value, note }: { title: string; value: number | string; note: string }) {
  const score = typeof value === "number" ? value : null;
  return (
    <div className="px-4 py-4">
      <dt className="text-sm text-fg-muted">{title}</dt>
      <dd>
        <span className={`stat-number block text-2xl font-semibold capitalize ${score === null ? "text-fg" : scoreColor(score)}`}>
          {value}
          {score !== null && <span className="text-sm font-normal text-fg-muted"> / 100</span>}
        </span>
        {score !== null && (
          <span className={`mt-2 block h-1 rounded-full bg-fg/10 ${scoreColor(score)}`} aria-hidden="true">
            <span className="pg-meter block h-full rounded-full bg-current" style={{ "--value": Math.min(Math.max(score, 0), 100) / 100 } as CSSProperties} />
          </span>
        )}
        <span className="mt-2 block text-xs text-fg-muted">{note}</span>
      </dd>
    </div>
  );
}

const plural = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

function SecurityFindingCard({ finding, onReveal }: { finding: SecurityFinding; onReveal: Reveal }) {
  return (
    <li className="space-y-1.5 px-4 py-3">
      <div className="flex items-center gap-2 flex-wrap">
        <SeverityBadge severity={finding.severity} />
        {finding.pattern && (
          <span className="font-mono text-xs text-fg-muted">{finding.pattern}</span>
        )}
        <Position line={finding.line} column={finding.column} onReveal={onReveal} />
      </div>
      <p className="text-sm text-fg">{finding.description}</p>
      {finding.risk && <p className="text-sm text-fg-muted">Risk: {finding.risk}</p>}
      {finding.suggestion && <p className="text-sm text-fg-muted">{finding.suggestion}</p>}
    </li>
  );
}

function SuggestionCard({ suggestion, onReveal }: { suggestion: OptimizationSuggestion; onReveal: Reveal }) {
  return (
    <li className="space-y-1.5 px-4 py-3">
      <div className="flex items-center gap-2 flex-wrap">
        <SeverityBadge severity={suggestion.severity} />
        <span className="font-mono text-xs text-fg-muted">{suggestion.rule_id}</span>
        <Position line={suggestion.line} column={suggestion.column} onReveal={onReveal} />
      </div>
      <p className="text-sm text-fg">{suggestion.message}</p>
      {suggestion.detail && <p className="text-sm text-fg-muted">{suggestion.detail}</p>}
      {suggestion.suggested_sql && (
        <div className="text-xs">
          <div className="text-fg-subtle mb-1">Suggested</div>
          <code className="block font-mono text-fg bg-code-bg border border-border rounded px-2 py-1.5 whitespace-pre-wrap break-words">
            {suggestion.suggested_sql}
          </code>
        </div>
      )}
    </li>
  );
}

export default function AnalyzeTab({ data, onReveal }: AnalyzeTabProps) {
  if (!data) {
    return <EmptyNotice>Write a SQL query to analyze it.</EmptyNotice>;
  }

  if (data.parse_error) {
    return (
      <div className="p-4">
        <ErrorNotice title="Parse error" message={data.parse_error} polite>
          <p className="text-fg-muted text-xs mt-3">
            Analysis runs only on SQL that parses. Fix the error above to see security and optimization results.
          </p>
        </ErrorNotice>
      </div>
    );
  }

  if (data.error || !data.security || !data.optimization) {
    return (
      <div className="p-4">
        <ErrorNotice title="Analysis error" message={data.error || "The analyzer returned no result."} />
      </div>
    );
  }

  // Derive security score
  const security = data.security;
  const { critical_count: critical, high_count: high, medium_count: medium, low_count: low } = security;
  const securityScore = Math.max(0, 100 - (critical * 25 + high * 10 + medium * 5 + low * 1));
  const findings = security.findings ?? [];

  const optimization = data.optimization;
  const suggestions = optimization.suggestions ?? [];

  return (
    <div className="h-full overflow-auto overscroll-x-contain">
      <dl className="grid divide-border border-b border-border max-sm:divide-y sm:grid-cols-3 sm:divide-x">
        <Score
          title="Security"
          value={securityScore}
          note={security.total_count === 0
            ? "No findings"
            : [[critical, "critical"], [high, "high"], [medium, "medium"], [low, "low"]]
                .filter(([n]) => Number(n) > 0)
                .map(([n, name]) => `${n} ${name}`)
                .join(", ")}
        />
        <Score title="Optimization" value={optimization.score} note={plural(suggestions.length, "suggestion")} />
        <Score title="Complexity" value={optimization.complexity || "N/A"} note="Simple, moderate or complex" />
      </dl>

      <section aria-labelledby="analyze-security-heading">
        <h3 id="analyze-security-heading" className="px-4 pt-5 pb-1 text-sm font-semibold text-fg">
          Security findings ({findings.length})
        </h3>
        {findings.length > 0 ? (
          <ul className="divide-y divide-border">
            {findings.map((f, i) => (
              <SecurityFindingCard key={`${f.pattern}-${i}`} finding={f} onReveal={onReveal} />
            ))}
          </ul>
        ) : (
          <p className="px-4 pb-2 text-sm text-fg-muted">No security issues detected.</p>
        )}
      </section>

      <section aria-labelledby="analyze-suggestions-heading">
        <h3 id="analyze-suggestions-heading" className="px-4 pt-5 pb-1 text-sm font-semibold text-fg">
          Optimization suggestions ({suggestions.length})
        </h3>
        {suggestions.length > 0 ? (
          <ul className="divide-y divide-border">
            {suggestions.map((s, i) => (
              <SuggestionCard key={`${s.rule_id}-${i}`} suggestion={s} onReveal={onReveal} />
            ))}
          </ul>
        ) : (
          <p className="px-4 pb-2 text-sm text-fg-muted">No optimization suggestions.</p>
        )}
      </section>
    </div>
  );
}
