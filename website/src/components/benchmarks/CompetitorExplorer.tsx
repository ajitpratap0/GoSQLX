'use client';

import { useState, type ReactNode } from 'react';
import { Bar } from './Bar';

export interface ExplorerParser {
  id: string;
  name: string;
}

export interface ExplorerQuery {
  id: string;
  name: string;
  /** The query as a code block, highlighted at build time. */
  sql: ReactNode;
  /** Median ns per statement, in the order of `parsers`; null when the parser rejects the query. */
  ns: (number | null)[];
}

const formatNs = (ns: number) => `${Math.round(ns).toLocaleString('en-US')} ns`;

/** Pick one benchmark query and compare every parser's median time for it. */
export function CompetitorExplorer({ parsers, queries }: { parsers: ExplorerParser[]; queries: ExplorerQuery[] }) {
  const [activeId, setActiveId] = useState(queries[0].id);
  const active = queries.find((q) => q.id === activeId) ?? queries[0];
  const max = Math.max(...active.ns.map((n) => n ?? 0));
  const summary = parsers
    .map((p, i) => {
      const ns = active.ns[i];
      return `${p.name} ${ns === null ? 'not supported' : formatNs(ns)}`;
    })
    .join(', ');

  return (
    <div className="mt-10 grid gap-6 lg:grid-cols-[17rem_1fr] lg:gap-12">
      {/* Phones get the native picker; wider screens show every query at once. */}
      <label className="block lg:hidden">
        <span className="mb-2 block text-sm font-medium text-fg">Query</span>
        <select
          value={active.id}
          onChange={(e) => {
            setActiveId(e.target.value);
          }}
          className="min-h-11 w-full rounded-lg border border-border-strong bg-bg-raised px-3 text-base text-fg"
        >
          {queries.map((q) => (
            <option key={q.id} value={q.id}>{q.name}</option>
          ))}
        </select>
      </label>

      <fieldset className="hidden min-w-0 lg:block">
        <legend className="mb-2 px-3 text-sm font-medium text-fg">Query</legend>
        {queries.map((q) => (
          <label key={q.id} className="bench-option">
            <input
              type="radio"
              name="benchmark-query"
              value={q.id}
              checked={q.id === active.id}
              onChange={() => {
                setActiveId(q.id);
              }}
              className="sr-only"
            />
            {q.name}
          </label>
        ))}
      </fieldset>

      <div className="min-w-0">
        <ul className="space-y-5">
          {parsers.map((p, i) => {
            const ns = active.ns[i];
            const own = p.id === 'gosqlx';
            return (
              <li key={p.id}>
                <div className="mb-2 flex items-baseline justify-between gap-4 text-sm">
                  <span className={own ? 'font-semibold text-fg' : 'text-fg'}>{p.name}</span>
                  {ns === null ? (
                    <span className="text-fg-muted">not supported</span>
                  ) : (
                    <span className={`stat-number ${own ? 'font-semibold text-fg' : 'text-fg-muted'}`}>{formatNs(ns)}</span>
                  )}
                </div>
                <Bar value={ns} max={max} highlight={own} />
              </li>
            );
          })}
        </ul>
        <p className="mt-4 text-xs text-fg-muted">
          Median time per statement. Shorter is faster. The slowest parser for each query fills the full width.
        </p>

        <div key={active.id} className="bench-sql swap-in mt-6">
          {active.sql}
        </div>
        <p className="sr-only" role="status">{`${active.name}: ${summary}`}</p>
      </div>
    </div>
  );
}
