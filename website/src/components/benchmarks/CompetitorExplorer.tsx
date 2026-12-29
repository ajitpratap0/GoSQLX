'use client';

import { useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { StepTimer } from '@/components/ui/StepTimer';
import { useInView } from '@/components/ui/useInView';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { useScrollProgress } from '@/components/ui/useScrollProgress';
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

/** The queries shown one after another until the visitor takes over, and the seconds each one stays. */
const TOUR = ['simple_select', 'join', 'subquery', 'cte'];
const DWELL = 3.2;

/** Pick one benchmark query and compare every parser's median time for it. */
export function CompetitorExplorer({ parsers, queries }: { parsers: ExplorerParser[]; queries: ExplorerQuery[] }) {
  const [activeId, setActiveId] = useState(queries[0].id);
  const [playing, setPlaying] = useState(true);
  const demo = useRef<HTMLDivElement>(null);
  const options = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLUListElement>(null);
  useInView(demo);
  useScrollProgress(list);
  useMoveOnChange(options, activeId);
  useMoveOnChange(list, activeId);

  const at = Math.max(0, queries.findIndex((q) => q.id === activeId));
  const active = queries[at];
  const max = Math.max(...active.ns.map((n) => n ?? 0));
  const rows = parsers
    .map((p, i) => ({ ...p, ns: active.ns[i] }))
    .sort((a, b) => (a.ns ?? Infinity) - (b.ns ?? Infinity));
  const summary = rows.map((r) => `${r.name} ${r.ns === null ? 'not supported' : formatNs(r.ns)}`).join(', ');

  // A query renamed in the benchmark data drops out of the tour instead of stalling it.
  const tour = TOUR.filter((id) => queries.some((q) => q.id === id));
  /** Undefined after the last query of the tour, and for queries outside it. */
  const next = tour.includes(active.id) ? tour[tour.indexOf(active.id) + 1] : undefined;

  const choose = (id: string) => {
    setPlaying(false);
    setActiveId(id);
  };

  const togglePlaying = () => {
    if (!playing && !next) setActiveId(tour[0] ?? queries[0].id);
    setPlaying(!playing);
  };

  return (
    <div ref={demo} className="reveal mt-10 grid gap-6 lg:grid-cols-[18rem_1fr] lg:gap-16">
      {/* Phones get the native picker; wider screens show every query at once. */}
      <label className="block lg:hidden">
        <span className="mb-2 block text-sm font-medium text-fg">Query</span>
        <select
          value={active.id}
          onPointerDown={() => {
            setPlaying(false);
          }}
          onChange={(e) => {
            choose(e.target.value);
          }}
          className="min-h-11 w-full rounded-lg border border-border-strong bg-bg-raised px-3 text-base text-fg"
        >
          {queries.map((q) => (
            <option key={q.id} value={q.id}>{q.name}</option>
          ))}
        </select>
      </label>

      <fieldset className="hidden min-w-0 lg:block">
        <legend className="flex h-11 items-center px-3 text-sm font-medium text-fg">Query</legend>
        <div ref={options} className="relative" style={{ '--count': queries.length, '--at': at } as CSSProperties}>
          <span aria-hidden="true" data-move="marker" className="bench-marker" />
          {queries.map((q) => (
            <label key={q.id} className="bench-option">
              <input
                type="radio"
                name="benchmark-query"
                value={q.id}
                checked={q.id === active.id}
                onChange={() => {
                  choose(q.id);
                }}
                className="sr-only"
              />
              {q.name}
            </label>
          ))}
        </div>
      </fieldset>

      <div className="min-w-0">
        <div className="mb-4 flex min-h-11 items-center justify-between gap-4">
          <p className="text-sm text-fg-muted">Median time, fastest first</p>
          <button
            type="button"
            onClick={togglePlaying}
            className="pressable relative inline-flex min-h-11 w-24 shrink-0 items-center justify-center gap-2 overflow-hidden rounded-lg border border-fg/15 text-sm font-medium text-fg-muted hover:text-fg motion-reduce:hidden"
          >
            <svg viewBox="0 0 12 12" className="h-3 w-3" fill="currentColor" aria-hidden="true">
              <path d={playing ? 'M2 1h3v10H2zM7 1h3v10H7z' : 'M2 1l9 5-9 5z'} />
            </svg>
            {playing ? 'Pause' : 'Play'}
            {playing && (
              <StepTimer
                key={active.id}
                seconds={DWELL}
                className="absolute inset-x-0 bottom-0 h-0.5 bg-brand"
                onDone={() => {
                  if (next) setActiveId(next);
                  else setPlaying(false);
                }}
              />
            )}
          </button>
        </div>
        <ul ref={list} className="relative space-y-5">
          {rows.map(({ id, name, ns }) => {
            const own = id === 'gosqlx';
            return (
              <li key={id} data-move={id}>
                <div className="mb-2 flex items-baseline justify-between gap-4 text-sm">
                  <span className={own ? 'font-semibold text-fg' : 'text-fg'}>{name}</span>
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
        <div key={active.id} className="bench-sql swap-in mt-6">
          {active.sql}
        </div>
        <p className="sr-only" role="status">{!playing && `${active.name}: ${summary}`}</p>
      </div>
    </div>
  );
}
