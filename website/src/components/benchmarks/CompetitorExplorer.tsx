'use client';

import { useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { StepTimer } from '@/components/ui/StepTimer';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { useScrollProgress } from '@/components/ui/useScrollProgress';
import { useScrollSteps } from '@/components/ui/useScrollSteps';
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

/** Seconds that each query stays before the next one, while the page is at rest. */
const DWELL = 2.8;

/**
 * Compares every parser's median time for one benchmark query. The page scroll
 * goes through all queries in turn while this stays in place; a pick goes
 * straight to one.
 */
export function CompetitorExplorer({ parsers, queries }: { parsers: ExplorerParser[]; queries: ExplorerQuery[] }) {
  const last = queries.length - 1;
  const [at, setAt] = useState(0);
  const [picked, setPicked] = useState<number | null>(null);
  const [playing, setPlaying] = useState(true);
  const track = useRef<HTMLDivElement>(null);
  const held = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const go = useScrollSteps(track, held, { count: queries.length, onStep: setAt });
  // On the track, not the list: what is held in place has no way of its own to measure.
  useScrollProgress(track);
  useMoveOnChange(list, at);

  const active = queries[at];
  const max = Math.max(...active.ns.map((n) => n ?? 0));
  const rows = parsers
    .map((p, i) => ({ ...p, ns: active.ns[i] }))
    .sort((a, b) => (a.ns ?? Infinity) - (b.ns ?? Infinity));
  const summary = rows.map((r) => `${r.name} ${r.ns === null ? 'not supported' : formatNs(r.ns)}`).join(', ');

  const choose = (step: number) => {
    setPlaying(false);
    setPicked(step);
    go(step);
  };

  return (
    <div ref={track} className="scroll-track bench-explorer mt-10" style={{ '--count': queries.length } as CSSProperties}>
      <div ref={held} className="scroll-pin">
      <div className="grid gap-6 lg:grid-cols-[18rem_1fr] lg:gap-16">
      {/* Phones get the native picker; wider screens show every query at once. */}
      <label className="block lg:hidden">
        <span className="mb-2 block text-sm font-medium text-fg">Query</span>
        <select
          value={at}
          onPointerDown={() => {
            setPlaying(false);
          }}
          onChange={(e) => {
            choose(Number(e.target.value));
          }}
          className="min-h-11 w-full rounded-lg border border-border-strong bg-bg-raised px-3 text-base text-fg"
        >
          {queries.map((q, i) => (
            <option key={q.id} value={i}>{q.name}</option>
          ))}
        </select>
      </label>

      <fieldset className="hidden min-w-0 lg:block">
        <legend className="flex h-11 items-center px-3 text-sm font-medium text-fg">Query</legend>
        <div className="relative">
          <span aria-hidden="true" className="bench-marker" />
          {queries.map((q, i) => (
            <label key={q.id} className="bench-option">
              <input
                type="radio"
                name="benchmark-query"
                value={q.id}
                checked={i === at}
                onChange={() => {
                  choose(i);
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
            onClick={() => {
              if (!playing && at === last) go(0);
              setPlaying(!playing);
            }}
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
                  if (at < last) go(at + 1);
                  else setPlaying(false);
                }}
              />
            )}
          </button>
        </div>
        <ul ref={list} className="relative space-y-4 sm:space-y-5">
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
        <p className="sr-only" role="status">{at === picked && `${active.name}: ${summary}`}</p>
      </div>
      </div>
      </div>
    </div>
  );
}
