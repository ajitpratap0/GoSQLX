'use client';

import { Fragment, memo, useDeferredValue, useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import Link from 'next/link';
import demos from '@/generated/home-demos.json';
import { StepTimer } from '@/components/ui/StepTimer';
import { useLinkedHighlight } from '@/components/ui/useLinkedHighlight';
import { useScrollSteps } from '@/components/ui/useScrollSteps';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { reducedMotion } from '@/lib/motion';
import { diffWords, type SqlWord } from '@/lib/sql-diff';

const { sql: SOURCE, outputs } = demos.transpile;

/** Seconds that each dialect stays before the next one. */
const DWELL = 2.8;

export interface DialectOption {
  name: string;
  key: keyof typeof outputs;
  href: string;
  corpus: { pass: number; total: number };
}

const PANE = 'min-h-[9.5rem] whitespace-pre-wrap p-3 font-mono text-[0.8125rem] leading-6 text-fg-muted sm:min-h-44 sm:p-5 sm:text-sm sm:leading-8 lg:min-h-56 lg:text-base lg:leading-[2.875rem]';

function Source({ lines }: { lines: SqlWord[][] }) {
  return (
    <pre className={PANE} role="region" aria-label="MySQL query">
      <code>
        {lines.map((line, i) => (
          <Fragment key={i}>
            {i > 0 && '\n'}
            {line.map((word, j) => (
              <Fragment key={word.key}>
                {j > 0 && word.spaced && ' '}
                <span data-link={word.key} className={word.unique ? 'text-fg underline decoration-accent-warm decoration-2 underline-offset-4' : undefined}>
                  {word.text}
                </span>
              </Fragment>
            ))}
          </Fragment>
        ))}
      </code>
    </pre>
  );
}

/** Words that both translations share move to their new place; new ones fade in and old ones out. */
function Output({ lines, label }: { lines: SqlWord[][]; label: string }) {
  const ref = useRef<HTMLPreElement>(null);
  useMoveOnChange(ref, label, { fadeOut: true });
  return (
    <pre ref={ref} className={`relative ${PANE}`} role="region" aria-label={label}>
      <code>
        {lines.flatMap((line, i) =>
          line.map((word, j) => (
            <Fragment key={word.key}>
              {/* A new node per translation: a moved space would count as a layout shift. */}
              <Fragment key={label}>{j === 0 ? i > 0 && '\n' : word.spaced && ' '}</Fragment>
              <span
                data-move={word.key}
                data-link={word.key}
                className={`-mx-0.5 inline-block rounded px-0.5 leading-6 ${word.unique ? 'bg-brand/15 text-fg' : ''}`}
              >
                {word.text}
              </span>
            </Fragment>
          )),
        )}
      </code>
    </pre>
  );
}

/** Memoized so that choosing a dialect paints the choice first and renders the translation after. */
const Translation = memo(function Translation({ active, corpusStatus, chosen }: {
  active: DialectOption;
  corpusStatus: string;
  /** Read out only what the visitor picked, not what the scroll or the timer shows. */
  chosen: boolean;
}) {
  const output = outputs[active.key];
  const outputLines = diffWords(output, SOURCE);
  const panes = useRef<HTMLDivElement>(null);
  useLinkedHighlight(panes);

  return (
    <>
      <div ref={panes} className="code-surface mt-4 grid overflow-hidden md:grid-cols-2">
        <div className="relative z-10 min-w-0 border-b border-code-border bg-code-bg md:border-b-0 md:border-r">
          <p className="border-b border-code-border px-4 py-2 text-xs text-fg-muted sm:px-5">MySQL</p>
          <Source lines={diffWords(SOURCE, output)} />
        </div>
        <div className="drawn-out min-w-0">
          <p className="border-b border-code-border px-4 py-2 text-xs text-fg-muted sm:px-5">
            <span key={active.key} className="swap-in inline-block">{active.name}</span>
          </p>
          <Output lines={outputLines} label={`${active.name} query`} />
        </div>
      </div>
      <p className="sr-only" role="status">{chosen && `${active.name}: ${output}`}</p>

      <div className="-mb-3 mt-3 grid items-baseline gap-x-6 text-sm sm:grid-cols-[1fr_auto] text-fg-muted">
        <p key={active.key} className="max-sm:min-h-[3.75rem]">
          GoSQLX parses, formats and re-parses {active.corpus.pass} of {active.corpus.total} {active.name} statements in its
          production-style test corpus{corpusStatus && ` (${corpusStatus})`}.
        </p>
        <Link key={active.href} href={active.href} className="link-arrow inline-flex min-h-11 items-center justify-self-start text-accent hover:underline">
          {active.name} coverage notes
        </Link>
      </div>
    </>
  );
});

export function DialectSwitcher({ dialects, corpusStatus, children }: {
  dialects: DialectOption[];
  corpusStatus: string;
  /** The section heading. */
  children: ReactNode;
}) {
  const last = dialects.length - 1;
  const [active, setActive] = useState(0);
  const [picked, setPicked] = useState<number | null>(null);
  const [playing, setPlaying] = useState(true);
  const shown = useDeferredValue(active);
  const track = useRef<HTMLDivElement>(null);
  const held = useRef<HTMLDivElement>(null);
  const strip = useRef<HTMLDivElement>(null);
  const go = useScrollSteps(track, held, { count: dialects.length, onStep: setActive });

  // On phones the row of names is wider than the screen. It only moves by itself
  // when the choice changes, and a swipe stops the automatic steps, so it never
  // works against a finger.
  useEffect(() => {
    const row = strip.current;
    if (!row) return;
    const middle = ((active + 0.5) / dialects.length) * row.scrollWidth;
    row.scrollTo({ left: middle - row.clientWidth / 2, behavior: reducedMotion() ? 'instant' : 'smooth' });
  }, [active, dialects.length]);

  return (
    <div ref={track} className="scroll-track" style={{ '--count': dialects.length } as CSSProperties}>
      <div ref={held} className="scroll-pin">
        <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
          {children}
          <div>
            <button
              type="button"
              onClick={() => {
                if (!playing && active === last) go(0);
                setPlaying(!playing);
              }}
              className="pressable inline-flex min-h-11 items-center gap-2 rounded-lg border border-fg/15 px-4 text-sm font-medium text-fg-muted hover:text-fg motion-reduce:hidden"
            >
              <svg viewBox="0 0 12 12" className="h-3 w-3" fill="currentColor" aria-hidden="true">
                <path d={playing ? 'M2 1h3v10H2zM7 1h3v10H7z' : 'M2 1l9 5-9 5z'} />
              </svg>
              {playing ? 'Pause' : 'Play'}
            </button>
          </div>
        </div>
        <div data-pin-from className="mt-10">
          <fieldset className="min-w-0">
            <legend className="sr-only">Translate the query to</legend>
            <div
              ref={strip}
              className="no-scrollbar overflow-x-auto overscroll-x-contain p-0.5"
              onPointerDown={() => {
                setPlaying(false);
              }}
              onWheel={(e) => {
                if (Math.abs(e.deltaX) > Math.abs(e.deltaY)) setPlaying(false);
              }}
            >
              <div className="relative grid min-w-[48rem]" style={{ gridTemplateColumns: `repeat(${dialects.length}, 1fr)` }}>
                <span
                  aria-hidden="true"
                  className="marker inset-y-0 overflow-hidden rounded-lg border border-fg/15 bg-fg/[0.08]"
                >
                  {playing && (
                    <StepTimer
                      key={active}
                      seconds={DWELL}
                      className="absolute inset-x-0 bottom-0 h-0.5 bg-brand"
                      onDone={() => {
                        if (active < last) go(active + 1);
                        else setPlaying(false);
                      }}
                    />
                  )}
                </span>
                {dialects.map((d, i) => (
                  <label
                    key={d.key}
                    className="relative flex min-h-11 cursor-pointer items-center justify-center rounded-lg px-2 text-sm font-medium text-fg-muted transition-colors hover:text-fg has-checked:text-fg has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-accent"
                  >
                    <input
                      type="radio"
                      name="dialect"
                      value={d.key}
                      checked={i === active}
                      onChange={() => {
                        setPlaying(false);
                        setPicked(i);
                        go(i);
                      }}
                      className="sr-only"
                    />
                    {d.name}
                  </label>
                ))}
              </div>
            </div>
          </fieldset>

          <Translation active={dialects[shown]} corpusStatus={corpusStatus} chosen={shown === picked} />
        </div>
      </div>
    </div>
  );
}
