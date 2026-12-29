'use client';

import { Fragment, memo, useDeferredValue, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import Link from 'next/link';
import demos from '@/generated/home-demos.json';
import { useLinkedHighlight } from '@/components/ui/useLinkedHighlight';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { useScrollProgress } from '@/components/ui/useScrollProgress';
import { diffWords, type SqlWord } from '@/lib/sql-diff';

const { sql: SOURCE, outputs } = demos.transpile;

/** Shown in the server HTML, which has no scroll position. */
const START = 'sqlserver';

export interface DialectOption {
  name: string;
  key: keyof typeof outputs;
  href: string;
  corpus: { pass: number; total: number };
}

const PANE = 'min-h-[9.5rem] whitespace-pre-wrap p-3 font-mono text-[0.8125rem] leading-6 text-fg-muted sm:min-h-44 sm:p-5 sm:text-sm sm:leading-8 xl:min-h-[12.5rem] xl:text-base xl:leading-10';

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
                className={`-mx-0.5 inline-block rounded px-0.5 leading-6 xl:leading-7 ${word.unique ? 'bg-brand/15 text-fg' : ''}`}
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
const Translation = memo(function Translation({ active, corpusStatus }: { active: DialectOption; corpusStatus: string }) {
  const output = outputs[active.key];
  const outputLines = diffWords(output, SOURCE);
  const panes = useRef<HTMLDivElement>(null);
  useLinkedHighlight(panes);

  return (
    <>
      <div ref={panes} className="code-surface mt-4 grid overflow-hidden md:grid-cols-2">
        <div className="min-w-0 border-b border-code-border md:border-b-0 md:border-r">
          <p className="border-b border-code-border px-4 py-2 text-xs text-fg-muted sm:px-5">MySQL</p>
          <Source lines={diffWords(SOURCE, output)} />
        </div>
        <div className="min-w-0">
          <p className="border-b border-code-border px-4 py-2 text-xs text-fg-muted sm:px-5">
            <span key={active.key} className="swap-in inline-block">{active.name}</span>
          </p>
          <Output lines={outputLines} label={`${active.name} query`} />
        </div>
      </div>
      <p className="sr-only" role="status">{`${active.name}: ${output}`}</p>

      <div className="mt-3 grid items-baseline gap-x-6 text-sm sm:grid-cols-[1fr_auto] text-fg-muted">
        <p key={active.key} className="min-h-[3.75rem] sm:min-h-10">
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
  /** The section heading. It holds still together with the demo. */
  children: ReactNode;
}) {
  const last = dialects.length - 1;
  /** Every dialect gets an equal share of the scroll. Whole numbers are the middle of a share. */
  const cell = (progress: number) => Math.min(last, Math.max(0, progress * dialects.length - 0.5));
  const start = dialects.findIndex((d) => d.key === START);
  const [active, setActive] = useState(start);
  const shown = useDeferredValue(active);
  const track = useRef<HTMLDivElement>(null);
  const strip = useRef<HTMLDivElement>(null);
  const names = useRef<HTMLDivElement>(null);
  useMoveOnChange(names, active);

  const seek = useScrollProgress(track, {
    mode: 'pin',
    rest: (start + 0.5) / dialects.length,
    onProgress: (p, goal) => {
      setActive(Math.round(cell(goal)));
      // On phones the row of names is wider than the screen; keep the marker in view.
      const row = strip.current;
      if (row) row.scrollLeft = (cell(p) / last) * (row.scrollWidth - row.clientWidth);
    },
  });

  return (
    <div ref={track} className="scroll-track" style={{ '--travel': 160 } as CSSProperties}>
      <div className="scroll-pin">
        {children}
        <fieldset className="mt-6 min-w-0 sm:mt-10">
          <legend className="sr-only">Translate the query to</legend>
          <div ref={strip} className="no-scrollbar overflow-x-auto p-0.5">
            <div ref={names} className="relative grid min-w-[48rem]" style={{ '--count': dialects.length, gridTemplateColumns: 'repeat(var(--count), 1fr)' } as CSSProperties}>
              <span
                aria-hidden="true"
                data-move="marker"
                style={{ left: `${(active / dialects.length) * 100}%`, width: `${100 / dialects.length}%` }}
                className="pointer-events-none absolute inset-y-0 rounded-lg border border-fg/15 bg-fg/[0.08]"
              />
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
                      seek((i + 0.5) / dialects.length);
                    }}
                    className="sr-only"
                  />
                  {d.name}
                </label>
              ))}
            </div>
          </div>
        </fieldset>

        <Translation active={dialects[shown]} corpusStatus={corpusStatus} />
      </div>
    </div>
  );
}
