'use client';

import { Fragment, memo, useDeferredValue, useState } from 'react';
import Link from 'next/link';
import { AnimatePresence, LazyMotion, m } from 'motion/react';
import demos from '@/generated/home-demos.json';
import { diffWords, type SqlWord } from '@/lib/sql-diff';

const SECTION_ID = 'dialect-switcher';

/** Fetches the layout animation code only once the visitor is about a screen away from the demo. */
async function loadLayoutFeatures() {
  await new Promise<void>((resolve) => {
    const el = document.getElementById(SECTION_ID);
    if (!el) {
      resolve();
      return;
    }
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (!entry.isIntersecting) return;
        observer.disconnect();
        resolve();
      },
      { rootMargin: '800px' },
    );
    observer.observe(el);
  });
  return (await import('@/lib/motion-layout-features')).default;
}

const { sql: SOURCE, outputs } = demos.transpile;

export interface DialectOption {
  name: string;
  key: keyof typeof outputs;
  href: string;
  corpus: { pass: number; total: number };
}

const move = { type: 'spring' as const, stiffness: 420, damping: 38 };
const PANE = 'min-h-40 whitespace-pre-wrap p-4 font-mono text-[0.8125rem] leading-7 text-fg-muted sm:p-5 sm:text-sm sm:leading-8';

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
                <span
                  className={`transition-colors duration-300 ${
                    word.unique ? 'text-fg underline decoration-accent-warm decoration-2 underline-offset-4' : ''
                  }`}
                >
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

/** Words that both translations share slide to their new place; new ones fade in. */
function Output({ lines, label }: { lines: SqlWord[][]; label: string }) {
  return (
    <pre className={PANE} role="region" aria-label={label}>
      <code>
        <AnimatePresence initial={false} mode="popLayout">
          {lines.flatMap((line, i) =>
            line.map((word, j) => (
              <Fragment key={word.key}>
                {j === 0 ? i > 0 && '\n' : word.spaced && ' '}
                <m.span
                  layout="position"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  transition={{ layout: move, opacity: { duration: 0.25, delay: 0.1 } }}
                  className={`inline-block ${word.unique ? 'rounded bg-brand/15 px-1 leading-6 text-fg' : ''}`}
                >
                  {word.text}
                </m.span>
              </Fragment>
            )),
          )}
        </AnimatePresence>
      </code>
    </pre>
  );
}

/** Memoized so that choosing a dialect paints the choice first and renders the translation after. */
const Translation = memo(function Translation({ active, corpusStatus }: { active: DialectOption; corpusStatus: string }) {
  const output = outputs[active.key];
  const outputLines = diffWords(output, SOURCE);
  const unchanged = outputLines.flat().every((w) => !w.unique);

  return (
    <>
      <div className="code-surface mt-4 grid overflow-hidden md:grid-cols-2">
        <div className="min-w-0 border-b border-code-border md:border-b-0 md:border-r">
          <p className="border-b border-code-border px-4 py-2.5 text-xs text-fg-muted sm:px-5">MySQL</p>
          <Source lines={diffWords(SOURCE, output)} />
        </div>
        <div className="min-w-0">
          <p className="border-b border-code-border px-4 py-2.5 text-xs text-fg-muted sm:px-5">{active.name}</p>
          <Output lines={outputLines} label={`${active.name} query`} />
        </div>
      </div>
      <p className="sr-only" role="status">{`${active.name}: ${output}`}</p>

      <div className="mt-4 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2 text-sm text-fg-muted">
        <p>
          {unchanged ? 'Nothing to rewrite here except the optional backticks. ' : ''}
          GoSQLX parses, formats and re-parses {active.corpus.pass} of {active.corpus.total} {active.name} statements in its
          production-style test corpus{corpusStatus && ` (${corpusStatus})`}.
        </p>
        <Link href={active.href} className="link-arrow inline-flex min-h-11 items-center text-accent hover:underline">
          {active.name} coverage notes
        </Link>
      </div>
    </>
  );
});

export function DialectSwitcher({ dialects, corpusStatus }: { dialects: DialectOption[]; corpusStatus: string }) {
  const [active, setActive] = useState<DialectOption>(dialects.find((d) => d.key === 'sqlserver') ?? dialects[0]);
  const shown = useDeferredValue(active);

  return (
    <LazyMotion features={loadLayoutFeatures}>
      <fieldset id={SECTION_ID} className="mt-10">
        <legend className="sr-only">Translate the query to</legend>
        <div className="grid grid-cols-2 gap-1 sm:grid-cols-4 lg:grid-cols-8">
          {dialects.map((d) => (
            <label
              key={d.key}
              className="relative flex min-h-11 cursor-pointer items-center justify-center rounded-lg px-3 text-sm font-medium text-fg-muted transition-colors hover:text-fg has-checked:text-fg has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent"
            >
              <input
                type="radio"
                name="dialect"
                value={d.key}
                checked={d.key === active.key}
                onChange={() => {
                  setActive(d);
                }}
                className="sr-only"
              />
              {d.key === active.key && (
                <m.span
                  layoutId="dialect-active"
                  transition={move}
                  aria-hidden="true"
                  className="absolute inset-0 rounded-lg border border-fg/15 bg-fg/[0.08]"
                />
              )}
              <span className="relative">{d.name}</span>
            </label>
          ))}
        </div>
      </fieldset>

      <Translation active={shown} corpusStatus={corpusStatus} />
    </LazyMotion>
  );
}
