'use client';

import { useEffect, useRef, useState, type CSSProperties } from 'react';
import Link from 'next/link';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { reducedMotion } from '@/lib/motion';
import { NOT_ASSESSED, differing, tally, type Cell, type FeatureGroup, type Library } from './matrix';

function Mark({ yes }: { yes: boolean }) {
  return (
    <span className={`inline-flex items-center gap-2 ${yes ? 'text-fg' : 'text-fg-subtle'}`}>
      <svg
        className={`h-3.5 w-3.5 shrink-0 ${yes ? 'text-ok' : ''}`}
        viewBox="0 0 14 14"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d={yes ? 'M2 7.5 5.5 11 12 3.5' : 'M3 3l8 8M11 3l-8 8'} />
      </svg>
      {yes ? 'Yes' : 'No'}
    </span>
  );
}

function CellValue({ value }: { value: Cell }) {
  if (typeof value === 'boolean') return <Mark yes={value} />;
  if (value === NOT_ASSESSED) {
    return (
      <>
        <span aria-hidden="true" className="text-fg-subtle">{NOT_ASSESSED}</span>
        <span className="sr-only">Not assessed</span>
      </>
    );
  }
  return value;
}

const CELL = 'px-2 py-3 sm:px-3';
const FIRST = 'py-3 pr-2';

/**
 * GoSQLX next to one chosen library. Wide screens show every column and frame
 * the chosen one; on phones the table scrolls sideways and the column that
 * lands next to GoSQLX is the chosen one, so swiping and tapping do the same.
 * There the marker in the name bar follows the finger, not the choice.
 */
export function FeatureMatrix({ gosqlx, libraries, groups }: { gosqlx: string; libraries: Library[]; groups: FeatureGroup[] }) {
  const [chosen, setChosen] = useState(0);
  // Follows `chosen` once scrolling stops. Rows and announcements wait for it, so
  // passing a column neither moves the table mid-swipe nor reads its name aloud.
  const [settled, setSettled] = useState(0);
  const settling = useRef<ReturnType<typeof setTimeout>>(undefined);
  const [onlyDifferences, setOnlyDifferences] = useState(false);
  const scroller = useRef<HTMLDivElement>(null);
  const column = useRef<HTMLTableCellElement>(null);
  const tabs = useRef<HTMLDivElement>(null);
  const names = useRef<HTMLDivElement>(null);
  const frame = useRef<HTMLDivElement>(null);
  // With the filter on, choosing another library changes the rows as well.
  useMoveOnChange(frame, onlyDifferences ? settled : 'all');

  const library = libraries[chosen];
  const summary = (index: number) => {
    const { differ, same, unknown } = tally(groups, index);
    return `${differ} rows differ, ${same} match${unknown > 0 ? `, ${unknown} not assessed` : ''}.`;
  };

  const choose = (index: number) => {
    const el = scroller.current;
    if (el && column.current && el.scrollWidth > el.clientWidth + 1) {
      // The scroll handler picks the column, exactly as it does for a swipe.
      el.scrollTo({ left: index * column.current.offsetWidth, behavior: reducedMotion() ? 'auto' : 'smooth' });
      return;
    }
    setChosen(index);
    setSettled(index);
  };

  const followScroll = () => {
    const el = scroller.current;
    const bar = tabs.current;
    const row = names.current;
    if (!el || !bar || !row || !column.current || el.scrollWidth <= el.clientWidth + 1) return;
    const at = Math.min(Math.max(el.scrollLeft / column.current.offsetWidth, 0), libraries.length - 1);
    bar.style.setProperty('--at', String(at));
    bar.scrollLeft = row.offsetLeft + ((at + 0.5) * row.offsetWidth) / libraries.length - bar.clientWidth / 2;
    setChosen(Math.round(at));
    clearTimeout(settling.current);
    settling.current = setTimeout(setSettled, 120, Math.round(at));
  };

  // Turning a phone switches layouts; bring the chosen column back next to GoSQLX.
  const chosenNow = useRef(chosen);
  useEffect(() => {
    chosenNow.current = chosen;
  }, [chosen]);
  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    let width = el.clientWidth;
    const resized = new ResizeObserver(() => {
      if (el.clientWidth === width) return; // only the number of rows changed
      width = el.clientWidth;
      if (column.current) el.scrollLeft = chosenNow.current * column.current.offsetWidth;
    });
    resized.observe(el);
    return () => {
      resized.disconnect();
      clearTimeout(settling.current);
    };
  }, []);

  const visible = onlyDifferences ? differing(groups, settled) : groups;

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-x-8 gap-y-2">
        <p className="min-h-10 text-sm text-fg-muted md:min-h-0">
          GoSQLX and <span className="font-medium text-fg">{library.label}</span>: {summary(chosen)}
        </p>
        <p role="status" className="sr-only">{settled === chosen && `${library.label}: ${summary(settled)}`}</p>
        <label className="group flex min-h-11 cursor-pointer items-center gap-3 text-sm text-fg">
          <input
            type="checkbox"
            role="switch"
            checked={onlyDifferences}
            onChange={(e) => {
              setOnlyDifferences(e.target.checked);
            }}
            className="peer sr-only"
          />
          <span
            aria-hidden="true"
            className="relative h-6 w-10 rounded-full border border-border-strong bg-fg/[0.12] transition-colors duration-(--dur-press) after:absolute after:left-0.5 after:top-0.5 after:h-[1.125rem] after:w-[1.125rem] after:rounded-full after:bg-fg after:transition-transform after:duration-(--dur-move) after:ease-(--ease-spring) peer-checked:bg-brand peer-checked:after:translate-x-4 peer-checked:after:bg-brand-fg peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-accent"
          />
          Hide rows that match
        </label>
      </div>

      {/* Phones: stays under the site header, so the choice is reachable from any row. */}
      <div className="sticky top-16 z-20 -mx-4 mt-3 border-b border-border bg-bg md:hidden">
        <div
          ref={tabs}
          role="group"
          aria-label="Compare GoSQLX with"
          style={{ '--count': libraries.length } as CSSProperties}
          className="overflow-x-auto py-2 [scrollbar-width:none]"
        >
          <div ref={names} className="compare-tabs relative mx-4 flex">
            <span aria-hidden="true" className="marker inset-y-0 rounded-lg border border-fg/15 bg-fg/[0.08]" />
            {libraries.map((lib, i) => (
              <button
                key={lib.slug}
                type="button"
                aria-pressed={i === chosen}
                onClick={() => {
                  choose(i);
                }}
                className="relative min-h-11 flex-1 rounded-lg px-2 text-sm font-medium text-fg-muted transition-colors duration-(--dur-press) aria-pressed:text-fg"
              >
                {lib.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div ref={frame} className="compare-frame relative md:mt-4">
        <div ref={scroller} onScroll={followScroll} className="compare-scroller">
          <table className="compare-table text-left text-sm">
            <caption className="sr-only">Features of GoSQLX and {libraries.length} other SQL tools</caption>
            <thead className="md:sticky md:top-16 md:z-10 md:bg-bg">
              <tr>
                <th scope="col" className={`compare-feature border-b border-border-strong font-medium text-fg-muted ${FIRST}`}>Feature</th>
                <th scope="col" className={`compare-gosqlx border-b border-border-strong font-semibold text-fg ${CELL}`}>{gosqlx}</th>
                {libraries.map((lib, i) => (
                  <th key={lib.slug} ref={i === 0 ? column : undefined} scope="col" className="compare-other border-b border-border-strong p-0">
                    <span className={`block font-medium text-fg md:hidden ${CELL}`}>{lib.label}</span>
                    <button
                      type="button"
                      aria-pressed={i === chosen}
                      aria-label={`Compare GoSQLX with ${lib.label}`}
                      onClick={() => {
                        choose(i);
                      }}
                      className={`hidden min-h-14 w-full cursor-pointer text-left font-medium text-fg-muted transition-colors duration-(--dur-press) hover:bg-fg/[0.04] hover:text-fg aria-pressed:text-fg md:block ${CELL}`}
                    >
                      {lib.label}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            {visible.map((group) => (
              <tbody key={group.title}>
                <tr data-move={group.title}>
                  <th scope="colgroup" colSpan={libraries.length + 2} className="border-b border-border pb-2 pt-7 text-fg">
                    <span className="sticky left-0 font-semibold">{group.title}</span>
                  </th>
                </tr>
                {group.rows.map((row) => (
                  <tr key={row.feature} data-move={row.feature} className="transition-colors duration-(--dur-press) md:hover:bg-fg/[0.03]">
                    <th scope="row" className={`compare-feature border-b border-border font-normal text-fg-muted ${FIRST}`}>{row.feature}</th>
                    {row.values.map((value, i) => (
                      <td
                        key={i === 0 ? gosqlx : libraries[i - 1].slug}
                        className={`border-b border-border ${i === 0 ? 'compare-gosqlx' : 'compare-other'} ${i === 0 || i === chosen + 1 ? 'text-fg' : 'text-fg-muted'} ${CELL}`}
                      >
                        <CellValue value={value} />
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            ))}
          </table>
        </div>
        <div
          aria-hidden="true"
          style={{ '--count': libraries.length, '--at': chosen } as CSSProperties}
          className="compare-columns pointer-events-none absolute inset-y-0 right-0 z-10 hidden md:block"
        >
          <span className="marker marker-glide inset-y-0 rounded-lg border border-accent bg-accent/[0.06]" />
        </div>
      </div>

      <Link href={`/compare/${library.slug}/`} className="link-arrow mt-4 inline-flex min-h-11 items-center text-sm text-accent hover:underline">
        GoSQLX and {library.label} in detail
      </Link>
    </div>
  );
}
