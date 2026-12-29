'use client';

import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type PointerEvent } from 'react';
import Link from 'next/link';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { useScrollSteps } from '@/components/ui/useScrollSteps';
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

const CELL = 'px-2 sm:px-3';
const FIRST = 'pr-2';
/** Sideways travel in px before the table follows a finger, and before letting go chooses another library. */
const DRAG_START = 10;
const CLEAR_SWIPE = 48;

/**
 * GoSQLX next to one chosen library. The table stays in place while the page
 * scrolls through the libraries. Wide screens show every column and frame the
 * chosen one; phones slide the chosen column next to GoSQLX. A tap, a swipe or
 * a trackpad moves the page to that library, so scrolling on continues from there.
 */
export function FeatureMatrix({ gosqlx, libraries, groups }: { gosqlx: string; libraries: Library[]; groups: FeatureGroup[] }) {
  const [chosen, setChosen] = useState(0);
  const settling = useRef<ReturnType<typeof setTimeout>>(undefined);
  const drag = useRef<{ x: number; y: number; left: number; moving: boolean } | null>(null);
  const [onlyDifferences, setOnlyDifferences] = useState(false);
  const scroller = useRef<HTMLDivElement>(null);
  const column = useRef<HTMLTableCellElement>(null);
  const tabs = useRef<HTMLDivElement>(null);
  const names = useRef<HTMLDivElement>(null);
  const frame = useRef<HTMLDivElement>(null);
  const track = useRef<HTMLDivElement>(null);
  const held = useRef<HTMLDivElement>(null);
  const body = useRef<HTMLDivElement>(null);
  /** The table was last moved sideways by a trackpad or wheel, not by this component. */
  const wheeled = useRef(false);
  // With the filter on, choosing another library changes the rows as well.
  useMoveOnChange(frame, onlyDifferences ? chosen : 'all');

  const library = libraries[chosen];
  const summary = (index: number) => {
    const { differ, same, unknown } = tally(groups, index);
    return `${differ} rows differ, ${same} match${unknown > 0 ? `, ${unknown} not assessed` : ''}.`;
  };

  /** Brings a library's column next to GoSQLX on phones. */
  const slide = (index: number) => {
    const el = scroller.current;
    if (!el || !column.current || el.scrollWidth <= el.clientWidth + 1) return;
    el.scrollTo({ left: index * column.current.offsetWidth, behavior: reducedMotion() ? 'auto' : 'smooth' });
  };
  const go = useScrollSteps(track, held, {
    count: libraries.length,
    onStep: (index) => {
      setChosen(index);
      if (!drag.current?.moving) slide(index);
    },
  });
  const choose = (index: number) => {
    slide(index);
    go(index);
  };

  // Once the table is at rest: snapping is back on, and a trackpad scroll has made its choice.
  const settle = () => {
    clearTimeout(settling.current);
    settling.current = setTimeout(() => {
      const el = scroller.current;
      if (!el || !column.current || drag.current?.moving) return;
      delete el.dataset.swiped;
      if (!wheeled.current) return;
      wheeled.current = false;
      go(Math.min(Math.max(Math.round(el.scrollLeft / column.current.offsetWidth), 0), libraries.length - 1));
    }, 120);
  };

  // The browser scrolls the page under a finger (touch-action), and sideways the
  // finger moves the table here. Left to the browser, a flick of 20px is enough
  // to change the library. This way only distance counts, and it chooses once.
  const press = (e: PointerEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    if (e.pointerType === 'mouse' || !e.isPrimary || el.scrollWidth <= el.clientWidth + 1) return;
    drag.current = { x: e.clientX, y: e.clientY, left: el.scrollLeft, moving: false };
  };
  const pull = (e: PointerEvent<HTMLDivElement>) => {
    const from = drag.current;
    if (!from || !e.isPrimary) return;
    const el = e.currentTarget;
    const dx = e.clientX - from.x;
    if (!from.moving) {
      if (Math.abs(dx) < DRAG_START || Math.abs(dx) < Math.abs(e.clientY - from.y)) return;
      from.moving = true;
      el.dataset.swiped = '';
      el.setPointerCapture(e.pointerId);
    }
    el.scrollLeft = from.left - dx + Math.sign(dx) * DRAG_START;
  };
  const release = (e: PointerEvent<HTMLDivElement>) => {
    const from = drag.current;
    if (!from || !e.isPrimary) return;
    drag.current = null;
    if (!from.moving || !column.current) return;
    const dx = e.type === 'pointerup' ? from.x - e.clientX : 0;
    const steps = Math.abs(dx) < CLEAR_SWIPE ? 0 : Math.max(1, Math.round(Math.abs(dx) / column.current.offsetWidth));
    choose(Math.min(Math.max(chosen + Math.sign(dx) * steps, 0), libraries.length - 1));
    settle();
  };

  // Brings the chosen name to the middle of the phone name bar.
  const centreName = (index: number, behavior: ScrollBehavior) => {
    const bar = tabs.current;
    const row = names.current;
    if (!bar || !row) return;
    const left = row.offsetLeft + ((index + 0.5) * row.offsetWidth) / (row.childElementCount - 1) - bar.clientWidth / 2;
    bar.scrollTo({ left, behavior: reducedMotion() ? 'auto' : behavior });
  };

  // Turning a phone switches layouts; bring the chosen column back next to GoSQLX.
  const chosenNow = useRef(chosen);
  useEffect(() => {
    chosenNow.current = chosen;
    centreName(chosen, 'smooth');
  }, [chosen]);
  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    let width = el.clientWidth;
    const resized = new ResizeObserver(() => {
      if (el.clientWidth === width) return; // only the number of rows changed
      width = el.clientWidth;
      if (column.current) el.scrollLeft = chosenNow.current * column.current.offsetWidth;
      centreName(chosenNow.current, 'auto');
    });
    resized.observe(el);
    return () => {
      resized.disconnect();
      clearTimeout(settling.current);
    };
  }, []);

  // With the filter on, each library has its own number of rows. The space for
  // the longest list is kept, or the page would change length under the scroll.
  const filter = (on: boolean) => {
    const el = body.current;
    const table = frame.current;
    if (el && table) {
      const height = new Map([...table.querySelectorAll<HTMLElement>('[data-move]')].map((row) => [row.dataset.move, row.offsetHeight]));
      const listed = (index: number) =>
        differing(groups, index).flatMap((group) => [group.title, ...group.rows.map((row) => row.feature)]).reduce((sum, id) => sum + (height.get(id) ?? 0), 0);
      const all = [...height.values()].reduce((sum, h) => sum + h, 0);
      el.style.minHeight = on ? `${el.offsetHeight - all + Math.max(...libraries.map((_, i) => listed(i)))}px` : '';
    }
    setOnlyDifferences(on);
  };
  // Turning the screen changes the row heights, so the space may still have to grow.
  useLayoutEffect(() => {
    const el = body.current;
    if (el && onlyDifferences && el.offsetHeight > parseFloat(el.style.minHeight)) el.style.minHeight = `${el.offsetHeight}px`;
  }, [chosen, onlyDifferences]);

  const visible = onlyDifferences ? differing(groups, chosen) : groups;

  return (
    <div ref={track} className="scroll-track compare-track" style={{ '--count': libraries.length } as CSSProperties}>
      <div ref={held} className="scroll-pin">
        {/* Where the table is taller than the screen, only as much of its top scrolls away as has to. */}
        <span data-pin-from aria-hidden="true" className="compare-pin-from" />
        <div className="flex flex-wrap items-center justify-between gap-x-8 gap-y-2">
          <p className="min-h-10 text-sm text-fg-muted md:min-h-0">
            GoSQLX and <span className="font-medium text-fg">{library.label}</span>: {summary(chosen)}
          </p>
          <p role="status" className="sr-only">{`${library.label}: ${summary(chosen)}`}</p>
          <label className="group flex min-h-11 cursor-pointer items-center gap-3 text-sm text-fg">
            <input
              type="checkbox"
              role="switch"
              checked={onlyDifferences}
              onChange={(e) => {
                filter(e.target.checked);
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

        <div ref={body}>
          {/* Phones: stays under the site header, so the choice is reachable from any row. */}
          <div className="sticky top-16 z-20 -mx-4 mt-3 border-b border-border bg-bg md:hidden">
            <div
              ref={tabs}
              role="group"
              aria-label="Compare GoSQLX with"
              className="overflow-x-auto overscroll-x-contain py-2 [scrollbar-width:none]"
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
            <div
              ref={scroller}
              onScroll={settle}
              onWheel={(e) => {
                if (Math.abs(e.deltaX) > Math.abs(e.deltaY)) wheeled.current = true;
              }}
              onPointerDown={press}
              onPointerMove={pull}
              onPointerUp={release}
              onPointerCancel={release}
              className="compare-scroller"
            >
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
                          className={`hidden min-h-12 w-full cursor-pointer text-left font-medium text-fg-muted transition-colors duration-(--dur-press) hover:bg-fg/[0.04] hover:text-fg aria-pressed:text-fg md:block ${CELL}`}
                        >
                          {lib.label}
                        </button>
                      </th>
                    ))}
                  </tr>
                </thead>
                {visible.map((group) => (
                  <tbody key={group.title}>
                    <tr data-move={group.title} className="compare-group">
                      <th scope="colgroup" colSpan={libraries.length + 2} className="border-b border-border text-fg">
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
              className="compare-columns pointer-events-none absolute inset-y-0 right-0 z-10 hidden md:block"
            >
              <span className="marker inset-y-0 rounded-lg border border-accent bg-accent/[0.06]" />
            </div>
          </div>

          <Link href={`/compare/${library.slug}/`} className="link-arrow inline-flex min-h-11 items-center text-sm text-accent hover:underline">
            GoSQLX and {library.label} in detail
          </Link>
        </div>
      </div>
    </div>
  );
}
