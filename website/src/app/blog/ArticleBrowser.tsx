'use client';

import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import type { CodeRun } from '@/lib/article-excerpt';
import { markPath, rowAt, type Track } from '@/lib/list-track';
import { reducedMotion } from '@/lib/motion';
import { ArticleRow, type ArticleRowProps } from './ArticleRow';
import styles from './blog.module.css';

export type BrowserItem = Omit<ArticleRowProps, 'heading'> & {
  /** Build-time highlighted opening code of the post. */
  excerpt: { lang: string; runs: CodeRun[] } | null;
};

/** Not in TypeScript's DOM types yet. Missing in Firefox, where the mark moves from post to post instead. */
declare const ScrollTimeline: new (options: { source: Element }) => AnimationTimeline;

/** Posts that can be on the first screen. They are in place when the page opens; later ones rise with the scroll. */
const FIRST_SCREEN = 4;

interface Hold {
  by: 'pointer' | 'focus';
  row: number;
  /** Event time, in milliseconds. */
  since: number;
}

/** A page that has not scrolled for this long is at rest. Milliseconds. */
const REST = 120;
/** Focus moved by the Tab key scrolls the page itself. That scroll does not end the hold. */
const FOCUS_SCROLL = 200;

/**
 * The list of posts, with the opening code of one of them beside it on wide
 * screens. While the page scrolls, that post follows the scroll position from
 * the first to the last. At rest, the post under the pointer or focus wins.
 */
export function ArticleBrowser({ items }: { items: BrowserItem[] }) {
  const frameRef = useRef<HTMLDivElement>(null);
  const carrierRef = useRef<HTMLSpanElement>(null);
  const markRef = useRef<HTMLSpanElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const track = useRef<Track>({ bottoms: [], travel: 0, maxScroll: 0 });
  const [scrolled, setScrolled] = useState(0);
  const [resting, setResting] = useState(true);
  // Changes when the page is laid out anew.
  const [layout, setLayout] = useState('');
  // Rows held by the pointer and by keyboard focus, the latest one last.
  const [held, setHeld] = useState<Hold[]>([]);
  const active = held.at(-1)?.row ?? scrolled;
  // The first mark is simply there; only a later one changes its height smoothly.
  const [changed, setChanged] = useState(false);
  if (active !== 0 && !changed) setChanged(true);

  // The scroll position itself carries the mark down the list, off the main
  // thread, so it never trails the page.
  useLayoutEffect(() => {
    const list = listRef.current;
    const carrier = carrierRef.current;
    if (!list || !carrier) return;
    const maxScroll = document.documentElement.scrollHeight - window.innerHeight;
    // The reading line starts on the first post and stays above the part of the
    // screen where posts still rise, so it reaches the last one when that is in
    // place, or at the page's end.
    const end = list.getBoundingClientRect().bottom + window.scrollY - window.innerHeight * 0.55;
    const bottoms = Array.from(list.children, (row) => (row as HTMLElement).offsetTop + (row as HTMLElement).offsetHeight);
    track.current = { bottoms, travel: Math.min(end, maxScroll), maxScroll };
    setScrolled(rowAt(track.current, window.scrollY));
    if (track.current.travel <= 0 || !('ScrollTimeline' in window) || reducedMotion()) return;
    const carried = carrier.animate(markPath(track.current), {
      fill: 'both',
      timeline: new ScrollTimeline({ source: document.documentElement }),
    });
    return () => {
      carried.cancel();
    };
  }, [layout]);

  // At rest the mark leaves its carrier for the exact place of the active post.
  // useMoveOnChange takes it there and back, and keeps its speed from post to post.
  useLayoutEffect(() => {
    const carrier = carrierRef.current;
    const mark = markRef.current;
    const row = listRef.current?.querySelectorAll<HTMLElement>(':scope > li')[active];
    if (!carrier || !mark || !row) return;
    const carried = carrier.getAnimations().length > 0;
    mark.style.top = carried && !resting ? '0px' : `${row.getBoundingClientRect().top - carrier.getBoundingClientRect().top}px`;
    mark.style.setProperty('--tall', String(row.offsetHeight));
  }, [active, resting, layout]);
  useMoveOnChange(frameRef, `${resting ? active : 'carried'}/${layout}`);

  useEffect(() => {
    const list = listRef.current;
    if (!list) return;
    let rest = 0;
    const onScroll = (e: Event) => {
      setScrolled(rowAt(track.current, window.scrollY));
      setResting(false);
      // A pointer that rests while the page moves under it is not pointing at anything.
      setHeld((now) => {
        const kept = now.filter((h) => h.by === 'focus' && e.timeStamp - h.since < FOCUS_SCROLL);
        return kept.length === now.length ? now : kept;
      });
      window.clearTimeout(rest);
      rest = window.setTimeout(() => {
        setResting(true);
      }, REST);
    };
    const onLayout = () => {
      setLayout(`${list.offsetHeight}/${window.innerHeight}/${document.documentElement.scrollHeight}`);
    };
    const resized = new ResizeObserver(onLayout);
    resized.observe(list);
    resized.observe(document.body);
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onLayout);
    return () => {
      resized.disconnect();
      window.clearTimeout(rest);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onLayout);
    };
  }, []);

  const release = (by: Hold['by']) => {
    setHeld((now) => now.filter((h) => h.by !== by));
  };
  const hold = (by: Hold['by'], row: number, since: number) => {
    setHeld((now) => (now.some((h) => h.by === by && h.row === row) ? now : [...now.filter((h) => h.by !== by), { by, row, since }]));
  };

  return (
    <div className="mt-12 grid gap-x-12 lg:grid-cols-2 xl:gap-x-16">
      <div ref={frameRef} className="relative">
        <span ref={carrierRef} aria-hidden="true" className={styles.carrier}>
          <span ref={markRef} data-move="mark" data-live={changed || undefined} className={styles.mark} />
        </span>
        <ul
          ref={listRef}
          className={`${styles.list} border-t border-border`}
          onPointerLeave={() => {
            release('pointer');
          }}
          onBlur={() => {
            release('focus');
          }}
        >
          {items.map((post, i) => (
            <li
              key={post.href}
              className={`${i < FIRST_SCREEN ? 'leaves' : 'reveal'} border-b border-border`}
              // Not onPointerEnter: that also fires when the page scrolls under a resting pointer.
              // While the page is scrolling, only the scroll position counts.
              onPointerMove={(e) => {
                if (e.pointerType !== 'touch' && resting) hold('pointer', i, e.timeStamp);
              }}
              onFocus={(e) => {
                hold('focus', i, e.timeStamp);
              }}
            >
              <ArticleRow {...post} heading="h2" />
            </li>
          ))}
        </ul>
      </div>

      {/* Repeats code from the posts themselves, so assistive technology skips it. */}
      <div aria-hidden="true" className="leaves max-lg:hidden">
        <div className={`${styles.preview} code-surface shiki sticky top-24`}>
          {items.map(
            ({ href, excerpt }, i) =>
              excerpt && (
                <div key={href} data-active={i === active || undefined} className={styles.excerpt}>
                  <p className="border-b border-code-border px-5 py-3 font-mono text-xs text-fg-subtle">{excerpt.lang}</p>
                  <code className={styles.code}>
                    {excerpt.runs.map(([text, color], run) => (
                      <span key={run} style={{ color }}>{text}</span>
                    ))}
                  </code>
                </div>
              ),
          )}
        </div>
      </div>
    </div>
  );
}
