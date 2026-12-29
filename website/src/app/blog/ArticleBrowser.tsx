'use client';

import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import type { CodeRun } from '@/lib/article-excerpt';
import { ArticleRow, type ArticleRowProps } from './ArticleRow';
import styles from './blog.module.css';

export type BrowserItem = Omit<ArticleRowProps, 'heading'> & {
  /** Build-time highlighted opening code of the post. */
  excerpt: { lang: string; runs: CodeRun[] } | null;
};

/** Posts that can be on the first screen. They are in place when the page opens; later ones rise with the scroll. */
const FIRST_SCREEN = 4;

interface Hold {
  by: 'pointer' | 'focus';
  row: number;
}

/**
 * The list of posts, with the opening code of one of them beside it on wide
 * screens. The post under the pointer or keyboard focus wins; otherwise the
 * preview follows the scroll position from the first post to the last.
 */
export function ArticleBrowser({ items }: { items: BrowserItem[] }) {
  const frameRef = useRef<HTMLDivElement>(null);
  const markRef = useRef<HTMLSpanElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const [scrolled, setScrolled] = useState(0);
  // Rows held by the pointer and by keyboard focus, the latest one last.
  const [held, setHeld] = useState<Hold[]>([]);
  const active = held.at(-1)?.row ?? scrolled;
  const scrolledAt = useRef(-Infinity);
  // The first preview is simply there; only a replaced one fades in.
  const [changed, setChanged] = useState(false);
  if (active !== 0 && !changed) setChanged(true);

  // One mark travels between rows of different heights. It is placed first, then
  // useMoveOnChange carries it there and keeps its speed from row to row.
  const [listHeight, setListHeight] = useState(0);
  useLayoutEffect(() => {
    const list = listRef.current;
    const mark = markRef.current;
    const row = list?.querySelectorAll<HTMLElement>(':scope > li')[active];
    if (!list || !mark || !row) return;
    mark.style.top = `${row.offsetTop}px`;
    mark.style.setProperty('--tall', String(row.offsetHeight));
    mark.toggleAttribute('data-rises', active >= FIRST_SCREEN);
    const resized = new ResizeObserver(() => {
      setListHeight(list.offsetHeight);
    });
    resized.observe(list);
    return () => {
      resized.disconnect();
    };
  }, [active, listHeight]);
  useMoveOnChange(frameRef, `${active}/${listHeight}`);

  useEffect(() => {
    const wide = window.matchMedia('(min-width: 1024px)');
    let raf = 0;
    const update = () => {
      raf = 0;
      const list = listRef.current;
      if (!list || !wide.matches) return;
      // The reading line moves down the list as the page moves up. It starts on
      // the first post and stays above the part of the screen where posts still
      // rise, so it reaches the last one when that is in place, or at the page's end.
      const { top, height } = list.getBoundingClientRect();
      const end = top + window.scrollY + height - window.innerHeight * 0.55;
      const travel = Math.min(end, document.documentElement.scrollHeight - window.innerHeight);
      const progress = travel > 0 ? Math.min(1, Math.max(0, window.scrollY / travel)) : 0;
      const line = top + progress * height;
      const bottoms = Array.from(list.children, (row) => row.getBoundingClientRect().bottom);
      const at = bottoms.findIndex((bottom) => bottom > line);
      setScrolled(at < 0 ? bottoms.length - 1 : at);
    };
    const onResize = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    const onScroll = (e: Event) => {
      scrolledAt.current = e.timeStamp;
      // A pointer that rests while the page moves under it is not pointing at anything.
      setHeld((now) => (now.some((h) => h.by === 'pointer') ? now.filter((h) => h.by !== 'pointer') : now));
      onResize();
    };
    update();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onResize, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onResize);
      cancelAnimationFrame(raf);
    };
  }, []);

  const release = (by: Hold['by']) => {
    setHeld((now) => now.filter((h) => h.by !== by));
  };
  const hold = (by: Hold['by'], row: number) => {
    setHeld((now) => (now.some((h) => h.by === by && h.row === row) ? now : [...now.filter((h) => h.by !== by), { by, row }]));
  };

  return (
    <div className="mt-12 grid gap-x-12 lg:grid-cols-2 xl:gap-x-16">
      <div ref={frameRef} className="relative">
        <span ref={markRef} data-move="mark" data-live={changed || undefined} aria-hidden="true" className={styles.mark} />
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
                if (e.pointerType !== 'touch' && e.timeStamp - scrolledAt.current > 120) hold('pointer', i);
              }}
              onFocus={() => {
                hold('focus', i);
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
                <div key={href} data-active={i === active || undefined} className={`${styles.excerpt} ${i === active && changed ? 'swap-in' : ''}`}>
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
