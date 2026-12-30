'use client';

import { useEffect, useRef, useState, type Dispatch } from 'react';

/** The marker travels to the next section while that covers the last part of the screen height. */
const LEAD = 0.4;
/** Over the last pixels of the page the reading line drops to the bottom edge, so the last section counts. */
const END_PX = 160;

/**
 * Id of the section being read: the last one whose top is at or above the live scroll
 * padding (5rem desktop, 7.5rem below lg) plus slack, so a clicked anchor, which lands at
 * exactly scroll-padding-top, counts as reached. First at the top, last at the bottom.
 * `media` limits tracking to the widths where the caller is visible. `ids` must be stable.
 *
 * `onPosition` gets the same thing as a number on every scroll frame, with a fraction while
 * the next section approaches, so a marker can follow the scroll in both directions.
 */
export function useActiveHeading(
  ids: readonly string[],
  media: string,
  onPosition?: Dispatch<number>,
): string {
  const [activeId, setActiveId] = useState('');
  const report = useRef(onPosition);

  useEffect(() => {
    report.current = onPosition;
  });

  useEffect(() => {
    if (ids.length === 0) return;
    const query = window.matchMedia(media);
    let raf = 0;

    const update = () => {
      raf = 0;
      if (!query.matches) return;
      const screen = window.innerHeight;
      const range = document.documentElement.scrollHeight - screen;
      const end = Math.min(END_PX, range);
      const left = range - window.scrollY;
      const drop = left < end ? 1 - Math.max(0, left) / end : 0;
      const top =
        (parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 80) + 16;
      const line = top + (screen - top) * drop;
      let index = 0;
      let part = 0;
      let previous = -Infinity;
      for (let i = 0; i < ids.length; i++) {
        const el = document.getElementById(ids[i]);
        if (!el) continue;
        const distance = el.getBoundingClientRect().top - line;
        if (distance > 0) {
          // Sections closer together than the lead share the way between them, so it never jumps.
          const lead = Math.min(screen * LEAD, distance - previous);
          if (i > 0) part = Math.max(0, 1 - distance / lead);
          break;
        }
        index = i;
        previous = distance;
      }
      setActiveId(ids[index]);
      report.current?.(index + part);
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };

    update();
    window.addEventListener('scroll', schedule, { passive: true });
    window.addEventListener('resize', schedule, { passive: true });
    return () => {
      window.removeEventListener('scroll', schedule);
      window.removeEventListener('resize', schedule);
      if (raf) cancelAnimationFrame(raf);
    };
  }, [ids, media]);

  return activeId;
}
