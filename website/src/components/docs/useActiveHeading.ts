'use client';

import { useEffect, useRef, useState, type Dispatch } from 'react';

/** The marker leaves for the next section over the last stretch of scrolling before it. */
const LEAD_PX = 160;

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
      const offset =
        (parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 80) + 16;
      let index = 0;
      let part = 0;
      for (let i = 0; i < ids.length; i++) {
        const el = document.getElementById(ids[i]);
        if (!el) continue;
        const distance = el.getBoundingClientRect().top - offset;
        if (distance <= 0) index = i;
        else {
          if (i === index + 1) part = Math.max(0, 1 - distance / LEAD_PX);
          break;
        }
      }
      const atBottom =
        window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
      if (atBottom && window.scrollY > 0) {
        index = ids.length - 1;
        part = 0;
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
