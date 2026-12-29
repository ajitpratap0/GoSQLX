'use client';

import { useEffect, useState } from 'react';

/**
 * Id of the section being read: the last one whose top is at or above the live scroll
 * padding (5rem desktop, 7.5rem below lg) plus slack, so a clicked anchor, which lands at
 * exactly scroll-padding-top, counts as reached. First at the top, last at the bottom.
 * `media` limits tracking to the widths where the caller is visible. `ids` must be stable.
 */
export function useActiveHeading(ids: readonly string[], media: string): string {
  const [activeId, setActiveId] = useState('');

  useEffect(() => {
    if (ids.length === 0) return;
    const query = window.matchMedia(media);
    let raf = 0;

    const update = () => {
      raf = 0;
      if (!query.matches) return;
      const offset =
        (parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 80) + 16;
      let current = ids[0];
      for (const id of ids) {
        const el = document.getElementById(id);
        if (!el) continue;
        if (el.getBoundingClientRect().top <= offset) current = id;
        else break;
      }
      const atBottom =
        window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
      if (atBottom && window.scrollY > 0) current = ids[ids.length - 1];
      setActiveId(current);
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
