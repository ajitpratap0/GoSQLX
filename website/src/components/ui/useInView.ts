'use client';

import { useEffect, type RefObject } from 'react';

/**
 * Marks the element with `data-in-view` while it covers the middle of the
 * screen. The step timers inside it (`StepTimer`) only run then.
 */
export function useInView(ref: RefObject<HTMLElement | null>) {
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const observer = new IntersectionObserver(([entry]) => {
      el.toggleAttribute('data-in-view', entry.isIntersecting);
    }, { rootMargin: '-45% 0px' });
    observer.observe(el);
    return () => {
      observer.disconnect();
    };
  }, [ref]);
}
