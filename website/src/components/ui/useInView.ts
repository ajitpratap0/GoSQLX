'use client';

import { useEffect, type RefObject } from 'react';

/** Milliseconds without a scroll event before the page counts as at rest. */
const REST = 200;

/**
 * Marks the element with `data-in-view` while it covers the middle of the
 * screen and the page is at rest. The step timers inside it (`StepTimer`) only
 * run then, so a demo never changes by itself while the page is moving.
 */
export function useInView(ref: RefObject<HTMLElement | null>) {
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let rest = 0;
    const scrolled = () => {
      el.removeAttribute('data-in-view');
      window.clearTimeout(rest);
      rest = window.setTimeout(() => {
        el.setAttribute('data-in-view', '');
      }, REST);
    };
    const observer = new IntersectionObserver(([entry]) => {
      window.removeEventListener('scroll', scrolled);
      window.clearTimeout(rest);
      el.removeAttribute('data-in-view');
      if (!entry.isIntersecting) return;
      window.addEventListener('scroll', scrolled, { passive: true });
      scrolled();
    }, { rootMargin: '-45% 0px' });
    observer.observe(el);
    return () => {
      observer.disconnect();
      window.removeEventListener('scroll', scrolled);
      window.clearTimeout(rest);
    };
  }, [ref]);
}
