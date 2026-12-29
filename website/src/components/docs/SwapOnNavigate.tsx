'use client';

import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { reducedMotion, SWAP, EASE_OUT } from '@/lib/motion';

/** Path of the docs page shown last. Null until one has mounted: a page loaded directly must paint at once. */
let shownPath: string | null = null;

/**
 * Text that replaces the previous page's text while the menu beside it stays.
 * Next.js mounts it again for every slug, so mounting is the moment of the swap.
 */
export function SwapOnNavigate({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const path = window.location.pathname;
    if (shownPath !== null && shownPath !== path && !reducedMotion()) {
      ref.current?.animate(
        [{ opacity: 0, transform: 'translateY(6px)' }, {}],
        { duration: SWAP * 1000, easing: `cubic-bezier(${EASE_OUT.join(',')})` },
      );
    }
    shownPath = path;
  }, []);

  return <div ref={ref}>{children}</div>;
}
