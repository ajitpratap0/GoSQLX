'use client';

import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { reducedMotion, SWAP, EASE_OUT } from '@/lib/motion';

/** False until the first docs page has mounted: a page loaded directly must paint at once. */
let visited = false;

/** Text that replaces the previous page's text while the menu beside it stays. */
export function SwapOnNavigate({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (visited && !reducedMotion()) {
      ref.current?.animate(
        [{ opacity: 0, transform: 'translateY(6px)' }, {}],
        { duration: SWAP * 1000, easing: `cubic-bezier(${EASE_OUT.join(',')})` },
      );
    }
    visited = true;
  }, []);

  return <div ref={ref}>{children}</div>;
}
