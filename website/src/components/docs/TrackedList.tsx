'use client';

import { useEffect, useRef, type ReactNode } from 'react';
import './toc.css';

/**
 * A list of links with one marker beside the current one. The marker is a single element
 * placed from the current link's box, so it can travel between links instead of blinking
 * from one to the next. `current` changes whenever the marked link does.
 */
export function TrackedList({
  current,
  className = '',
  children,
}: {
  current: string;
  className?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const root = ref.current;
    if (!root) return;
    const place = () => {
      const link = root.querySelector<HTMLElement>('a[aria-current]');
      // offsetParent is null while the link sits in a closed group: hide the marker then.
      if (!link || !link.offsetParent) {
        root.removeAttribute('data-marked');
        return;
      }
      const top = link.getBoundingClientRect().top - root.getBoundingClientRect().top;
      root.style.setProperty('--marker-y', `${top}px`);
      root.style.setProperty('--marker-h', `${link.offsetHeight}`);
      root.setAttribute('data-marked', '');
    };
    place();
    // Text wrapping and opened groups move the link without a new `current`.
    const observer = new ResizeObserver(place);
    observer.observe(root);
    return () => observer.disconnect();
  }, [current]);

  return (
    <div ref={ref} className={`docs-tracked ${className}`}>
      <span aria-hidden="true" className="docs-marker" />
      {children}
    </div>
  );
}
