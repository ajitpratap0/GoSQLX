'use client';

import { useRef, type ReactNode } from 'react';
import { useScrollProgress } from '@/components/ui/useScrollProgress';
import styles from './scroll-in.module.css';

/**
 * A section whose direct children rise into place with the scroll, one after
 * the other, and sink back when it is reversed. Unlike `.reveal` it plays over
 * nearly half the screen and also works without scroll-driven CSS animations.
 */
export function ScrollIn({ className, children }: { className: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useScrollProgress(ref);
  return (
    <div ref={ref} className={`${styles.group} ${className}`}>
      {children}
    </div>
  );
}
