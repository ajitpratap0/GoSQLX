'use client';

import type { CSSProperties } from 'react';

/**
 * Calls `onDone` once, after `seconds`, to take the visitor to the next step.
 * Give it a new `key` for each step.
 *
 * The time is a CSS animation (motion.css), so it can be seen, and it waits
 * while the `useInView` element around it is off screen, has a part that is
 * pointed at (`data-on`, `data-linked`) or holds the keyboard focus. With reduced motion it never runs.
 */
export function StepTimer({ seconds, onDone, className = '' }: { seconds: number; onDone: () => void; className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={`step-timer ${className}`.trim()}
      style={{ '--seconds': `${seconds}s` } as CSSProperties}
      onAnimationEnd={onDone}
    />
  );
}
