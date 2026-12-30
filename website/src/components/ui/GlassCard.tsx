import type { ReactNode } from 'react';

/**
 * A plain raised surface. It has no hover effect on purpose: cards that are not
 * links must not look clickable. Linked cards use `glass glass-hover` on the link.
 */
export function GlassCard({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={`glass relative overflow-hidden ${className}`}>{children}</div>;
}
