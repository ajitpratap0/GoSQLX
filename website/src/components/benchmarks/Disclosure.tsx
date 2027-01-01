import type { ReactNode } from 'react';

/** Native disclosure: works without JavaScript, and find-in-page opens it. */
export function Disclosure({ summary, children }: { summary: string; children: ReactNode }) {
  return (
    <details className="bench-details border-t border-border">
      <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2 py-3 text-sm font-medium text-fg-muted hover:text-fg [&::-webkit-details-marker]:hidden">
        <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} className="bench-chevron h-4 w-4 shrink-0">
          <path strokeLinecap="round" strokeLinejoin="round" d="M9 5l7 7-7 7" />
        </svg>
        {summary}
      </summary>
      <div className="swap-in pb-6 pt-2">{children}</div>
    </details>
  );
}
