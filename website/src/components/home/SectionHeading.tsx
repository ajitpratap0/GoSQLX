import type { ReactNode } from 'react';

/** The one heading style for homepage sections: left-aligned, with an optional lead. */
export function SectionHeading({ id, title, pinned = false, children }: {
  id?: string;
  title: string;
  /** True inside a `.scroll-pin`, which has its own scroll motion. */
  pinned?: boolean;
  children?: ReactNode;
}) {
  return (
    <div className={`max-w-2xl ${pinned ? '' : 'reveal'}`.trim()}>
      <h2 id={id} className="text-h2 font-bold text-fg text-balance">{title}</h2>
      {children && <p className="mt-3 text-base sm:text-lg text-fg-muted text-pretty">{children}</p>}
    </div>
  );
}
