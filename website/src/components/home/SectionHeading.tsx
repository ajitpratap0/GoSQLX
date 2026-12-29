import type { ReactNode } from 'react';

/** The one heading style for homepage sections: left-aligned, with an optional lead. */
export function SectionHeading({ id, title, children }: {
  id?: string;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="reveal max-w-2xl">
      <h2 id={id} className="text-h2 font-bold text-fg text-balance">{title}</h2>
      {children && <p className="mt-3 text-base sm:text-lg text-fg-muted text-pretty">{children}</p>}
    </div>
  );
}
