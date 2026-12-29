'use client';

import { useMemo, useRef } from 'react';
import { TrackedList, type TrackedListHandle } from '@/components/docs/TrackedList';
import { useActiveHeading } from '@/components/docs/useActiveHeading';

/** Section index of /docs/: a row of links on small screens, a sticky list that follows the scroll on lg. */
export function DocsIndexNav({ sections }: { sections: { id: string; label: string }[] }) {
  const ids = useMemo(() => sections.map((s) => s.id), [sections]);
  const listRef = useRef<TrackedListHandle>(null);
  const activeId = useActiveHeading(ids, '(min-width: 1024px)', (position) => listRef.current?.follow(position));

  return (
    <nav aria-label="Documentation sections" className="pt-6 lg:sticky lg:top-16 lg:self-start lg:pt-12">
      <TrackedList ref={listRef} className="docs-index">
        <ul className="flex flex-wrap gap-x-5 lg:block">
          {sections.map((section) => (
            <li key={section.id}>
              <a
                href={`#${section.id}`}
                aria-current={activeId === section.id ? 'location' : undefined}
                className="docs-toc-link min-h-11 text-base lg:min-h-0 lg:pl-4"
              >
                {section.label}
              </a>
            </li>
          ))}
        </ul>
      </TrackedList>
    </nav>
  );
}
