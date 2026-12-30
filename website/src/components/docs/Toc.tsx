'use client';

import { useCallback, useEffect, useMemo, useRef } from 'react';
import { TrackedList, type TrackedListHandle } from '@/components/docs/TrackedList';
import { useActiveHeading } from '@/components/docs/useActiveHeading';

interface TocProps {
  headings: { id: string; text: string; level: number }[];
  /** `rail` is the sticky xl sidebar; `collapsible` is the disclosure shown below xl. */
  variant?: 'rail' | 'collapsible';
}

export function Toc({ headings, variant = 'rail' }: TocProps) {
  const navRef = useRef<HTMLElement>(null);
  const detailsRef = useRef<HTMLDetailsElement>(null);
  const listRef = useRef<TrackedListHandle>(null);
  const ids = useMemo(() => headings.map((h) => h.id), [headings]);
  // Only the visible variant tracks scroll: rail at xl+, collapsible below.
  const activeId = useActiveHeading(
    ids,
    variant === 'rail' ? '(min-width: 1280px)' : '(max-width: 1279.98px)',
    (position) => listRef.current?.follow(position),
  );

  // Keep the active entry visible inside a scrolling list (scroll only the list, never the page).
  const revealActive = useCallback(() => {
    const nav = navRef.current;
    const link = nav?.querySelector<HTMLElement>('a[aria-current]');
    if (!nav || !link) return;
    const navRect = nav.getBoundingClientRect();
    const linkRect = link.getBoundingClientRect();
    if (linkRect.top < navRect.top || linkRect.bottom > navRect.bottom) {
      nav.scrollTop += linkRect.top - navRect.top - nav.clientHeight / 2 + linkRect.height / 2;
    }
  }, []);
  useEffect(revealActive, [activeId, revealActive]);

  // Close the open disclosure on Escape. Where it floats over the page (docs, below lg), a tap
  // outside closes it too; where it sits in the text, that would shift what is being tapped.
  useEffect(() => {
    if (variant !== 'collapsible') return;
    const onKey = (e: KeyboardEvent) => {
      const details = detailsRef.current;
      if (e.key !== 'Escape' || !details?.open) return;
      const hadFocus = details.contains(document.activeElement);
      details.open = false;
      if (hadFocus) details.querySelector('summary')?.focus();
    };
    const onPointer = (e: PointerEvent) => {
      const details = detailsRef.current;
      if (!details?.open || !(e.target instanceof Node) || details.contains(e.target)) return;
      if (navRef.current && getComputedStyle(navRef.current).position === 'absolute') details.open = false;
    };
    window.addEventListener('keydown', onKey);
    window.addEventListener('pointerdown', onPointer);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('pointerdown', onPointer);
    };
  }, [variant]);

  if (headings.length === 0) return null;

  const list = (
    <TrackedList ref={listRef}>
      <ul className="text-sm">
        {headings.map((heading) => (
          <li key={heading.id}>
            <a
              href={`#${heading.id}`}
              aria-current={activeId === heading.id ? 'location' : undefined}
              title={heading.text}
              onClick={() => {
                if (detailsRef.current) detailsRef.current.open = false;
              }}
              className={`docs-toc-link ${heading.level === 3 ? 'pl-7 text-[0.8125rem]' : 'pl-4'}`}
            >
              <span className="line-clamp-2">{heading.text}</span>
            </a>
          </li>
        ))}
      </ul>
    </TrackedList>
  );

  if (variant === 'collapsible') {
    return (
      <details ref={detailsRef} onToggle={revealActive} className="docs-toc-menu group xl:hidden">
        <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 text-sm font-medium text-fg-muted hover:text-fg [&::-webkit-details-marker]:hidden">
          On this page
          <svg
            className="docs-chevron h-4 w-4 group-open:rotate-180"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
            strokeWidth={2}
            aria-hidden="true"
          >
            <path strokeLinecap="round" strokeLinejoin="round" d="M19 9l-7 7-7-7" />
          </svg>
        </summary>
        <nav ref={navRef} aria-label="On this page" className="docs-toc-panel">
          {list}
        </nav>
      </details>
    );
  }

  return (
    <nav
      ref={navRef}
      aria-label="On this page"
      className="sticky top-24 -mx-1 hidden max-h-[calc(100vh-8rem)] overflow-y-auto overscroll-contain px-1 py-1 xl:block"
    >
      <p className="mb-3 text-sm font-semibold text-fg">On this page</p>
      {list}
    </nav>
  );
}
