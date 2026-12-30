'use client';

import { useState, useEffect, useRef } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { DOCS_SIDEBAR, docsCategoryAnchor, type DocsSidebarItem } from '@/lib/constants';
import { TrackedList } from '@/components/docs/TrackedList';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';

const PACKAGES = 'packages';

function Chevron({ open }: { open: boolean }) {
  return (
    <svg
      className={`docs-chevron h-3.5 w-3.5 shrink-0 ${open ? '' : '-rotate-90'}`}
      fill="none"
      viewBox="0 0 24 24"
      stroke="currentColor"
      strokeWidth={2}
      aria-hidden="true"
    >
      <path strokeLinecap="round" strokeLinejoin="round" d="M19 9l-7 7-7-7" />
    </svg>
  );
}

export function Sidebar() {
  const pathname = usePathname();
  const slug = pathname.replace(/^\/docs\/?|\/$/g, '');
  const [mobileOpen, setMobileOpen] = useState(false);
  /** Groups the reader opened or closed by hand; the rest follow the current page. */
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  const asideRef = useRef<HTMLElement>(null);
  const openerRef = useRef<HTMLButtonElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  // Drawer: lock the page behind it, move focus in, and give focus back on close.
  useEffect(() => {
    if (!mobileOpen) return;
    const opener = openerRef.current;
    const wide = window.matchMedia('(min-width: 1024px)');
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileOpen(false);
    };
    const onWide = () => {
      setMobileOpen(false);
    };
    document.body.style.overflow = 'hidden';
    closeRef.current?.focus();
    window.addEventListener('keydown', onKey);
    wide.addEventListener('change', onWide);
    return () => {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', onKey);
      wide.removeEventListener('change', onWide);
      opener?.focus({ preventScroll: true });
    };
  }, [mobileOpen]);

  // Bring the current page into view inside the menu (scroll only the menu, never the page).
  useEffect(() => {
    const aside = asideRef.current;
    const link = aside?.querySelector<HTMLElement>('a[aria-current]');
    if (!aside || !link) return;
    const box = aside.getBoundingClientRect();
    const row = link.getBoundingClientRect();
    if (row.top < box.top + 16 || row.bottom > box.bottom - 16) {
      aside.scrollTop += row.top - box.top - aside.clientHeight / 2 + row.height / 2;
    }
  }, [slug, mobileOpen]);

  const inPackages = slug.startsWith('reference/api/');
  const isOpen = (key: string) => toggled[key] ?? (key === PACKAGES ? inPackages : true);
  const toggle = (key: string) => {
    setToggled((prev) => ({ ...prev, [key]: !isOpen(key) }));
  };

  // Rows below a group glide when it opens or closes. A closed row has no place to move from,
  // so it is marked only while it shows.
  const version = JSON.stringify([toggled, inPackages]);
  useMoveOnChange(asideRef, version);

  const row = (item: DocsSidebarItem, shown: boolean) => (
    <li key={item.slug} data-move={shown ? item.slug : undefined}>
      <Link
        href={`/docs/${item.slug}/`}
        onClick={() => { setMobileOpen(false); }}
        aria-current={item.slug === slug ? 'page' : undefined}
        className={`docs-menu-link ${item.depth === 1 ? 'pl-7 font-mono text-[0.8125rem]' : 'pl-4 text-sm'}`}
      >
        {item.depth === 1 ? item.label.replace(/ package$/, '') : item.label}
      </Link>
    </li>
  );

  return (
    <div className="contents lg:block lg:w-64 lg:shrink-0">
      {/* Below lg: a bar under the header. The page's "On this page" menu sits at its right end. */}
      <div className="docs-bar lg:hidden">
        <button
          ref={openerRef}
          type="button"
          onClick={() => { setMobileOpen(true); }}
          aria-expanded={mobileOpen}
          aria-controls="docs-sidebar"
          className="flex min-h-11 items-center gap-2 text-sm font-medium text-fg-muted hover:text-fg"
        >
          <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
            <path strokeLinecap="round" strokeLinejoin="round" d="M4 6h16M4 12h16M4 18h16" />
          </svg>
          Docs menu
        </button>
        <div aria-hidden="true" className="read-line" />
      </div>

      <div
        aria-hidden="true"
        data-open={mobileOpen || undefined}
        className="docs-scrim lg:hidden"
        onClick={() => { setMobileOpen(false); }}
      />

      {/* Sticky column on lg, drawer below. Hidden from focus and screen readers while closed. */}
      <aside
        ref={asideRef}
        id="docs-sidebar"
        aria-label="Documentation"
        data-open={mobileOpen || undefined}
        className="docs-drawer"
      >
        <div className="flex items-center justify-between pl-4 pt-2 lg:hidden">
          <span className="text-sm font-semibold text-fg">Docs menu</span>
          <button
            ref={closeRef}
            type="button"
            onClick={() => { setMobileOpen(false); }}
            className="flex h-11 w-11 items-center justify-center rounded-lg text-fg-muted hover:text-fg"
            aria-label="Close docs menu"
          >
            <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
              <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>
        <nav aria-label="Docs pages" className="pb-10 pt-2 lg:pt-8">
          <TrackedList current={`${slug} ${version}`} className="space-y-6">
            {DOCS_SIDEBAR.map((group) => {
              const open = isOpen(group.category);
              const listId = `docs-menu-${docsCategoryAnchor(group.category)}`;
              return (
                <div key={group.category} data-move={group.category} className="relative">
                  <button
                    type="button"
                    onClick={() => { toggle(group.category); }}
                    aria-expanded={open}
                    aria-controls={listId}
                    className="flex w-full items-center justify-between py-1 pl-4 pr-3 text-sm font-semibold text-fg max-lg:min-h-11"
                  >
                    {group.category}
                    <Chevron open={open} />
                  </button>
                  <ul id={listId} hidden={!open} className="mt-1">
                    {group.items.filter((item) => !item.depth).map((item) => {
                      if (item.slug !== 'reference/api') return row(item, open);
                      const packages = group.items.filter((p) => p.depth === 1);
                      const packagesOpen = isOpen(PACKAGES);
                      return [
                        row(item, open),
                        <li key={PACKAGES} data-move={open ? PACKAGES : undefined} className="relative">
                          <button
                            type="button"
                            onClick={() => { toggle(PACKAGES); }}
                            aria-expanded={packagesOpen}
                            aria-controls="docs-menu-packages"
                            className="docs-menu-link w-full justify-between pl-4 text-sm"
                          >
                            <span>{packages.length} packages</span>
                            <Chevron open={packagesOpen} />
                          </button>
                          <ul id="docs-menu-packages" hidden={!packagesOpen}>
                            {packages.map((p) => row(p, open && packagesOpen))}
                          </ul>
                        </li>,
                      ];
                    })}
                  </ul>
                </div>
              );
            })}
          </TrackedList>
        </nav>
      </aside>
    </div>
  );
}
