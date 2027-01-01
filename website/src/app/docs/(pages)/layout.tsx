import type { ReactNode } from 'react';
import { Sidebar } from '@/components/docs/Sidebar';
import '../docs.css';

/**
 * Shared shell of every docs page. It lives above the [...slug] segment on purpose:
 * the menu then survives navigation, so it keeps its scroll position and the groups
 * the reader opened or closed.
 */
export default function DocPagesLayout({ children }: { children: ReactNode }) {
  return (
    <div className="mx-auto flex w-full max-w-[90rem] flex-col lg:flex-row">
      <Sidebar />
      {children}
    </div>
  );
}
