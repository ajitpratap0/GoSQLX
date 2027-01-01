'use client';

import { useEffect, useRef, type ReactNode } from 'react';

/**
 * A native modal dialog. Render it to open it. The browser handles focus,
 * Escape and the inert page behind it.
 */
export function Modal({ title, onClose, className = '', children }: {
  title: string;
  onClose: () => void;
  className?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    // No close() on cleanup: removing the element closes it, and React's development
    // double run would otherwise send a late close event that dismisses the dialog.
    ref.current?.showModal();
  }, []);

  return (
    <dialog
      ref={ref}
      aria-label={title}
      onClose={onClose}
      onClick={(e) => {
        if (e.target === ref.current) ref.current.close();
      }}
      className={`m-auto max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] overflow-auto rounded-xl border border-border bg-bg-overlay text-fg shadow-2xl backdrop:bg-scrim ${className}`}
    >
      <div className="flex items-center justify-between gap-4 py-1 pl-4 pr-1">
        <h2 className="text-sm font-semibold">{title}</h2>
        <button
          type="button"
          onClick={() => {
            ref.current?.close();
          }}
          aria-label="Close"
          className="inline-flex min-h-11 min-w-11 items-center justify-center rounded-lg text-fg-muted transition-colors hover:text-fg"
        >
          <svg className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M6 6l12 12M18 6L6 18" />
          </svg>
        </button>
      </div>
      {children}
    </dialog>
  );
}
