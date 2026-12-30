'use client';

import { useState } from 'react';
import { Modal } from '@/components/ui/Modal';

/** Opens the intro video. Nothing of the video, not even its poster, is requested before that. */
export function IntroVideo() {
  const [open, setOpen] = useState(false);

  return (
    <>
      <button
        type="button"
        onClick={() => {
          setOpen(true);
        }}
        className="inline-flex min-h-11 items-center gap-2 text-sm font-medium text-fg-muted transition-colors hover:text-fg"
      >
        <svg className="h-5 w-5 text-brand" fill="none" stroke="currentColor" strokeWidth={2} strokeLinejoin="round" viewBox="0 0 24 24" aria-hidden="true">
          <circle cx="12" cy="12" r="10" />
          <path d="M10 8l6 4-6 4z" fill="currentColor" stroke="none" />
        </svg>
        Watch the 26-second intro
      </button>
      {open && (
        <Modal
          title="GoSQLX in 26 seconds"
          onClose={() => {
            setOpen(false);
          }}
          className="max-w-5xl"
        >
          <video
            className="aspect-video w-full bg-black"
            src="/videos/gosqlx-intro.mp4"
            poster="/videos/gosqlx-intro.webp"
            width={1280}
            height={720}
            controls
            autoPlay
            muted
            playsInline
            aria-describedby="intro-video-text"
          />
          <p id="intro-video-text" className="p-4 text-sm text-fg-muted text-pretty">
            No sound. GoSQLX splits <code className="font-mono text-fg">SELECT name FROM users WHERE age &gt; 18</code> into tokens and builds its
            syntax tree. It then translates a MySQL query to PostgreSQL, SQL Server and Oracle, and shows the Go code that parses a query.
          </p>
        </Modal>
      )}
    </>
  );
}
