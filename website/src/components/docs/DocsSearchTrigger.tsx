'use client';

export function DocsSearchTrigger() {
  function openSearch() {
    // Dispatch Cmd+K so the Navbar's global listener opens the modal
    window.dispatchEvent(
      new KeyboardEvent('keydown', {
        key: 'k',
        metaKey: true,
        bubbles: true,
      }),
    );
  }

  return (
    <button
      type="button"
      onClick={openSearch}
      className="mt-8 flex min-h-12 w-full max-w-xl items-center gap-3 rounded-lg border border-border-strong bg-bg-raised px-4 text-base text-fg-muted transition-colors hover:border-fg-subtle hover:text-fg"
    >
      <svg
        aria-hidden="true"
        className="h-4 w-4 shrink-0"
        fill="none"
        viewBox="0 0 24 24"
        stroke="currentColor"
        strokeWidth={2}
      >
        <path
          strokeLinecap="round"
          strokeLinejoin="round"
          d="M21 21l-5.197-5.197m0 0A7.5 7.5 0 105.196 5.196a7.5 7.5 0 0010.607 10.607z"
        />
      </svg>
      <span className="flex-1 text-left">Search documentation</span>
      <kbd aria-hidden="true" className="rounded border border-border px-1.5 py-0.5 font-mono text-xs text-fg-muted max-lg:hidden">
        &#8984;K
      </kbd>
    </button>
  );
}
