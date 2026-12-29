'use client';
import { useCopyFeedback } from "./useCopyFeedback";

/** Small text button in an output pane's header. Taller on touch screens. */
export const PANE_ACTION =
  "pressable inline-flex min-h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-2.5 text-xs text-fg-muted hover:bg-fg/[0.07] hover:text-fg pointer-coarse:min-h-11";

/** Copies `text` and says whether it worked. The button's name stays the same for screen readers. */
export default function CopyAction({ text, label, children = "Copy" }: { text: () => string; label: string; children?: string }) {
  const { copied, copyFailed, flash } = useCopyFeedback();
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard.writeText(text()).then(
          () => {
            flash("copied");
          },
          () => {
            flash("failed");
          },
        );
      }}
      className={PANE_ACTION}
      aria-label={label}
    >
      <svg className={`h-3.5 w-3.5 ${copied ? "text-ok" : ""}`} fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" viewBox="0 0 24 24" aria-hidden="true">
        <path d={copied ? "M5 13l4 4L19 7" : "M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"} />
      </svg>
      <span aria-live="polite" className={copied ? "text-ok" : copyFailed ? "text-danger" : ""}>
        {copied ? "Copied" : copyFailed ? "Copy failed" : children}
      </span>
    </button>
  );
}
