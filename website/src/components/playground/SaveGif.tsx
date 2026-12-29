'use client';
import { useEffect, useRef, useState } from "react";
import { Modal } from "@/components/ui/Modal";
import { PANE_ACTION } from "./CopyAction";
import type { AstDocument } from "./astJson";
import type { HighlightSource } from "./editorHighlight";
import { reducedMotion } from "@/lib/motion";

const FILE_NAME = "gosqlx-query.gif";

interface Made {
  file: File;
  /** A data: URL, because the site's Content-Security-Policy allows no blob: images. */
  url: string;
}

function toDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      resolve(String(reader.result));
    };
    reader.onerror = () => {
      reject(new Error("The GIF could not be read."));
    };
    reader.readAsDataURL(blob);
  });
}

export interface SaveGifProps {
  sql: string;
  ast: AstDocument;
  dialect: string;
  highlight: HighlightSource;
}

/** Turns the parsed query into an animated GIF the visitor can save or share. */
export default function SaveGif({ sql, ast, dialect, highlight }: SaveGifProps) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [made, setMade] = useState<Made | null>(null);
  /** The preview loops, so with reduced motion it waits to be asked. */
  const [play, setPlay] = useState(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const make = async () => {
    if (busy) return;
    setBusy(true);
    setFailed(false);
    try {
      const [{ exportGif }, spans] = await Promise.all([import("./gifExport"), highlight(sql)]);
      const blob = await exportGif({ sql, ast, spans: spans ?? [], dialect });
      const url = await toDataUrl(blob);
      if (!mounted.current) return;
      setPlay(!reducedMotion());
      setMade({ file: new File([blob], FILE_NAME, { type: "image/gif" }), url });
    } catch (error) {
      console.error("Save as GIF failed:", error);
      if (mounted.current) setFailed(true);
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const canShare = made !== null && typeof navigator.canShare === "function" && navigator.canShare({ files: [made.file] });
  const action = "inline-flex min-h-11 items-center justify-center rounded-lg px-5 text-sm font-medium transition-colors";

  return (
    <>
      <button
        type="button"
        onClick={() => {
          void make();
        }}
        // Not `disabled`: that would drop keyboard focus, and the dialog returns focus here.
        aria-disabled={busy}
        className={`${PANE_ACTION} aria-disabled:cursor-progress`}
      >
        <span aria-live="polite">{busy ? "Making GIF…" : failed ? "GIF failed, try again" : "Save as GIF"}</span>
      </button>
      {made && (
        <Modal
          title="Your query as a GIF"
          className="max-w-2xl"
          onClose={() => {
            setMade(null);
          }}
        >
          {play ? (
            // eslint-disable-next-line @next/next/no-img-element -- made in the browser, so there is nothing to optimise
            <img src={made.url} alt="Animation of your SQL turning into highlighted words, then into its syntax tree" className="mx-auto max-h-[60dvh]" />
          ) : (
            <button
              type="button"
              onClick={() => {
                setPlay(true);
              }}
              className={`${action} mx-4 mt-4 border border-border text-fg hover:bg-fg/[0.06]`}
            >
              Play the preview
            </button>
          )}
          <div className="flex flex-wrap items-center gap-3 p-4">
            <a href={made.url} download={FILE_NAME} className={`${action} bg-brand text-brand-fg`}>
              Download
            </a>
            {canShare && (
              <button
                type="button"
                onClick={() => {
                  // Rejects when the visitor closes the share sheet, which needs no message.
                  navigator.share({ files: [made.file] }).catch(() => undefined);
                }}
                className={`${action} border border-border text-fg hover:bg-fg/[0.06]`}
              >
                Share
              </button>
            )}
            <p className="text-xs text-fg-muted">
              {Math.max(1, Math.round(made.file.size / 1024))} KB. Made in your browser; your SQL was not uploaded.
            </p>
          </div>
        </Modal>
      )}
    </>
  );
}
