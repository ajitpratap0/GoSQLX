'use client';
import { Fragment, useRef, useState } from "react";
import { useMoveOnChange } from "@/components/ui/useMoveOnChange";
import type { Piece, Tone } from "./answerText";

const TONE: Record<Tone, string> = {
  name: "font-mono text-[0.92em] font-medium tracking-tight text-accent",
  danger: "text-danger",
  warn: "text-warn",
  ok: "text-ok",
};

function Sentences({ pieces, enter }: { pieces: Piece[]; enter: boolean }) {
  const ref = useRef<HTMLParagraphElement>(null);
  const text = pieces.map((p) => p.text).join("");
  useMoveOnChange(ref, text);
  // Words with the punctuation that touches them, so a full stop never starts a line.
  const words: Piece[][] = [];
  let joined = false;
  for (const { text: part, tone } of pieces) {
    for (const word of part.split(/( +)/).filter(Boolean)) {
      const space = word.trim() === "";
      if (!space && joined) words.at(-1)?.push({ text: word, tone });
      else if (!space) words.push([{ text: word, tone }]);
      joined = !space;
    }
  }
  const seen = new Map<string, number>();
  return (
    <p ref={ref} className={`pg-headline relative ${enter ? "swap-in" : ""}`}>
      {words.map((parts, i) => {
        const word = parts[0].text;
        const n = seen.get(word) ?? 0;
        seen.set(word, n + 1);
        return (
          <Fragment key={`${word}-${n}`}>
            {i > 0 && " "}
            <span data-move={`${word}-${n}`} className="inline-block max-w-full break-words">
              {parts.map((p, k) => (
                <span key={k} className={p.tone && TONE[p.tone]}>
                  {p.text}
                </span>
              ))}
            </span>
          </Fragment>
        );
      })}
    </p>
  );
}

const wordsOf = (pieces: Piece[]) => pieces.map((p) => p.text).join("").split(/ +/).filter((w) => w.length > 3);

/** The answer in words. When most words stay, they move to their new place; otherwise the new answer fades in whole. */
export function Headline({ pieces }: { pieces: Piece[] }) {
  const [shown, setShown] = useState({ pieces, scene: 0 });
  let { scene } = shown;
  if (shown.pieces !== pieces) {
    const old = new Set(wordsOf(shown.pieces));
    const next = wordsOf(pieces);
    if (next.filter((w) => old.has(w)).length < next.length * 0.6) scene++;
    setShown({ pieces, scene });
  }
  return <Sentences key={scene} pieces={pieces} enter={scene > 0} />;
}
