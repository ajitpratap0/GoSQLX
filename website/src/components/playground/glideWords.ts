// When the page rewrites the SQL in the editor (tidying it, or taking another
// dialect's version), each word that stays moves to its new place.
import type { EditorView } from "@codemirror/view";
import { MOVE, SWAP, reducedMotion } from "@/lib/motion";
import { compareSql } from "./sqlChanges";

/** Above this, the move is a blur that costs frames. */
const MAX_WORDS = 160;

interface Spot {
  left: number;
  top: number;
  color: string;
}

/** Where the words of a text start, in the order compareSql counts them. */
function starts(sql: string): number[] {
  let at = 0;
  return compareSql(sql, sql).words.map((w) => {
    const start = at + w.gap.length;
    at = start + w.text.length;
    return start;
  });
}

export function glideWords(view: EditorView, next: string, apply: () => void) {
  const before = view.state.doc.toString();
  const { words } = compareSql(before, next);
  const from = starts(before);
  if (reducedMotion() || !before.trim() || !words.some((w) => !w.changed) || words.length > MAX_WORDS || from.length > MAX_WORDS) {
    apply();
    return;
  }
  const spot = (at: number): Spot | null => {
    const place = view.coordsAtPos(at, 1);
    if (!place) return null;
    const { node, offset } = view.domAtPos(at, 1);
    const inside = node.childNodes[offset] ?? node;
    const el = inside instanceof Element ? inside : inside.parentElement;
    return { left: place.left, top: place.top, color: el ? getComputedStyle(el).color : "" };
  };
  const old = from.map(spot);
  apply();
  view.requestMeasure({
    read: () => {
      let at = 0;
      const box = view.scrollDOM.getBoundingClientRect();
      const moves = words.map((w) => {
        const start = at + w.gap.length;
        at = start + w.text.length;
        const to = spot(start);
        return { text: w.text, to, from: w.changed ? null : old[Number(w.key.slice(2))] };
      });
      return { box, moves, font: getComputedStyle(view.scrollDOM) };
    },
    write: ({ box, moves, font }) => {
      const layer = document.createElement("div");
      layer.setAttribute("aria-hidden", "true");
      Object.assign(layer.style, { position: "fixed", left: `${box.left}px`, top: `${box.top}px`, width: `${box.width}px`, height: `${box.height}px`, overflow: "hidden", pointerEvents: "none", zIndex: "20", fontFamily: font.fontFamily, fontSize: font.fontSize, lineHeight: font.lineHeight });
      const running: Animation[] = [];
      for (const { text, to, from: start } of moves) {
        if (!to) continue;
        const word = document.createElement("span");
        word.textContent = text;
        Object.assign(word.style, { position: "absolute", whiteSpace: "pre", // The new text gets its colours a moment later, so a word keeps the colour it had.
          color: (start ?? to).color, left: `${to.left - box.left}px`, top: `${to.top - box.top}px` });
        layer.append(word);
        running.push(
          start
            ? word.animate({ transform: [`translate(${start.left - to.left}px, ${start.top - to.top}px)`, "none"] }, { duration: MOVE * 1000, easing: getComputedStyle(document.documentElement).getPropertyValue("--ease-spring").trim() || "ease-out" })
            : word.animate({ opacity: [0, 1] }, { duration: SWAP * 1000, delay: (MOVE - SWAP) * 1000, fill: "backwards" }),
        );
      }
      document.body.append(layer);
      const content = view.contentDOM;
      content.style.opacity = "0";
      const done = () => {
        layer.remove();
        content.style.opacity = "";
      };
      void Promise.all(running.map((a) => a.finished)).then(done, done);
    },
  });
}
