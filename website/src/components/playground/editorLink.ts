// Marks one range of the editor's SQL, for example the word behind the AST row
// under the pointer. The mark moves with edits and never changes the text.
import { StateEffect, StateField, type EditorState, type Extension, type TransactionSpec } from "@codemirror/state";
import { Decoration, EditorView, type DecorationSet } from "@codemirror/view";
import type { SqlRange } from "./astLink";

const setLink = StateEffect.define<SqlRange | null>();
const mark = Decoration.mark({ class: "cm-linked" });

const linkField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(value, tr) {
    for (const e of tr.effects) {
      if (e.is(setLink)) return e.value ? Decoration.set(mark.range(e.value.from, e.value.to)) : Decoration.none;
    }
    return tr.docChanged ? value.map(tr.changes) : value;
  },
  provide: (field) => EditorView.decorations.from(field),
});

export const linkedRange = (): Extension => linkField;

/** Shows `range` as linked, or clears the mark. Ranges outside the document are ignored. */
export function linkTransaction(state: EditorState, range: SqlRange | null): TransactionSpec {
  const valid = range !== null && range.from >= 0 && range.from < range.to && range.to <= state.doc.length;
  return { effects: setLink.of(valid ? range : null) };
}

/** Puts the cursor at a 1-based line and column, clamped to the text, and scrolls it into view. */
export function revealTransaction(state: EditorState, line: number, column: number): TransactionSpec {
  const l = state.doc.line(Math.min(Math.max(line, 1), state.doc.lines));
  return { selection: { anchor: l.from + Math.min(Math.max(column - 1, 0), l.length) }, scrollIntoView: true };
}
