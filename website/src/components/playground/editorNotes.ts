// What the answers say about the SQL, shown on the SQL itself: findings are
// underlined, and a parse error is explained right below its line.
import { StateEffect, StateField, type EditorState, type Extension, type Range, type TransactionSpec } from "@codemirror/state";
import { Decoration, EditorView, WidgetType, type DecorationSet } from "@codemirror/view";
import type { SqlRange } from "./astLink";

export type NoteTone = "danger" | "warn";

export interface EditorNotes {
  /** The SQL the notes are about; they are left out when the editor holds something else. */
  source: string;
  marks: (SqlRange & { tone: NoteTone })[];
  /** A message below a 1-based line. */
  message: { line: number; text: string } | null;
}

class Message extends WidgetType {
  readonly text: string;
  constructor(text: string) {
    super();
    this.text = text;
  }
  eq(other: Message) {
    return other.text === this.text;
  }
  toDOM() {
    const el = document.createElement("div");
    el.className = "cm-note-message";
    // The editor's description already gives this text to screen readers.
    el.setAttribute("aria-hidden", "true");
    const box = document.createElement("div");
    box.textContent = this.text;
    el.append(box);
    return el;
  }
}

const setNotes = StateEffect.define<DecorationSet>();

const notesField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(value, tr) {
    for (const e of tr.effects) if (e.is(setNotes)) return e.value;
    return tr.docChanged ? value.map(tr.changes) : value;
  },
  provide: (field) => EditorView.decorations.from(field),
});

const theme = EditorView.theme({
  ".cm-note-danger, .cm-note-warn": { textDecorationLine: "underline", textDecorationThickness: "2px", textUnderlineOffset: "4px" },
  ".cm-note-danger": { textDecorationColor: "var(--danger)" },
  ".cm-note-warn": { textDecorationStyle: "dotted", textDecorationColor: "var(--warn)" },
  // Padding, because the editor does not count a margin when it places line numbers.
  ".cm-note-message": { padding: "0.125rem 0.75rem 0.375rem 0.5rem" },
  ".cm-note-message > div": {
    padding: "0.375rem 0.625rem",
    borderRadius: "0.375rem",
    backgroundColor: "color-mix(in srgb, var(--danger) 12%, transparent)",
    color: "var(--danger)",
    fontFamily: "var(--font-sans, inherit)",
    fontSize: "0.8125rem",
    lineHeight: "1.4",
    whiteSpace: "normal",
  },
});

export const editorNotes = (): Extension => [notesField, theme];

export function notesTransaction(state: EditorState, notes: EditorNotes | null): TransactionSpec {
  const { doc } = state;
  if (!notes || doc.toString() !== notes.source) return { effects: setNotes.of(Decoration.none) };
  const ranges: Range<Decoration>[] = notes.marks
    .filter((m) => m.from >= 0 && m.from < m.to && m.to <= doc.length)
    .map((m) => Decoration.mark({ class: `cm-note-${m.tone}` }).range(m.from, m.to));
  if (notes.message) {
    const line = doc.line(Math.min(Math.max(notes.message.line, 1), doc.lines));
    ranges.push(Decoration.widget({ widget: new Message(notes.message.text), block: true, side: 1 }).range(line.to));
  }
  return { effects: setNotes.of(Decoration.set(ranges, true)) };
}
