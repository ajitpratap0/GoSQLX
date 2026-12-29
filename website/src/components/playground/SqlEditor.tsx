'use client';
import { useRef, useEffect, useState, type MouseEvent as ReactMouseEvent } from "react";
import { EditorView, lineNumbers, placeholder as cmPlaceholder, keymap } from "@codemirror/view";
import { Annotation, EditorState, Compartment, Prec } from "@codemirror/state";
import { sql } from "@codemirror/lang-sql";
import { oneDarkHighlightStyle, oneDarkTheme } from "@codemirror/theme-one-dark";
import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import {
  syntaxHighlighting,
  defaultHighlightStyle,
  bracketMatching,
  HighlightStyle,
} from "@codemirror/language";
import { tags } from "@lezer/highlight";
import { errorMarkerTransaction, parseErrorMarker, type EditorErrorMarker } from "./editorDiagnostics";
import {
  gosqlxHighlighting,
  gosqlxHighlightSource,
  highlightActivation,
  isGosqlxHighlightActive,
  type HighlightSource,
} from "./editorHighlight";
import type { SqlRange } from "./astLink";
import { linkedRange, linkTransaction, revealTransaction } from "./editorLink";
import { editorNotes, notesTransaction, type EditorNotes } from "./editorNotes";
import { glideWords } from "./glideWords";
import { SWAP, reducedMotion } from "@/lib/motion";

// Override oneDark's coral (#e06c75) which fails WCAG AA (4.38:1 on #282c34).
// #e87980 achieves ~5.07:1 contrast against #282c34.
const accessibleHighlight = HighlightStyle.define([
  { tag: [tags.name, tags.deleted, tags.character, tags.propertyName, tags.macroName], color: "#e87980" },
]);

/** Marks text the page put in the editor, which is not reported back as typing. */
const fromPage = Annotation.define<boolean>();

interface SqlEditorProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  readOnly?: boolean;
  minHeight?: string;
  ariaLabel?: string;
  /** Parse error to mark in the editor; cleared on the next edit. */
  errorMarker?: EditorErrorMarker | null;
  /**
   * GoSQLX span source (the WASM parser). While it yields spans they colour
   * the text; until then, or when it fails, the generic Lezer SQL
   * highlighting is used.
   */
  highlighter?: HighlightSource | null;
  /** Wrap long lines instead of scrolling sideways. */
  wrap?: boolean;
  /** Findings to underline, and the message to show below a line. */
  notes?: EditorNotes | null;
  /** Range to mark as linked with something outside the editor. */
  link?: SqlRange | null;
  /** Called when the visitor moves the cursor. `text` builds the document's text, so call it only when needed. */
  onCaret?: (text: () => string, offset: number) => void;
  /** Moves the cursor to a 1-based position and focuses the editor. Pass a new object for each jump. */
  reveal?: { line: number; column: number } | null;
  /** Whether a new `value` is the same query rewritten, so its words move to their new places. */
  glide?: boolean;
}

const baseTheme = EditorView.theme({
  "&": {
    height: "100%",
    overflow: "hidden",
  },
  "&.cm-focused": {
    outline: "none", // The pane draws the ring (playground.css): the gutter would cover it here.
  },
  ".cm-scroller": {
    overflow: "auto",
    overscrollBehaviorX: "contain",
    fontFamily: "'JetBrains Mono', 'Fira Code', 'Cascadia Code', monospace",
    fontSize: "14px",
    lineHeight: "1.6",
    // Stretch .cm-content to the full pane so a click below the last line
    // lands in the editable area and focuses the editor.
    alignItems: "stretch",
  },
  ".cm-gutters": {
    borderRight: "none",
  },
  ".cm-content": {
    maxWidth: "100%",
  },
  ".cm-linked": {
    borderRadius: "0.25rem",
    backgroundColor: "color-mix(in srgb, var(--accent) 22%, transparent)",
    boxShadow: "0 0 0 2px color-mix(in srgb, var(--accent) 22%, transparent)",
  },
});

// Pane surface token (--pane-bg): raised white field in light, inset page colour in dark.
// In light mode no base theme is applied, so the editor falls back to
// CodeMirror's light defaults plus these token colours.
const tokenTheme = (dark: boolean) =>
  Prec.highest(EditorView.theme(
    {
      "&": { backgroundColor: "var(--pane-bg)", color: "var(--fg)" },
      ".cm-gutters": { backgroundColor: "var(--pane-bg)", color: "var(--fg-subtle)", border: "none" },
      ".cm-activeLine, .cm-activeLineGutter": { backgroundColor: "var(--bg-overlay)" },
      ".cm-cursor": { borderLeftColor: "var(--fg)" },
    },
    { dark },
  ));

const isLightMode = () =>
  typeof document !== "undefined" && document.documentElement.classList.contains("light");

// Generic Lezer token colours, used until GoSQLX highlighting is active.
const lezerHighlighting = (light: boolean) =>
  light
    ? [syntaxHighlighting(defaultHighlightStyle)]
    : [syntaxHighlighting(accessibleHighlight), syntaxHighlighting(oneDarkHighlightStyle)];

// The Lezer colours are left out while GoSQLX marks are shown, so a token is
// never coloured by both.
const themeExtensions = (light: boolean, gosqlx: boolean) => [
  gosqlx ? [] : lezerHighlighting(light),
  light ? [tokenTheme(false)] : [oneDarkTheme, tokenTheme(true)],
];

export default function SqlEditor({
  value,
  onChange,
  placeholder = "",
  readOnly = false,
  minHeight = "200px",
  ariaLabel = "SQL editor",
  errorMarker = null,
  highlighter = null,
  wrap = false,
  notes = null,
  link = null,
  onCaret,
  reveal = null,
  glide = false,
}: SqlEditorProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  const onCaretRef = useRef(onCaret);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // The latest marker, applied again when the editor is rebuilt.
  const errorMarkerRef = useRef(errorMarker);
  // The latest highlighter, used when the editor is rebuilt.
  const highlighterRef = useRef(highlighter);
  const notesRef = useRef(notes);
  const glideRef = useRef(glide);
  const [sourceCompartment] = useState(() => new Compartment());

  // Keep onChange ref current without recreating the editor
  useEffect(() => {
    onChangeRef.current = onChange;
    onCaretRef.current = onCaret;
    glideRef.current = glide;
  }, [onChange, onCaret, glide]);

  useEffect(() => {
    if (!containerRef.current) return;

    const minHeightTheme = EditorView.theme({
      ".cm-scroller": {
        minHeight,
      },
    });

    const paddingTheme = EditorView.theme({
      ".cm-line": { padding: readOnly ? "0 1rem" : "0 1rem 0 0.5rem" },
    });

    const updateListener = EditorView.updateListener.of((update) => {
      if (update.docChanged) {
        if (debounceRef.current) {
          clearTimeout(debounceRef.current);
          debounceRef.current = null;
        }
        if (!update.transactions.some((tr) => tr.annotation(fromPage))) {
          debounceRef.current = setTimeout(() => {
            onChangeRef.current(update.state.doc.toString());
          }, 200);
        }
      }
      if ((update.selectionSet || update.focusChanged) && update.view.hasFocus) {
        const { doc, selection } = update.state;
        onCaretRef.current?.(() => doc.toString(), selection.main.head);
      }
    });

    const themeCompartment = new Compartment();
    // Swap the Lezer colours in the transaction that turns GoSQLX marks on or off.
    const syncFallbackHighlighting = EditorState.transactionExtender.of((tr) => {
      const active = highlightActivation(tr);
      return active === null ? null : { effects: themeCompartment.reconfigure(themeExtensions(isLightMode(), active)) };
    });
    const extensions = [
      baseTheme,
      minHeightTheme,
      paddingTheme,

      themeCompartment.of(themeExtensions(isLightMode(), false)),
      sql(),
      gosqlxHighlighting(),
      sourceCompartment.of(gosqlxHighlightSource(highlighterRef.current)),
      syncFallbackHighlighting,
      linkedRange(),
      editorNotes(),
      bracketMatching(),
      history(),
      keymap.of([...defaultKeymap, ...historyKeymap]),
      EditorView.contentAttributes.of({ "aria-label": ariaLabel }),
      updateListener,
    ];

    // Only the editable input marks parse errors; the read-only output pane
    // would otherwise carry an empty lint gutter and unused key bindings.
    if (!readOnly) {
      extensions.push(lineNumbers(), parseErrorMarker());
    }

    if (wrap) extensions.push(EditorView.lineWrapping);

    if (placeholder) {
      extensions.push(cmPlaceholder(placeholder));
    }

    if (readOnly) {
      extensions.push(EditorState.readOnly.of(true));
      extensions.push(EditorView.editable.of(false));
    }

    const state = EditorState.create({
      doc: value,
      extensions,
    });

    const view = new EditorView({
      state,
      parent: containerRef.current,
    });

    viewRef.current = view;

    // A rebuilt editor shows the current marker without waiting for the next parse.
    const initialMarker = errorMarkerTransaction(view.state, errorMarkerRef.current);
    if (initialMarker) view.dispatch(initialMarker);
    view.dispatch(notesTransaction(view.state, notesRef.current));

    // Follow the site theme toggle (ThemeToggle flips the `light` class on <html>).
    const observer = new MutationObserver(() => {
      view.dispatch({
        effects: themeCompartment.reconfigure(themeExtensions(isLightMode(), isGosqlxHighlightActive(view.state))),
      });
    });
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

    return () => {
      observer.disconnect();
      if (debounceRef.current) {
        clearTimeout(debounceRef.current);
      }
      view.destroy();
      viewRef.current = null;
    };
    // Only recreate on readOnly/placeholder/minHeight/wrap changes, not on value
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [readOnly, placeholder, minHeight, wrap]);

  // Sync external value changes without recreating the editor
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;

    const currentDoc = view.state.doc.toString();
    if (currentDoc !== value) {
      const apply = () => {
        view.dispatch({ changes: { from: 0, to: currentDoc.length, insert: value }, annotations: fromPage.of(true) });
      };
      if (glideRef.current) glideWords(view, value, apply);
      else {
        apply();
        if (!reducedMotion()) view.contentDOM.animate({ opacity: [0, 1] }, { duration: SWAP * 1000, easing: "ease-out" });
      }
    }
  }, [value]);

  // Show (or clear) the parse error marker. Declared after the value sync so a
  // marker computed for new external text is applied to that text.
  useEffect(() => {
    errorMarkerRef.current = errorMarker;
    const view = viewRef.current;
    if (!view) return;
    const tr = errorMarkerTransaction(view.state, errorMarker);
    if (tr) view.dispatch(tr);
  }, [errorMarker]);

  useEffect(() => {
    notesRef.current = notes;
    const view = viewRef.current;
    if (view) view.dispatch(notesTransaction(view.state, notes));
  }, [notes]);

  // Switch the span source (WASM loaded, dialect changed) without rebuilding the editor.
  useEffect(() => {
    highlighterRef.current = highlighter;
    viewRef.current?.dispatch({ effects: sourceCompartment.reconfigure(gosqlxHighlightSource(highlighter)) });
  }, [highlighter, sourceCompartment]);

  useEffect(() => {
    const view = viewRef.current;
    if (view) view.dispatch(linkTransaction(view.state, link));
  }, [link]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view || !reveal) return;
    view.dispatch(revealTransaction(view.state, reveal.line, reveal.column));
    view.focus();
  }, [reveal]);

  // Clicks on the pane padding (outside .cm-editor) also focus the editor.
  const focusOnPaneClick = (e: ReactMouseEvent<HTMLDivElement>) => {
    if (e.target === e.currentTarget && !readOnly) {
      e.preventDefault();
      viewRef.current?.focus();
    }
  };

  return <div ref={containerRef} onMouseDown={focusOnPaneClick} className="h-full" style={{ maxWidth: "100%", overflow: "hidden" }} aria-label={ariaLabel} />;
}
