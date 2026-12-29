'use client';

import { Fragment, useRef, useState, type CSSProperties, type Dispatch, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import demo from '@/generated/vscode-demo.json';
import { PROJECT } from '@/data/metrics';
import { highlightSql } from '@/lib/sql-highlight';
import { StepTimer } from '@/components/ui/StepTimer';
import { useLinkedHighlight } from '@/components/ui/useLinkedHighlight';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';
import { useScrollProgress } from '@/components/ui/useScrollProgress';
import { editorLines, type Problem } from './editor-text';
import { useScrollSteps } from './useScrollSteps';
import styles from './editor-tour.module.css';

type StepId = 'errors' | 'help' | 'complete' | 'lint' | 'format';
type Profile = keyof typeof demo.lint;

/**
 * The published v1.20.0 extension has no lint setting yet; the note goes away with the next version bump.
 * The extension's package.json can't tell: in the repository it already lists the unreleased setting.
 */
const LINT_IS_PUBLISHED = PROJECT.version !== 'v1.20.0';

const PROFILES: { id: Profile; label: string }[] = [
  { id: 'off', label: 'Off' },
  { id: 'core', label: 'Core' },
  { id: 'full', label: 'Full' },
];

const before = demo.lint.full.problems.length;
const after = demo.formatted.problems.length;

const STEPS: { id: StepId; tab: string; title: string; body: ReactNode }[] = [
  {
    id: 'errors',
    tab: 'Errors',
    title: 'See mistakes as you type',
    body: 'The parser checks the file while you edit, underlines the word that breaks the query and says what it expected.',
  },
  {
    id: 'help',
    tab: 'Help',
    title: 'Look up a keyword in place',
    body: 'Point at or tap a keyword to read what it does, with an example. Try the underlined words in the editor.',
  },
  {
    id: 'complete',
    tab: 'Complete',
    title: 'Finish clauses faster',
    body: 'Type a letter or two and pick a keyword, function or snippet. Choose one from the list to put it in the query.',
  },
  {
    id: 'lint',
    tab: 'Lint',
    title: 'Choose how strict to be',
    body: (
      <>
        Core checks style with rules L001 to L010. Full runs all {PROJECT.lintRuleCount}. Linting is off until you set{' '}
        <code>gosqlx.lintProfile</code>.
        {!LINT_IS_PUBLISHED && ' It arrives in the next release of the extension.'}
      </>
    ),
  },
  {
    id: 'format',
    tab: 'Format',
    title: 'Format the whole file at once',
    body: (
      <>
        Press <kbd>Ctrl</kbd> <kbd>Shift</kbd> <kbd>F</kbd>, or <kbd>Cmd</kbd> <kbd>Shift</kbd> <kbd>F</kbd> on a Mac. Here it
        clears {before - after} of the {before} warnings from the full lint profile. The last one needs you to name the columns.
      </>
    ),
  },
];

const LAST = STEPS.length - 1;

/** Seconds that each step stays before the next one. Enough to read its text. */
const DWELL = 6;

/** The text a problem points at and its row in the list light up together. */
const linkId = (p: Problem) => `${p.line}-${p.start}`;

function LintProfiles({ profile, onChange }: { profile: Profile; onChange: Dispatch<Profile> }) {
  const ref = useRef<HTMLFieldSetElement>(null);
  useMoveOnChange(ref, profile);
  return (
    <fieldset ref={ref} className={`${styles.choices} swap-in`}>
      <legend className="sr-only">Lint profile</legend>
      {PROFILES.map((p) => (
        <label key={p.id}>
          <input type="radio" name="lint-profile" checked={p.id === profile} onChange={() => { onChange(p.id); }} className="sr-only" />
          {p.label}
        </label>
      ))}
      <span
        aria-hidden="true"
        data-move="marker"
        className={styles.mark}
        style={{ left: `${(PROFILES.findIndex((p) => p.id === profile) / PROFILES.length) * 100}%`, width: `${100 / PROFILES.length}%` }}
      />
    </fieldset>
  );
}

/** The heading comes in as children, so it is not client code. */
export function EditorTour({ children }: { children: ReactNode }) {
  const [active, setActive] = useState(0);
  const [word, setWord] = useState('where');
  const [picked, setPicked] = useState<string | null>(null);
  const [profile, setProfile] = useState<Profile>('full');
  const [formatted, setFormatted] = useState(true);
  const [playing, setPlaying] = useState(true);
  /** The part under the pointer. The steps wait for it. */
  const [pointed, setPointed] = useState<string | null>(null);
  /** Changes when the page comes to rest, so the timer starts afresh. */
  const [rests, setRests] = useState(0);
  const trackRef = useRef<HTMLDivElement>(null);
  const pinRef = useRef<HTMLDivElement>(null);
  const popupRef = useRef<HTMLDivElement>(null);
  const problemsRef = useRef<HTMLUListElement>(null);
  const windowRef = useRef<HTMLDivElement>(null);
  const codeRef = useRef<HTMLDivElement>(null);
  const playButton = useRef<HTMLButtonElement>(null);
  const undoButton = useRef<HTMLButtonElement>(null);
  const listButton = useRef<HTMLButtonElement>(null);
  const step = STEPS[active].id;

  useScrollProgress(trackRef);
  const go = useScrollSteps(trackRef, pinRef, {
    count: STEPS.length,
    onStep: (i) => {
      setPointed(null);
      setActive(i);
    },
    onRest: () => { setRests((n) => n + 1); },
  });
  const next = () => {
    if (active < LAST) go(active + 1);
    else setPlaying(false);
  };
  const togglePlay = () => {
    if (!playing && active === LAST) {
      go(0);
      setPicked(null);
      setProfile('full');
      setFormatted(true);
    }
    setPlaying(!playing);
  };
  // `pointermove`, because a resting pointer also "enters" what scrolls under it.
  const pointable = (id: string) => ({
    'data-on': pointed === id ? '' : undefined,
    onPointerMove: () => { setPointed(id); },
    onPointerLeave: () => { setPointed(null); },
  });

  // The pressed button disappears, so focus moves to the one that takes its place.
  const pick = (label: string | null) => {
    flushSync(() => {
      setPicked(label);
    });
    (label === null ? listButton : undoButton).current?.focus({ preventScroll: true });
  };

  const suggestion = demo.suggestions.find((s) => s.label === picked);
  const file: { sql: string; problems: Problem[] } = {
    errors: demo.typo,
    help: demo.fixed,
    complete: suggestion?.after ?? demo.typing,
    lint: demo.lint[profile],
    format: formatted ? demo.formatted : demo.lint.full,
  }[step];

  useMoveOnChange(codeRef, file.sql, { fadeOut: true });
  useMoveOnChange(popupRef, `${step} ${picked}`, { fadeOut: true });
  useMoveOnChange(problemsRef, file);
  useLinkedHighlight(windowRef);
  /** Automatic steps are not read out. */
  const live = playing ? 'off' : 'polite';
  const lines = editorLines(file.sql, file.problems, highlightSql);
  const help = demo.hovers.find((h) => h.word === word);
  const count = file.problems.length;
  const problems = file.problems.map((p, i, all) => ({ p, id: `${p.code}-${all.slice(0, i).filter((q) => q.code === p.code).length}` }));
  const summary = count === 0 ? 'No problems' : `${count} ${count === 1 ? 'problem' : 'problems'}`;

  return (
    <div ref={trackRef} className={`home-width ${styles.track}`}>
      <div ref={pinRef} className={styles.pin}>
        {children}
        {/* Any choice in the demo, also by keyboard, ends the automatic steps. The Play button decides for itself. */}
        <div
          className={styles.tour}
          onClickCapture={(e) => {
            if (!playButton.current?.contains(e.target as Node)) setPlaying(false);
          }}
        >
          <div className={styles.tabs} role="group" aria-label="Editor features">
            {STEPS.map((s, i) => (
              <button key={s.id} type="button" aria-current={i === active ? 'step' : undefined} onClick={() => { go(i); }}>
                {s.tab}
              </button>
            ))}
            <span aria-hidden="true" className={styles.fill} />
          </div>

          <ol className={styles.steps}>
            {STEPS.map((s, i) => (
              <li key={s.id} data-active={i === active ? '' : undefined} style={{ '--i': i } as CSSProperties}>
                <h3>
                  <span className="lg:hidden">{s.title}</span>
                  <button type="button" className="max-lg:hidden" aria-current={i === active ? 'step' : undefined} onClick={() => { go(i); }}>
                    {s.title}
                  </button>
                </h3>
                <p>{s.body}</p>
              </li>
            ))}
          </ol>

          <div ref={windowRef} className={styles.window} role="group" aria-label="Example file in the editor">
            <div className={styles.bar}>
              <span className="mr-auto font-mono text-fg">orders.sql</span>
              {step === 'lint' && <LintProfiles profile={profile} onChange={setProfile} />}
              {step === 'format' && (
                <button type="button" className={`${styles.action} pressable swap-in`} onClick={() => { setFormatted(!formatted); }}>
                  {formatted ? 'Undo' : 'Format SQL'}
                </button>
              )}
              {step === 'complete' && picked !== null && (
                <button ref={undoButton} type="button" className={`${styles.action} pressable swap-in`} onClick={() => { pick(null); }}>
                  Undo
                </button>
              )}
              <button
                ref={playButton}
                type="button"
                aria-label={playing ? 'Pause' : 'Play'}
                title={playing ? 'Pause the automatic steps' : 'Play the steps automatically'}
                onClick={togglePlay}
                className={`${styles.play} pressable`}
              >
                <svg viewBox="0 0 12 12" className="h-3 w-3" fill="currentColor" aria-hidden="true">
                  <path d={playing ? 'M2 1h3v10H2zM7 1h3v10H7z' : 'M2 1l9 5-9 5z'} />
                </svg>
              </button>
              {playing && <StepTimer key={`${active} ${rests}`} seconds={DWELL} className={styles.timer} onDone={next} />}
            </div>

            <div className={styles.body}>
              <div ref={codeRef} tabIndex={0} className={`${styles.code} font-mono`} role="region" aria-label="SQL in the editor" onScroll={(e) => { if (e.currentTarget.scrollLeft > 0) setPlaying(false); }}>
                <code>
                  {lines.map((words, row) => (
                    <span key={row} className={styles.line}>
                      {words.map((w, i) => {
                        const end = i > 0 ? words[i - 1].start + words[i - 1].text.length : 0;
                        const content = w.pieces.map((p, j) => (
                          <span key={j} className={p.cls} data-problem={p.problem && (p.problem.error ? 'error' : 'warning')} data-link={p.problem && linkId(p.problem)}>
                            {p.text}
                          </span>
                        ));
                        const hasHelp = step === 'help' && demo.hovers.some((h) => h.word === w.text);
                        return (
                          <span key={w.key}>
                            {' '.repeat(w.start - end)}
                            {hasHelp ? (
                              <button
                                type="button"
                                data-move={w.key}
                                className={styles.lookup}
                                aria-pressed={w.text === word}
                                {...pointable(w.text)}
                                onPointerMove={() => {
                                  setPointed(w.text);
                                  setWord(w.text);
                                }}
                                onFocus={() => { setWord(w.text); }}
                                onClick={() => { setWord(w.text); }}
                              >
                                {content}
                              </button>
                            ) : (
                              <span data-move={w.key} className={styles.word}>
                                {content}
                              </span>
                            )}
                          </span>
                        );
                      })}
                      {step === 'complete' && row === lines.length - 1 && <span className={styles.caret} aria-hidden="true" />}
                      {/* A new node per query: a moved line break would count as a layout shift. */}
                      <Fragment key={file.sql}>{'\n'}</Fragment>
                    </span>
                  ))}
                </code>
              </div>

              <div ref={popupRef} className={styles.popups}>
                {step === 'help' && help && (
                  <div data-move="help" className={styles.popup} aria-live={live}>
                    <p className="text-fg">
                      <strong>{help.word.toUpperCase()}</strong> {help.summary}
                    </p>
                    <p className="mt-1 font-mono text-xs text-fg-muted">{help.example}</p>
                  </div>
                )}
                {step === 'complete' && picked === null && (
                  <ul data-move="list" {...pointable('list')} className={`${styles.popup} ${styles.list}`} aria-label="Suggestions">
                    {demo.suggestions.map((s, i) => (
                      <li key={s.label}>
                        <button ref={i === 0 ? listButton : undefined} type="button" onClick={() => { pick(s.label); }}>
                          <span className="font-mono text-fg">{s.label}</span>
                          <span className="text-fg-muted">{s.detail}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <div className={styles.problems}>
              <p className={styles.count} aria-live={live}>
                {summary}
              </p>
              <ul ref={problemsRef} aria-label="Problems">
                {problems.map(({ p, id }) => (
                  <li key={id} data-move={id} data-link={linkId(p)}>
                    <span className={p.error ? 'text-danger' : 'text-warn'}>{p.code}</span>
                    <span className="min-w-0 text-fg">{p.text}</span>
                    <span className="text-fg-muted">
                      {p.line + 1}:{p.start + 1}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
