import { Rect, Txt, makeScene2D } from '@motion-canvas/2d';
import { all, delay, waitFor } from '@motion-canvas/core';
import demos from '../../../../website/src/generated/home-demos.json';
import { diffWords } from '../../../../website/src/lib/sql-diff';
import { highlightSql } from '../../../../website/src/lib/sql-highlight';
import { addCaption } from '../caption';
import { COLORS, MONO, SANS, charWidth, colorOf } from '../style';

const { sql, outputs } = demos.transpile;
const SIZE = 31;
const CHAR = charWidth(SIZE);
const LEFT = -520;
const TOP = -70;
const LINE = 62;
const TABS = [
  { name: 'MySQL', sql },
  { name: 'PostgreSQL', sql: outputs.postgresql },
  { name: 'SQL Server', sql: outputs.sqlserver },
  { name: 'Oracle', sql: outputs.oracle },
];

interface Placed {
  text: string;
  x: number;
  y: number;
  color: string;
}

/** Each word of a query with its place and colour, by the identity that links it to the MySQL query. */
function place(query: string): Map<string, Placed> {
  const words = new Map<string, Placed>();
  diffWords(query, sql).forEach((line, row) => {
    const text = line.map((w, i) => (w.spaced && i > 0 ? ' ' : '') + w.text).join('');
    const colors = highlightSql(text).flatMap((s) => Array.from(s.text, () => colorOf(s.cls)));
    let column = 0;
    line.forEach((word, i) => {
      if (word.spaced && i > 0) column += 1;
      words.set(word.key, {
        text: word.text,
        x: LEFT + column * CHAR,
        y: TOP + row * LINE,
        color: word.unique ? COLORS.warm : colors[column],
      });
      column += word.text.length;
    });
  });
  return words;
}

export default makeScene2D(function* (view) {
  view.fill(COLORS.bg);
  const say = addCaption(view);

  const tabs = TABS.map(({ name }, i) => (
    <Txt text={name} x={LEFT + 90 + i * 200} y={-170} fontFamily={SANS} fontSize={26} fontWeight={600} fill={i ? COLORS.muted : COLORS.fg} />
  ) as Txt);
  const marker = (<Rect x={LEFT + 90} y={-140} width={150} height={4} radius={2} fill={COLORS.brand} />) as Rect;
  const panel = (
    <Rect y={25} width={1160} height={300} radius={16} fill={COLORS.panel} stroke={COLORS.line} lineWidth={2} />
  ) as Rect;
  view.add([panel, ...tabs, marker]);

  const shown = new Map<string, Txt>();
  const add = (key: string, word: Placed, opacity: number) => {
    const node = (
      <Txt text={word.text} x={word.x} y={word.y} offset={[-1, 0]} fontFamily={MONO} fontSize={SIZE} fill={word.color} opacity={opacity} />
    ) as Txt;
    shown.set(key, node);
    view.add(node);
    return node;
  };
  place(TABS[0].sql).forEach((word, key) => add(key, word, 1));

  view.opacity(0);
  yield* all(view.opacity(1, 0.35), say('Translate it to another database'));
  yield* waitFor(1.2);

  for (let i = 1; i < TABS.length; i++) {
    const next = place(TABS[i].sql);
    const gone = [...shown].filter(([key]) => !next.has(key));
    gone.forEach(([key]) => shown.delete(key));
    yield* all(
      marker.x(LEFT + 90 + i * 200, 0.5),
      tabs[i - 1].fill(COLORS.muted, 0.5),
      tabs[i].fill(COLORS.fg, 0.5),
      ...gone.map(([, node]) => node.opacity(0, 0.25)),
      ...[...next].map(([key, word]) => {
        const node = shown.get(key);
        if (!node) return delay(0.35, add(key, word, 0).opacity(1, 0.4));
        // Quotes around a name come and go without moving it to a new word.
        if (node.text() !== word.text) node.text(word.text);
        return all(node.x(word.x, 0.6), node.y(word.y, 0.6), node.fill(word.color, 0.6));
      }),
    );
    gone.forEach(([, node]) => node.remove());
    yield* waitFor(1.7);
  }

  yield* view.opacity(0, 0.35);
});
