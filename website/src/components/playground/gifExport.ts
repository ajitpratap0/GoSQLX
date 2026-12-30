// Draws the playground's current query and its syntax tree as an animated GIF.
// Everything happens in the browser. Loaded on the first tap of "Save as GIF",
// so the GIF encoder is never part of a page load.
import { applyPalette, GIFEncoder, quantize } from "gifenc";
import type { AstDocument } from "./astJson";
import type { HighlightSpan } from "./bridgeTypes";
import { buildTree, MAX_SQL_LINES, spanAt, wrapSql } from "./gifScenes";

const WIDTH = 720;
const SCALE = 1.5;
const PAD = 32;
const HEAD = 56;
const FOOT = 52;
const SQL_SIZE = 17;
const SQL_LEADING = 27;
const TREE_SIZE = 15;
const TREE_LEADING = 28;
const INDENT = 26;
const MAX_CHIP_FRAMES = 14;
const COLORS = 63;

const CATEGORY_COLOR: Partial<Record<string, string>> = {
  keyword: "--accent",
  function: "--accent-warm",
  type: "--cyan",
  number: "--cyan",
  constant: "--cyan",
  string: "--ok",
  comment: "--fg-subtle",
  placeholder: "--accent-warm",
  operator: "--fg-muted",
  punctuation: "--fg-muted",
};

export interface GifInput {
  sql: string;
  ast: AstDocument;
  spans: readonly HighlightSpan[];
  /** Shown in the header, for example "PostgreSQL". */
  dialect: string;
}

/** One frame: how much is visible, and for how long. */
interface Frame {
  chips: number;
  rows: number;
  /** 0 to 1: how far the newest row has slid in. */
  entering: number;
  footer: boolean;
  delay: number;
}

function plan(chips: number, rows: number): Frame[] {
  const frames: Frame[] = [{ chips: 0, rows: 0, entering: 1, footer: false, delay: 900 }];
  const steps = Math.min(chips, MAX_CHIP_FRAMES);
  for (let i = 1; i <= steps; i++) {
    frames.push({ chips: Math.round((chips * i) / steps), rows: 0, entering: 1, footer: false, delay: i === steps ? 700 : 60 });
  }
  for (let i = 1; i <= rows; i++) {
    frames.push({ chips, rows: i, entering: 0.5, footer: false, delay: 40 });
    frames.push({ chips, rows: i, entering: 1, footer: false, delay: 170 });
  }
  frames.push({ chips, rows, entering: 1, footer: true, delay: 3500 });
  return frames;
}

/** Lets the page paint and respond between frames. */
const breathe = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

export async function exportGif({ sql, ast, spans, dialect }: GifInput): Promise<Blob> {
  const css = getComputedStyle(document.documentElement);
  const color = (name: string) => css.getPropertyValue(name).trim();
  const mono = `${color("--font-jetbrains")}, ui-monospace, monospace`;
  const sans = getComputedStyle(document.body).fontFamily;
  const sqlFont = `${SQL_SIZE}px ${mono}`;
  // Rejects when any listed family fails, including a fallback the device lacks; drawing still works.
  await Promise.allSettled([document.fonts.load(sqlFont, "SELECT"), document.fonts.load(`600 16px ${sans}`, "GoSQLX")]);

  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("This browser cannot draw the GIF.");

  // Tabs and line ends draw as one space, so offsets still match the source.
  const text = sql.replace(/\s/g, " ");
  ctx.font = sqlFont;
  const columns = Math.floor((WIDTH - PAD * 2) / ctx.measureText("0").width);
  const allLines = wrapSql(sql, columns);
  const lines = allLines.slice(0, allLines.length > MAX_SQL_LINES ? MAX_SQL_LINES - 1 : MAX_SQL_LINES);
  const moreLines = allLines.length - lines.length;
  const visibleEnd = lines[lines.length - 1].end;
  const words = spans.filter((s) => s.start < visibleEnd);
  const tree = buildTree(ast, sql);

  const sqlTop = HEAD + 20;
  const sqlBottom = sqlTop + (lines.length + (moreLines ? 1 : 0)) * SQL_LEADING + 12;
  const treeTop = sqlBottom + 24;
  const height = treeTop + (tree.rows.length + (tree.hidden ? 1 : 0)) * TREE_LEADING + 12 + FOOT;
  canvas.width = Math.round(WIDTH * SCALE);
  canvas.height = Math.round(height * SCALE);
  ctx.scale(SCALE, SCALE);
  ctx.textBaseline = "middle";

  const draw = (frame: Frame) => {
    ctx.globalAlpha = 1;
    ctx.fillStyle = color("--bg");
    ctx.fillRect(0, 0, WIDTH, height);

    ctx.font = `600 16px ${sans}`;
    ctx.fillStyle = color("--fg");
    ctx.fillText("GoSQLX", PAD, HEAD / 2);
    ctx.font = `13px ${sans}`;
    ctx.fillStyle = color("--fg-muted");
    ctx.textAlign = "right";
    ctx.fillText(dialect, WIDTH - PAD, HEAD / 2);
    ctx.textAlign = "left";
    ctx.fillStyle = color("--code-bg");
    ctx.fillRect(0, HEAD, WIDTH, sqlBottom - HEAD);

    const current = frame.rows > 0 && !frame.footer ? spanAt(words, tree.rows[frame.rows - 1].offset) : -1;
    ctx.font = sqlFont;
    lines.forEach((line, row) => {
      const y = sqlTop + (row + 0.5) * SQL_LEADING;
      const xOf = (offset: number) => PAD + ctx.measureText(text.slice(line.start, offset)).width;
      ctx.fillStyle = color("--fg");
      ctx.fillText(text.slice(line.start, line.end), PAD, y);
      words.slice(0, frame.chips).forEach((word, i) => {
        const from = Math.max(word.start, line.start);
        const to = Math.min(word.end, line.end);
        if (from >= to) return;
        const x = xOf(from);
        const width = xOf(to) - x;
        ctx.fillStyle = color(i === current ? "--brand" : "--code-bg");
        ctx.fillRect(x - 1, y - 11, width + 2, 22);
        ctx.fillStyle = i === current ? color("--brand-fg") : color(CATEGORY_COLOR[word.category] ?? "--fg");
        ctx.fillText(text.slice(from, to), x, y);
      });
    });
    if (moreLines) {
      ctx.fillStyle = color("--fg-muted");
      ctx.fillText(`… ${moreLines} more lines`, PAD, sqlTop + (lines.length + 0.5) * SQL_LEADING);
    }

    const rowY = (row: number) => treeTop + (row + 0.5) * TREE_LEADING;
    ctx.font = `${TREE_SIZE}px ${mono}`;
    tree.rows.slice(0, frame.rows).forEach((node, row) => {
      const shown = row === frame.rows - 1 ? frame.entering : 1;
      const x = PAD + node.depth * INDENT;
      const y = rowY(row);
      if (node.depth > 0) {
        let parent = row - 1;
        while (parent > 0 && tree.rows[parent].depth >= node.depth) parent--;
        ctx.strokeStyle = color("--fg-subtle");
        ctx.lineWidth = 1;
        ctx.globalAlpha = 0.5 * shown;
        ctx.beginPath();
        ctx.moveTo(x - INDENT + 6.5, rowY(parent) + 11);
        ctx.lineTo(x - INDENT + 6.5, y);
        ctx.lineTo(x - 5, y);
        ctx.stroke();
      }
      ctx.globalAlpha = shown;
      let cursor = x + (1 - shown) * 8;
      const right = WIDTH - PAD;
      const write = (value: string, name: string) => {
        if (!value || cursor >= right) return;
        let fitted = value.replace(/\s+/g, " ");
        while (fitted.length > 1 && cursor + ctx.measureText(fitted).width > right) {
          fitted = `${fitted.replace(/…$/, "").slice(0, -1)}…`;
        }
        ctx.fillStyle = color(name);
        ctx.fillText(fitted, cursor, y);
        cursor += ctx.measureText(`${fitted} `).width;
      };
      write(node.field, "--fg-muted");
      write(node.type, "--accent");
      write(node.detail, "--ok");
      ctx.globalAlpha = 1;
    });
    if (tree.hidden && frame.footer) {
      ctx.fillStyle = color("--fg-muted");
      ctx.fillText(`… ${tree.hidden} more ${tree.hidden === 1 ? "node" : "nodes"}`, PAD, rowY(tree.rows.length));
    }
    if (frame.footer) {
      ctx.font = `13px ${sans}`;
      ctx.fillStyle = color("--fg-muted");
      ctx.fillText("Parsed in the browser at gosqlx.dev/playground", PAD, height - FOOT / 2);
    }
  };

  const read = () => ctx.getImageData(0, 0, canvas.width, canvas.height).data;

  // One palette for the whole GIF, taken from the two frames that together use every colour.
  const frames = plan(words.length, tree.rows.length);
  draw(frames[Math.max(0, frames.length - 2)]);
  const middle = read();
  draw(frames[frames.length - 1]);
  const last = read();
  const sample = new Uint8ClampedArray(middle.length + last.length);
  sample.set(middle);
  sample.set(last, middle.length);
  const palette = quantize(sample, COLORS);
  const unchanged = palette.length;

  const gif = GIFEncoder();
  let previous: Uint32Array | null = null;
  for (const frame of frames) {
    await breathe();
    draw(frame);
    const data = read();
    const pixels = new Uint32Array(data.buffer);
    const index = applyPalette(data, palette);
    // Pixels that did not change are left transparent, which keeps the file small.
    if (previous) for (let i = 0; i < pixels.length; i++) if (pixels[i] === previous[i]) index[i] = unchanged;
    gif.writeFrame(index, canvas.width, canvas.height, {
      palette: previous ? undefined : [...palette, [0, 0, 0]],
      delay: frame.delay,
      transparent: previous !== null,
      transparentIndex: unchanged,
      dispose: 1,
    });
    previous = pixels;
  }
  gif.finish();
  return new Blob([gif.bytes()], { type: "image/gif" });
}
